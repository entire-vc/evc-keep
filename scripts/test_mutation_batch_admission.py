#!/usr/bin/env python3
"""Admission controls at the GitLab HTTP boundary; no mutation suites run."""
import contextlib
import copy
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import threading
from string import Template
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/mutation-batch-admission.py"
spec = importlib.util.spec_from_file_location("batch_admission", SCRIPT)
admission = importlib.util.module_from_spec(spec)
if SCRIPT.exists():
    spec.loader.exec_module(admission)
spec = importlib.util.spec_from_file_location("job_receipt", ROOT / "scripts/mutation-job-receipt.py")
receipts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receipts)
spec = importlib.util.spec_from_file_location("mutation_generator", ROOT / "scripts/generate-mutation-pipeline.py")
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)

SHA = "a" * 40
ENV = {"CI_PROJECT_ID": "70", "CI_PROJECT_PATH": "entire-vc/evc-keep", "CI_COMMIT_SHA": SHA,
       "CI_COMMIT_REF_NAME": "fix/example", "CI_COMMIT_BRANCH": "fix/example", "CI_DEFAULT_BRANCH": "main",
       "CI_PIPELINE_ID": "20", "CI_JOB_ID": "201", "CI_PIPELINE_SOURCE": "api",
       "KEEP_MUTATION_BATCH": "true", "KEEP_MUTATION_PURPOSE": "rotation-runtime-v1"}
FULL = ("workflow: {rules: [{when: always}]}\nsuite:\n  script:\n    - exit 0\n"
        "    - python3 scripts/mutation-job-receipt.py publish --job suite --digest " + "d" * 64
        + "\n  parallel: 2\n").encode()


def metadata(pid, source="parent_pipeline", status="success"):
    return {"id": pid, "source": source, "status": status, "project_id": 70, "ref": "fix/example",
            "sha": SHA, "name": "mutation-batch", "created_at": admission.datetime.now(admission.timezone.utc).isoformat(),
            "user": {"id": 53, "state": "active"}}


def bridge(name, pid):
    return {"name": name, "status": "success", "allow_failure": False, "downstream_pipeline": {"id": pid}}


@contextlib.contextmanager
def gitlab(routes):
    # mock: external boundary — the real HTTP client talks to a GitLab fixture.
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_PUT(self):
            seen.append("PUT " + self.path)
            data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            value = routes.get("PUT " + self.path, (403, b"credential-body-canary"))
            if callable(value):
                value = value(data)
            code, body = value
            self.send_response(code)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            seen.append(self.path)
            value = routes.get(self.path, routes.get(self.path.split("?", 1)[0], (404, b"not found")))
            if callable(value):
                value = value()
            code, body = value if isinstance(value, tuple) else (200, json.dumps(value).encode())
            self.send_response(code)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with patch.dict(os.environ, {"CI_API_V4_URL": f"http://127.0.0.1:{server.server_port}",
                                     "CI_JOB_TOKEN": "admission-test-canary"}):
            yield seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        previous = Path.cwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, previous)
        self.env = patch.dict(os.environ, ENV, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)
        Path("mutations.generated.yml").write_bytes(FULL)
        Path("mutation-select.txt").write_text("original selection\n")

    def prepare(self):
        self.assertEqual(admission.main(["prepare"]), 0)
        return json.loads(Path(admission.PLAN).read_text())

    def routes(self, plan):
        producer_record = {**plan, "root_pipeline_id": 10, "action": "run",
                           "admission_pipeline_id": 11, "admission_job_id": 101}
        routes = {
            "/projects/70/pipelines/20/jobs": [{"id": 201, "name": "mutation-range", "status": "success",
                                                "allow_failure": False, "user": {"id": 53, "state": "active"},
                                                "pipeline": metadata(20, "api", "running")}],
            "/projects/70/jobs/201/artifacts/mutation-admission-plan.json": copy.deepcopy(plan),
            "/projects/70/pipelines/21": metadata(21, "parent_pipeline", "running"),
            "/projects/70/pipelines?ref=main&source=schedule&per_page=100&page=1": [],
            "/projects/70": {"id": 70, "path_with_namespace": "entire-vc/evc-keep", "ci_separated_caches": True},
            "/projects/70/members/all/53": {"id": 53, "state": "active", "access_level": 40},
            "/projects/70/repository/branches/fix%2Fexample": {"name": "fix/example", "protected": False},
            "/projects/70/jobs/201": {"id": 201, "user": {"id": 53, "state": "active"}, "pipeline": metadata(20, "api", "running")},
            "/projects/70/jobs/202": {"id": 202, "user": {"id": 53, "state": "active"}, "pipeline": metadata(21)},
            "/projects/70/pipelines/20": metadata(20, "api", "running"),
            "/projects/70/pipelines/20/bridges": [bridge("mutations-batch", 21)],
            "/projects/70/pipelines": [metadata(20, "api", "running"), metadata(10, "api")],
            "/projects/70/pipelines/10": metadata(10, "api"),
            "/projects/70/pipelines/10/bridges": [bridge("mutations-batch", 11)],
            "/projects/70/pipelines/11": metadata(11),
            "/projects/70/pipelines/11/jobs": [{"id": 101, "name": "batch-admission", "status": "success", "allow_failure": False}],
            "/projects/70/jobs/101/artifacts/mutation-admission.json": producer_record,
            "/projects/70/pipelines/11/bridges": [bridge("batch-execute", 12)],
            "/projects/70/pipelines/12": metadata(12),
            "/projects/70/pipelines/12/jobs": [{"id": 102 + i, "name": name, "status": "success", "allow_failure": False,
                                                "user": {"id": 53, "state": "active"},
                                                "pipeline": metadata(12), "finished_at": admission.datetime.now(admission.timezone.utc).isoformat()}
                                               for i, name in enumerate(plan["jobs"])],
            "/projects/70/pipelines/10/jobs": [{"id": 99, "name": "mutation-range", "status": "success", "allow_failure": False}],
            "/projects/70/jobs/99/artifacts/mutation-admission-plan.json": {**plan, "root_pipeline_id": 10},
        }
        for shard in (1, 2):
            routes[f"/projects/70/jobs/{101+shard}"] = routes["/projects/70/pipelines/12/jobs"][shard-1]
            routes[f"/projects/70/jobs/{101+shard}/artifacts/.mutation-receipt/suite-{shard}.json"] = {
                "schema": "keep-mutation-job-result-v1", "action": "executed", "project_id": 70,
                "project_path": "entire-vc/evc-keep", "ref": "fix/example", "sha": SHA,
                "purpose": ENV["KEEP_MUTATION_PURPOSE"], "job": "suite", "shard": shard, "total": 2,
                "digest": "d"*64, "job_id": 101+shard, "pipeline_id": 12, "root_pipeline_id": 10,
                "trust": {"publisher_id": 53, "access_level": 40, "ref_protected": False, "cache_scope": "protected"}}
        return routes

    def run_admit(self, routes):
        with patch.dict(os.environ, {"CI_PIPELINE_ID": "21", "CI_JOB_ID": "202",
                                    "CI_PIPELINE_SOURCE": "parent_pipeline", "PARENT_PIPELINE_ID": "20"}), gitlab(routes):
            self.assertEqual(admission.main(["admit"]), 0)
        return json.loads(Path(admission.RECEIPT).read_text())

    def test_explicit_branch_only_preserves_every_other_consumer(self):
        for delta in ({"CI_PIPELINE_SOURCE": "schedule"}, {"CI_COMMIT_TAG": "v1.0.0"},
                      {"CI_PROJECT_ID": "71"}, {"CI_PROJECT_PATH": "other/evc-keep"},
                      {"CI_PIPELINE_SOURCE": "merge_request_event"}):
            with self.subTest(delta=delta), patch.dict(os.environ, delta):
                self.assertEqual(admission.main(["prepare"]), 0)
                self.assertEqual(Path("mutations.generated.yml").read_bytes(), FULL)
                self.assertFalse(Path(admission.PLAN).exists())

    def test_expected_head_is_required_only_for_explicit_branch_requests(self):
        for expected in ("", "short", "b" * 40):
            with self.subTest(expected=expected), patch.dict(os.environ, {"KEEP_MUTATION_EXPECTED_SHA": expected}):
                self.assertEqual(admission.main(["guard-head"]), 1)
        with patch.dict(os.environ, {"KEEP_MUTATION_EXPECTED_SHA": SHA}):
            self.assertEqual(admission.main(["guard-head"]), 0)
        for delta in ({"KEEP_MUTATION_PURPOSE": ""}, {"KEEP_MUTATION_BATCH": ""},
                      {"CI_COMMIT_BRANCH": "main"}, {"CI_PIPELINE_SOURCE": "schedule"},
                      {"CI_COMMIT_TAG": "v1.0.0"}):
            with self.subTest(delta=delta), patch.dict(os.environ, {**delta, "KEEP_MUTATION_EXPECTED_SHA": "b" * 40}):
                self.assertEqual(admission.main(["guard-head"]), 0)

    def test_wrapper_preserves_root_artifacts_and_non_canceling_children(self):
        plan = self.prepare()
        self.assertEqual(plan["jobs"], ["suite 1/2", "suite 2/2"])
        wrapper = yaml.safe_load(Path("mutations.generated.yml").read_text())
        self.assertEqual(wrapper["workflow"]["auto_cancel"]["on_new_commit"], "none")
        self.assertEqual(wrapper["batch-execute"]["trigger"]["strategy"], "depend")
        self.assertEqual(wrapper["batch-execute"]["variables"]["PARENT_PIPELINE_ID"], "20")
        self.assertEqual(wrapper["batch-admission"]["needs"][0]["pipeline"], "20")
        self.assertEqual(Path(admission.FULL).read_bytes(), FULL)

    def forwarded(self, bridge, upstream):
        # Fixture at the GitLab boundary: pipeline variables are not forwarded
        # by default, even if they arrived through the preceding trigger.
        # https://docs.gitlab.com/ci/yaml/#triggerforward
        forward = bridge["trigger"].get("forward", {})
        result = dict(upstream) if forward.get("pipeline_variables", False) else {}
        if forward.get("yaml_variables", True):
            result.update({k: Template(str(v)).substitute(upstream)
                           for k, v in bridge.get("variables", {}).items()})
        return result

    def assert_receipt_scope(self, forwarded):
        child = {k: v for k, v in ENV.items() if not k.startswith("KEEP_MUTATION_")}
        child.update(CI_PIPELINE_SOURCE="parent_pipeline", **forwarded)
        with patch.dict(os.environ, child, clear=True):
            self.assertTrue(receipts.scope(child=True), "child silently omits receipt publication")
            self.assertEqual(os.environ["KEEP_MUTATION_PURPOSE"], ENV["KEEP_MUTATION_PURPOSE"])
        self.assertNotIn("UNRELATED_INPUT", forwarded)

    def test_direct_execution_scope_survives_api_trigger(self):
        config = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text())
        child = yaml.safe_load(generator.render(config, ["sealer-mutations"], batch=True,
                                               digests={"sealer-mutations": "d" * 64}))
        forwarded = self.forwarded(config["mutations-batch"], {**ENV, "UNRELATED_INPUT": "fixture"})
        self.assert_receipt_scope({**child.get("variables", {}), **forwarded})

    def test_other_pipeline_scopes_do_not_acquire_branch_receipts(self):
        config = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text())
        child = yaml.safe_load(generator.render(config, ["sealer-mutations"], batch=False))
        self.assertNotIn("KEEP_MUTATION_BATCH", child.get("variables", {}))
        for delta in ({"KEEP_MUTATION_PURPOSE": ""}, {"CI_PIPELINE_SOURCE": "schedule"},
                      {"CI_COMMIT_REF_NAME": "main", "CI_COMMIT_BRANCH": "main"},
                      {"CI_COMMIT_TAG": "v1.0.0"}, {"CI_PROJECT_ID": "71"}):
            with self.subTest(delta=delta), patch.dict(os.environ, delta):
                child = yaml.safe_load(generator.render(config, ["sealer-mutations"], batch=True))
                self.assertNotIn("KEEP_MUTATION_BATCH", child.get("variables", {}))
                self.assertNotIn("KEEP_MUTATION_PURPOSE", child.get("variables", {}))

    def test_admission_scope_reaches_execution_child_again(self):
        self.prepare()
        bridge = yaml.safe_load(Path("mutations.generated.yml").read_text())["batch-execute"]
        self.assert_receipt_scope(self.forwarded(bridge, {**ENV, "CI_PIPELINE_SOURCE": "parent_pipeline",
                                                        "KEEP_MUTATION_PURPOSE": "unrelated-purpose",
                                                        "UNRELATED_INPUT": "fixture"}))

    def test_existing_no_mutations_control_keeps_single_job_without_wrapper(self):
        original = b"workflow: {rules: [{when: always}]}\nno-mutations: {script: [exit 0]}\n"
        Path("mutations.generated.yml").write_bytes(original)
        self.assertEqual(admission.main(["prepare"]), 0)
        self.assertEqual(Path("mutations.generated.yml").read_bytes(), original)
        self.assertFalse(Path(admission.PLAN).exists())

    def test_exact_key_reuses_only_verified_result_and_writes_consumer_receipt(self):
        plan = self.prepare()
        routes = self.routes(plan)
        record = self.run_admit(routes)
        self.assertEqual(record["action"], "reuse")
        output = yaml.safe_load(Path(admission.ADMITTED).read_text())
        self.assertEqual(sorted(name for name in output if name not in ("workflow", "stages")), plan["jobs"])
        self.assertNotIn("suite", output)
        self.assertEqual(output["workflow"]["auto_cancel"]["on_new_commit"], "none")
        with gitlab(routes):
            self.assertEqual(admission.main(["verify"]), 0)
        receipt = json.loads(Path("mutation-reuse.json").read_text())
        self.assertEqual(receipt["key"], plan["key"])
        self.assertEqual(len(receipt["producer"]["jobs"]), 2)

    def test_named_batch_result_revalidates_its_own_original_artifact(self):
        plan = self.prepare()
        routes = self.routes(plan)
        self.assertEqual(self.run_admit(routes)["action"], "reuse")
        routes["/projects/70/jobs/103/artifacts/.mutation-receipt/suite-2.json"] = (404, b"lost other artifact")
        with gitlab(routes), patch.dict(os.environ, {"CI_JOB_NAME": "suite 1/2"}):
            self.assertEqual(admission.main(["verify", "--job", "suite 1/2"]), 0)
        result = json.loads(Path("mutation-reuse.json").read_text())["producer"]
        self.assertEqual(result["jobs"], [{"id": 102, "name": "suite 1/2"}])
        routes["/projects/70/jobs/102/artifacts/.mutation-receipt/suite-1.json"] = (404, b"lost own artifact")
        with gitlab(routes), patch.dict(os.environ, {"CI_JOB_NAME": "suite 1/2"}):
            self.assertEqual(admission.main(["verify", "--job", "suite 1/2"]), 1)
        self.assertFalse(Path("mutation-reuse.json").exists())

    def test_first_admission_keeps_full_child(self):
        plan = self.prepare()
        routes = self.routes(plan)
        routes["/projects/70/pipelines"] = [metadata(20, "api", "running")]
        self.assertEqual(self.run_admit(routes)["action"], "run")
        self.assertEqual(Path(admission.ADMITTED).read_bytes(), FULL)

    def test_per_job_consumers_and_missing_artifacts_cannot_be_promoted_to_batch_producer(self):
        plan = self.prepare()
        for bad in ((404, b"absent"), "consumer", "another job"):
            routes = self.routes(plan)
            path = "/projects/70/jobs/102/artifacts/.mutation-receipt/suite-1.json"
            if bad == "consumer":
                routes[path]["action"] = "reused"
            elif bad == "another job":
                routes[path]["job_id"] = 999
            else:
                routes[path] = bad
            with self.subTest(bad=bad):
                self.assertEqual(self.run_admit(routes)["action"], "run")
                self.assertEqual(Path(admission.ADMITTED).read_bytes(), FULL)

    def test_full_child_with_reuse_job_never_becomes_original_producer(self):
        original = FULL + b"mutation-job-reuse: {script: [echo verified original refs]}\n"
        Path("mutations.generated.yml").write_bytes(original)
        plan = self.prepare()
        self.assertNotIn("mutation-job-reuse", plan["original_jobs"])
        self.assertEqual(self.run_admit(self.routes(plan))["action"], "run")
        self.assertEqual(Path(admission.ADMITTED).read_bytes(), original)

    def test_batch_consumer_revalidates_original_job_artifacts(self):
        plan = self.prepare()
        routes = self.routes(plan)
        self.assertEqual(self.run_admit(routes)["action"], "reuse")
        with gitlab(routes):
            self.assertEqual(admission.main(["verify"]), 0)
        routes["/projects/70/jobs/102/artifacts/.mutation-receipt/suite-1.json"] = (404, b"lost")
        with gitlab(routes):
            self.assertEqual(admission.main(["verify"]), 1)
        self.assertFalse(Path("mutation-reuse.json").exists())

    def test_mismatch_error_stale_and_missing_receipts_keep_original_full_child(self):
        plan = self.prepare()
        cases = [
            ("different ref", "/projects/70/pipelines/10", "ref", "other/ref"),
            ("different head", "/projects/70/pipelines/10", "sha", "b" * 40),
            ("foreign project", "/projects/70/pipelines/10", "project_id", 71),
            ("nightly", "/projects/70/pipelines/10", "source", "schedule"),
            ("release", "/projects/70/pipelines/10", "source", "push"),
            ("failed parent", "/projects/70/pipelines/10", "status", "failed"),
            ("stale", "/projects/70/pipelines/10", "created_at", "2000-01-01T00:00:00Z"),
            ("running child", "/projects/70/pipelines/12", "status", "running"),
            ("failed child", "/projects/70/pipelines/12", "status", "failed"),
            ("different purpose", "/projects/70/jobs/101/artifacts/mutation-admission.json", "key", {**plan["key"], "purpose": "another-consumer"}),
            ("different plan", "/projects/70/jobs/101/artifacts/mutation-admission.json", "digest", "f" * 64),
            ("consumer chain", "/projects/70/jobs/101/artifacts/mutation-admission.json", "action", "reuse"),
        ]
        for name, path, field, value in cases:
            with self.subTest(name=name):
                routes = self.routes(plan)
                routes[path][field] = value
                self.assertEqual(self.run_admit(routes)["action"], "run")
                self.assertEqual(Path(admission.ADMITTED).read_bytes(), FULL)
        for error in ((403, b"private-response"), (500, b"private-response"), (200, b"invalid json")):
            with self.subTest(error=error[0]):
                routes = self.routes(plan)
                routes["/projects/70/pipelines"] = error
                self.assertEqual(self.run_admit(routes)["action"], "run")
                self.assertEqual(Path(admission.ADMITTED).read_bytes(), FULL)

    def test_unreadable_plan_never_restores_original_full_child(self):
        self.prepare()
        for content in ("invalid json", "[]", "{}"):
            with self.subTest(content=content):
                Path(admission.PLAN).write_text(content)
                self.assertEqual(admission.main(["admit"]), 1)
                self.assertFalse(Path(admission.ADMITTED).exists())
                self.assertEqual(json.loads(Path(admission.RECEIPT).read_text())["action"], "denied")

    def test_no_green_for_failed_skipped_allowed_missing_or_duplicate_suite(self):
        plan = self.prepare()
        for variant in ("failed", "skipped", "allowed", "missing", "duplicate", "bridge-failed"):
            with self.subTest(variant=variant):
                routes = self.routes(plan)
                rows = routes["/projects/70/pipelines/12/jobs"]
                if variant in ("failed", "skipped"):
                    rows[0]["status"] = variant
                elif variant == "allowed":
                    rows[0]["allow_failure"] = True
                elif variant == "missing":
                    rows.pop()
                elif variant == "duplicate":
                    rows.append(rows[0])
                else:
                    routes["/projects/70/pipelines/11/bridges"][0]["status"] = "failed"
                self.assertEqual(self.run_admit(routes)["action"], "run")
                self.assertEqual(Path(admission.ADMITTED).read_bytes(), FULL)

    def test_consumer_loses_green_if_producer_fails_or_api_is_unavailable(self):
        plan = self.prepare()
        for failure in ("failed", "api"):
            routes = self.routes(plan)
            self.assertEqual(self.run_admit(routes)["action"], "reuse")
            if failure == "failed":
                routes["/projects/70/pipelines/12/jobs"][0]["status"] = "failed"
            else:
                routes["/projects/70/pipelines/12/jobs"] = (503, b"not safe to print")
            with gitlab(routes):
                self.assertEqual(admission.main(["verify"]), 1)
            self.assertFalse(Path("mutation-reuse.json").exists())

    def test_http_errors_never_print_credentials_or_response(self):
        # mock: external boundary — GitLab returns an untrusted error body.
        canary = "admission-error-body-canary"

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(403)
                self.end_headers()
                self.wfile.write(canary.encode())

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            spec = importlib.util.spec_from_file_location("admission", SCRIPT)
            admission = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(admission)
            output = io.StringIO()
            with patch.dict(os.environ, {"CI_API_V4_URL": f"http://127.0.0.1:{server.server_port}",
                                         "CI_JOB_TOKEN": canary}), contextlib.redirect_stdout(output):
                self.assertEqual(admission.main(["probe"]), 0)
            self.assertNotIn(canary, output.getvalue())
            self.assertIn("HTTP 403", output.getvalue())
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_api_redirects_never_reach_target_or_forward_job_token(self):
        # mock: external boundary — two HTTP origins, with real urllib requests.
        target_calls = []
        source_calls = []

        class Target(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                target_calls.append(self.headers.get("JOB-TOKEN") == "redirect-token-canary")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"direct": true}')

            def log_message(self, *args):
                pass

        target = http.server.HTTPServer(("127.0.0.1", 0), Target)

        class Source(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                source_calls.append(self.headers.get("JOB-TOKEN") == "redirect-token-canary")
                self.send_response(int(self.path.strip("/")))
                self.send_header("Location", f"http://127.0.0.1:{target.server_port}/target")
                self.end_headers()
                self.wfile.write(b"redirect-body-canary")

            def log_message(self, *args):
                pass

        source = http.server.HTTPServer(("127.0.0.1", 0), Source)
        servers = (source, target)
        threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
        for thread in threads:
            thread.start()
        try:
            with patch.dict(os.environ, {"CI_JOB_TOKEN": "redirect-token-canary",
                                         "CI_API_V4_URL": f"http://127.0.0.1:{target.server_port}"}):
                self.assertEqual(admission.read_api("direct"), {"direct": True})
                self.assertEqual(target_calls, [True])
                target_calls.clear()
                os.environ["CI_API_V4_URL"] = f"http://127.0.0.1:{source.server_port}"
                for code in (301, 302, 303, 307, 308):
                    for raw in (False, True):
                        with self.subTest(code=code, raw=raw):
                            with self.assertRaises(admission.Unavailable) as error:
                                admission.read_api(str(code), raw=raw)
                            self.assertEqual(str(error.exception), f"HTTP {code}")
                            self.assertEqual(target_calls, [])
                self.assertEqual(source_calls, [True] * 10)
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join()


if __name__ == "__main__":
    unittest.main()
