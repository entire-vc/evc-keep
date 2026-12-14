#!/usr/bin/env python3
"""Cross-runner reuse is proved at the GitLab HTTP and generated-child boundaries."""
import contextlib
import copy
import hashlib
from datetime import datetime, timezone, timedelta
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml
from test_mutation_batch_admission import gitlab

ROOT = Path(__file__).resolve().parent.parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    module = importlib.util.module_from_spec(spec)
    if Path(spec.origin).exists():
        spec.loader.exec_module(module)
    return module


receipt = load("job_receipt", "mutation-job-receipt.py")
gen = load("receipt_generator", "generate-mutation-pipeline.py")
SHA, OTHER = "a" * 40, "b" * 40
DIGEST = "d" * 64
ENV = {"CI_PROJECT_ID": "70", "CI_PROJECT_PATH": "entire-vc/evc-keep", "CI_COMMIT_SHA": SHA,
       "CI_COMMIT_REF_NAME": "fix/example", "CI_COMMIT_BRANCH": "fix/example", "CI_DEFAULT_BRANCH": "main",
       "CI_PIPELINE_SOURCE": "api", "CI_PIPELINE_ID": "20", "CI_JOB_ID": "201",
       "KEEP_MUTATION_BATCH": "true", "KEEP_MUTATION_PURPOSE": "rotation-history-runtime"}


def pipeline(pid, source):
    return {"id": pid, "project_id": 70, "ref": "fix/example", "sha": OTHER,
            "source": source, "name": "mutation-batch", "status": "running",
            "user": {"id": 53, "state": "active"}}


class JobReceipts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = patch.dict(os.environ, {**ENV, "CI_PROJECT_DIR": self.tmp.name}, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)

    def record(self, name="suite", shard=0, total=1):
        return {"schema": "keep-mutation-job-result-v1", "action": "executed", "project_id": 70,
                "project_path": "entire-vc/evc-keep", "ref": "fix/example", "purpose": ENV["KEEP_MUTATION_PURPOSE"],
                "sha": OTHER, "job": name, "shard": shard, "total": total, "digest": DIGEST,
                "root_pipeline_id": 10, "pipeline_id": 11, "job_id": 101,
                "trust": {"publisher_id": 53, "access_level": 40, "ref_protected": False, "cache_scope": "protected"}}

    def routes(self, record=None):
        record = record or self.record()
        name = record["job"] + (f" {record['shard']}/{record['total']}" if record["shard"] else "")
        job = {"id": 101, "name": name, "status": "success", "allow_failure": False,
               "user": {"id": 53, "state": "active"},
               "pipeline": pipeline(11, "parent_pipeline"), "runner": {"id": 13},
               "finished_at": datetime.now(timezone.utc).isoformat()}
        current = {**pipeline(20, "api"), "sha": SHA}
        return {"/projects/70/pipelines": [pipeline(10, "api")], "/projects/70/jobs/101": job,
                "/projects/70/pipelines/20": current,
                "/projects/70/jobs/201": {"id": 201, "status": "running", "user": current["user"], "pipeline": current},
                "/projects/70": {"id": 70, "path_with_namespace": "entire-vc/evc-keep", "ci_separated_caches": True},
                "/projects/70/members/all/53": {"id": 53, "state": "active", "access_level": 40},
                "/projects/70/repository/branches/fix%2Fexample": {"name": "fix/example", "protected": False},
                "/projects/70/pipelines/11/jobs": [job], "/projects/70/pipelines/11/bridges": [],
                f"/projects/70/jobs/101/artifacts/.mutation-receipt/{record['job']}-{record['shard']}.json": record,
                "/projects/70/pipelines/10": pipeline(10, "api"),
                "/projects/70/pipelines/11": pipeline(11, "parent_pipeline"),
                "/projects/70/pipelines/10/jobs": [{"id": 100, "name": "mutation-range", "status": "success",
                                                   "allow_failure": False}],
                "/projects/70/jobs/100/artifacts/mutation-admission-plan.json": {
                    "schema": "keep-batch-admission-v1", "root_pipeline_id": 10,
                    "key": {k: record[k] for k in ("project_id", "project_path", "ref", "sha", "purpose")},
                    "jobs": [name]},
                "/projects/70/pipelines/10/bridges": [{"name": "mutations-batch", "allow_failure": False,
                                                       "downstream_pipeline": {"id": 11}}]}

    def lookup(self, routes, needs=None):
        output = io.StringIO()
        with gitlab(routes) as seen, contextlib.redirect_stdout(output):
            result = receipt.lookup(needs or {"suite": {"digest": DIGEST, "shards": [0], "total": 1}})
        self.assertNotIn("admission-test-canary", output.getvalue())
        self.assertNotIn("credential-body-canary", output.getvalue())
        return result, seen

    def test_unreadable_api_never_prints_body_or_token_and_keeps_suite(self):
        for bad in ((403, b"credential-body-canary"), (500, b"credential-body-canary"),
                    {"unexpected": "shape"}, ["malformed pipeline"]):
            with self.subTest(bad=bad):
                self.assertEqual(self.lookup({"/projects/70/pipelines": bad})[0], {})

    def test_successful_job_artifact_reuses_across_head_and_runner_without_pipeline_green(self):
        result, seen = self.lookup(self.routes())
        self.assertEqual(result, {"suite": {0: self.record()}})
        self.assertTrue(any("artifacts/.mutation-receipt/" in path for path in seen))
        self.assertFalse(any("trace" in path for path in seen))

    def test_gitlab_metadata_binds_publisher_and_cache_trust_boundary(self):
        cases = []
        for path in ("/projects/70/pipelines/10", "/projects/70/pipelines/11", "/projects/70/jobs/101",
                     "/projects/70/pipelines/20", "/projects/70/jobs/201"):
            routes = self.routes()
            routes[path] = copy.deepcopy(routes[path])
            routes[path]["user"] = {"id": 54, "state": "active"}
            cases.append((path, routes))
        for path, change in (("/projects/70/members/all/53", {"access_level": 30}),
                             ("/projects/70/members/all/53", {"state": "blocked"}),
                             ("/projects/70/repository/branches/fix%2Fexample", {"protected": True}),
                             ("/projects/70", {"ci_separated_caches": False})):
            routes = self.routes()
            routes[path] = {**routes[path], **change}
            cases.append((str(change), routes))
        for path in ("/projects/70/members/all/53", "/projects/70/repository/branches/fix%2Fexample", "/projects/70"):
            routes = self.routes()
            routes[path] = (403, b"credential-body-canary")
            cases.append((path + " unreadable", routes))
        for case, routes in cases:
            with self.subTest(case=case):
                self.assertEqual(self.lookup(routes)[0], {})

    def test_foreign_digest_scope_status_artifact_and_bridge_run_original_suite(self):
        cases = []
        for key, value in (("project_id", 71), ("project_path", "other/project"), ("ref", "another"),
                           ("purpose", "another-consumer"), ("digest", "e" * 64), ("job_id", 102),
                           ("pipeline_id", 12), ("sha", SHA), ("job", "other"), ("shard", 1),
                           ("total", 2), ("action", "reused"), ("schema", "unknown"),
                           ("shard", False), ("extra", "unrecognized")):
            routes = self.routes()
            routes["/projects/70/jobs/101/artifacts/.mutation-receipt/suite-0.json"] = {**self.record(), key: value}
            cases.append((key, routes))
        for key, value in (("status", "failed"), ("status", "skipped"), ("allow_failure", True),
                           ("finished_at", (datetime.now(timezone.utc)-timedelta(days=2)).isoformat()),
                           ("finished_at", (datetime.now(timezone.utc)+timedelta(hours=1)).isoformat())):
            routes = self.routes()
            routes["/projects/70/pipelines/11/jobs"][0][key] = value
            cases.append((key + str(value), routes))
        for source in ("schedule", "push", "merge_request_event"):
            routes = self.routes()
            routes["/projects/70/pipelines/10"]["source"] = source
            cases.append((source, routes))
        for bad in ((404, b"absent"), (200, b"invalid JSON")):
            routes = self.routes()
            routes["/projects/70/jobs/101/artifacts/.mutation-receipt/suite-0.json"] = bad
            cases.append((str(bad[0]), routes))
        routes = self.routes()
        routes["/projects/70/pipelines/10/bridges"] = []
        cases.append(("unlinked child", routes))
        for field, value in (("purpose", "other-consumer"), ("sha", SHA), ("project_id", 71)):
            routes = self.routes()
            routes["/projects/70/jobs/100/artifacts/mutation-admission-plan.json"]["key"][field] = value
            cases.append(("root plan " + field, routes))
        routes = self.routes()
        routes["/projects/70/jobs/100/artifacts/mutation-admission-plan.json"]["jobs"] = ["other"]
        cases.append(("root plan jobs", routes))
        for pid, field, value in ((10, "project_id", 71), (11, "project_id", 71), (11, "ref", "other"),
                                  (11, "sha", SHA), (10, "name", "nightly")):
            routes = self.routes()
            routes[f"/projects/70/pipelines/{pid}"][field] = value
            cases.append((f"pipeline {pid} {field}", routes))
        for name, routes in cases:
            with self.subTest(name=name):
                self.assertEqual(self.lookup(routes)[0], {})

    def test_no_remote_reuse_for_legacy_nightly_main_release_or_foreign_project(self):
        for delta in ({"KEEP_MUTATION_PURPOSE": ""}, {"CI_PIPELINE_SOURCE": "schedule"},
                      {"CI_COMMIT_BRANCH": "main", "CI_COMMIT_REF_NAME": "main"},
                      {"CI_COMMIT_TAG": "v1.0.0"}, {"CI_PROJECT_ID": "71"}):
            with self.subTest(delta=delta), patch.dict(os.environ, delta):
                result, seen = self.lookup(self.routes())
                self.assertEqual(result, {})
                self.assertEqual(seen, [])

    def test_wrapper_link_is_required_and_pipeline_success_cannot_replace_job_artifact(self):
        routes = self.routes()
        routes["/projects/70/pipelines/10/bridges"][0]["downstream_pipeline"]["id"] = 12
        routes["/projects/70/pipelines/12"] = pipeline(12, "parent_pipeline")
        routes["/projects/70/pipelines/12/bridges"] = [{"name": "batch-execute", "allow_failure": False,
                                                       "downstream_pipeline": {"id": 11}}]
        routes["/projects/70/pipelines/12/jobs"] = []
        self.assertEqual(self.lookup(routes)[0], {"suite": {0: self.record()}})
        routes["/projects/70/pipelines/12/bridges"][0]["allow_failure"] = True
        self.assertEqual(self.lookup(routes)[0], {})
        routes = self.routes()
        routes["/projects/70/pipelines/10"]["status"] = "success"
        routes["/projects/70/pipelines/11"]["status"] = "success"
        routes["/projects/70/jobs/101/artifacts/.mutation-receipt/suite-0.json"] = (404, b"absent")
        self.assertEqual(self.lookup(routes)[0], {})

    def test_publish_only_executed_job_and_consumer_proof_loss_is_red(self):
        with gitlab(self.routes()), patch.dict(os.environ, {"CI_PIPELINE_SOURCE": "parent_pipeline", "PARENT_PIPELINE_ID": "10",
                                     "CI_JOB_ID": "101", "CI_PIPELINE_ID": "11", "CI_JOB_NAME": "suite",
                                     "CI_COMMIT_SHA": OTHER}):
            self.assertEqual(receipt.main(["publish", "--job", "suite", "--digest", DIGEST]), 0)
        path = Path(self.tmp.name, ".mutation-receipt/suite-0.json")
        record = json.loads(path.read_text())
        self.assertEqual(record, self.record())
        plan = Path(self.tmp.name, "plan.json")
        plan.write_text(json.dumps([record]))
        with gitlab(self.routes()), patch.dict(os.environ, {"CI_PIPELINE_SOURCE": "parent_pipeline", "PARENT_PIPELINE_ID": "20"}):
            self.assertEqual(receipt.main(["verify", "--plan", str(plan)]), 0)
        proof = Path(self.tmp.name, "mutation-job-reuse.json")
        self.assertEqual(json.loads(proof.read_text())["producers"], [record])
        for failure in ("job failed", "artifact lost", "bridge lost"):
            routes = self.routes()
            if failure == "job failed":
                routes["/projects/70/jobs/101"]["status"] = "failed"
            elif failure == "artifact lost":
                routes["/projects/70/jobs/101/artifacts/.mutation-receipt/suite-0.json"] = (404, b"absent")
            else:
                routes["/projects/70/pipelines/10/bridges"] = []
            proof.write_text("stale")
            with self.subTest(failure=failure), gitlab(routes), patch.dict(os.environ, {"CI_PIPELINE_SOURCE": "parent_pipeline", "PARENT_PIPELINE_ID": "20"}):
                self.assertEqual(receipt.main(["verify", "--plan", str(plan)]), 1)
            self.assertFalse(proof.exists(), "a stale consumer receipt must not survive failed revalidation")

    def test_named_consumer_checks_own_artifact_and_rejects_changed_trust(self):
        plan = Path(self.tmp.name, "plan.json")
        # An unrelated stale record cannot authorize or break this named result.
        plan.write_text(json.dumps([self.record(), {"job": "other", "job_id": 999}]))
        args = ["verify", "--plan", str(plan), "--job", "suite", "--shard", "0", "--total", "1", "--digest", DIGEST]
        proof = Path(self.tmp.name, ".mutation-receipt/consumer-suite-0.json")
        child = {"CI_PIPELINE_SOURCE": "parent_pipeline", "PARENT_PIPELINE_ID": "20", "CI_JOB_NAME": "suite"}
        with gitlab(self.routes()), patch.dict(os.environ, child):
            self.assertEqual(receipt.main(args), 0)
        self.assertEqual(json.loads(proof.read_text())["producers"], [self.record()])
        for failure in ("membership", "name", "missing", "duplicate"):
            routes = self.routes()
            records = [self.record()]
            env = dict(child)
            if failure == "membership":
                routes["/projects/70/members/all/53"]["access_level"] = 30
            elif failure == "name":
                env["CI_JOB_NAME"] = "other"
            elif failure == "missing":
                records = [{"job": "other"}]
            else:
                records *= 2
            plan.write_text(json.dumps(records))
            proof.write_text("stale")
            with self.subTest(failure=failure), gitlab(routes), patch.dict(os.environ, env):
                self.assertEqual(receipt.main(args), 1)
            self.assertFalse(proof.exists())

    def test_unavailable_publication_metadata_keeps_passed_body_without_receipt(self):
        routes = self.routes()
        routes["/projects/70"] = (403, b"credential-body-canary")
        target = Path(self.tmp.name, ".mutation-receipt/suite-0.json")
        target.parent.mkdir()
        target.write_text("stale")
        output = io.StringIO()
        with gitlab(routes), contextlib.redirect_stdout(output), patch.dict(os.environ, {
                "CI_PIPELINE_SOURCE": "parent_pipeline", "PARENT_PIPELINE_ID": "20", "CI_JOB_NAME": "suite"}):
            self.assertEqual(receipt.main(["publish", "--job", "suite", "--digest", DIGEST]), 0)
        self.assertFalse(target.exists())
        self.assertIn("HTTP 403", output.getvalue())
        self.assertNotIn("credential-body-canary", output.getvalue())

    def test_probe_reports_real_http_capabilities_without_metadata_or_credentials(self):
        routes = self.routes()
        routes["/projects/70/members/all/53"] = (403, b"credential-body-canary")
        output = io.StringIO()
        with gitlab(routes), contextlib.redirect_stdout(output):
            receipt.probe()
        self.assertIn("project cache metadata readable", output.getvalue())
        self.assertIn("branch protection readable", output.getvalue())
        self.assertIn("publisher membership HTTP 403", output.getvalue())
        self.assertNotIn("credential-body-canary", output.getvalue())
        self.assertNotIn("admission-test-canary", output.getvalue())
        routes = self.routes()
        routes["/projects/70"].pop("ci_separated_caches")
        routes["/projects/70/repository/branches/fix%2Fexample"].pop("protected")
        output = io.StringIO()
        with gitlab(routes), contextlib.redirect_stdout(output):
            receipt.probe()
        self.assertIn("cache metadata unavailable", output.getvalue())
        self.assertIn("protection metadata unavailable", output.getvalue())
        self.assertNotIn("project cache metadata readable", output.getvalue())
        self.assertNotIn("branch protection readable", output.getvalue())

    def test_partial_shards_keep_real_body_and_resource_only_for_unproved_shard(self):
        config = {"suite": {"stage": "post-review", "script": ["exit 19"], "tags": ["keep-mutations"],
                            "parallel": 2, "resource_group": "pool", "allow_failure": False}}
        record = self.record(shard=1, total=2)
        child = yaml.safe_load(gen.render(config, ["suite"], digests={"suite": DIGEST}, batch=True,
                                          reuse={"suite": {1: record}}))
        self.assertNotIn("suite", child)
        self.assertIn("suite 1/2", child)
        self.assertIn("suite 2/2", child)
        real = child["suite 2/2"]
        self.assertEqual(real["variables"]["CI_NODE_INDEX"], "2")
        self.assertEqual(real["variables"]["CI_NODE_TOTAL"], "2")
        self.assertEqual(real["resource_group"], "pool")
        self.assertIn("exit 19", real["script"])
        proof = child["suite 1/2"]
        self.assertEqual(proof["tags"], ["ci-fast"])
        self.assertNotIn("resource_group", proof)
        self.assertFalse(proof["allow_failure"])
        self.assertIn(".mutation-receipt/consumer-suite-1.json", proof["artifacts"]["paths"])
        self.assertIn("--job suite --shard 1 --total 2 --digest " + DIGEST, proof["script"][0])
        self.assertNotIn("mutation-job-reuse", child)

    def test_verified_shards_reduce_child_but_missing_proof_preserves_full_control(self):
        config = {".base": {"parallel": 2, "script": ["exit 19"], "resource_group": "pool"},
                  "suite": {"stage": "post-review", "extends": ".base"},
                  "other": {"stage": "post-review", "script": ["exit 23"]}}
        digests = {"suite": DIGEST, "other": DIGEST}
        full = yaml.safe_load(gen.render(config, ["suite", "other"], digests=digests, batch=True))
        self.assertEqual(full["suite"]["extends"], ".base")
        self.assertNotIn("mutation-job-reuse", full)
        partial = yaml.safe_load(gen.render(config, ["suite", "other"], digests=digests, batch=True,
                                            reuse={"suite": {1: self.record(shard=1, total=2)}}))
        self.assertNotIn("parallel", partial["suite 2/2"])
        self.assertNotIn("extends", partial["suite 2/2"])
        self.assertIn("exit 19", partial["suite 2/2"]["script"])
        reused = yaml.safe_load(gen.render(config, ["suite", "other"], digests=digests, batch=True,
                                           reuse={"suite": {i: self.record(shard=i, total=2) for i in (1, 2)}}))
        self.assertNotIn("suite", reused)
        self.assertIn("suite 1/2", reused)
        self.assertIn("suite 2/2", reused)
        self.assertIn("exit 23", reused["other"]["script"])
        self.assertNotIn("mutation-job-reuse", reused)
        for index in (1, 2):
            self.assertEqual(reused[f"suite {index}/2"]["tags"], ["ci-fast"])
            self.assertNotIn("resource_group", reused[f"suite {index}/2"])

    def test_real_named_wait_targets_survive_reuse_with_their_own_proof(self):
        config = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text())
        names = ["rotation-history-mutations", "identity-attack-mutations", "audit-mutations",
                 "mesh-rotation-e2e-mutations", "netns-mutation-run"]
        reuse = {name: {0: self.record(name=name)} for name in names if name != "identity-attack-mutations"}
        reuse["identity-attack-mutations"] = {2: self.record(name="identity-attack-mutations", shard=2, total=4)}
        child = yaml.safe_load(gen.render(config, names, digests=dict.fromkeys(names, DIGEST), batch=True, reuse=reuse))
        for name in names:
            target = name if name != "identity-attack-mutations" else name + " 2/4"
            with self.subTest(target=target):
                self.assertTrue(target in child, "the exact named wait target must remain present: " + target)
                proof = child[target]
                self.assertEqual(proof["tags"], ["ci-fast"])
                self.assertFalse(proof["allow_failure"])
                self.assertFalse(proof["interruptible"])
                self.assertNotIn("resource_group", proof)
                self.assertEqual(proof["services"], [])
                self.assertEqual(proof["cache"], [])
                self.assertIn("mutation-job-receipt.py verify", proof["script"][0])
                self.assertNotIn("go test", "\n".join(proof["script"]))
                self.assertEqual(proof["needs"], [{"pipeline": "$PARENT_PIPELINE_ID", "job": "mutation-range", "artifacts": True}])
        for index in (1, 3, 4):
            real = child[f"identity-attack-mutations {index}/4"]
            self.assertNotEqual(real["tags"], ["ci-fast"])
            self.assertIn("resource_group", real)
        full = yaml.safe_load(gen.render(config, names, digests=dict.fromkeys(names, DIGEST), batch=True))
        self.assertIn("rotation-history-mutations", full)
        self.assertEqual(full["identity-attack-mutations"]["parallel"], 4)

    def test_queued_job_checks_late_producer_and_unreadable_proof_runs_real_body(self):
        config = {"suite": {"stage": "post-review", "script": ["false"]}}
        child = yaml.safe_load(gen.render(config, ["suite"], digests={"suite": DIGEST}, batch=True))
        lines = child["suite"]["before_script"] + child["suite"]["script"]
        env = {"CI_PIPELINE_SOURCE": "parent_pipeline", "PARENT_PIPELINE_ID": "20", "CI_JOB_NAME": "suite"}
        with gitlab(self.routes()), patch.dict(os.environ, env):
            result = subprocess.run(["sh", "-ec", "\n".join(lines)], env=os.environ, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        path = Path(self.tmp.name, ".mutation-receipt/consumer-suite-0.json")
        self.assertEqual(json.loads(path.read_text())["producers"], [self.record()])
        self.assertFalse(Path(self.tmp.name, ".mutation-receipt/suite-0.json").exists())
        with gitlab({"/projects/70/pipelines": (500, b"credential-body-canary")}), patch.dict(os.environ, env):
            result = subprocess.run(["sh", "-ec", "\n".join(lines)], env=os.environ, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0, "real false suite must still fail without proof")
        self.assertFalse(path.exists())
        self.assertNotIn("credential-body-canary", result.stdout + result.stderr)
        self.assertNotIn("admission-test-canary", result.stdout + result.stderr)

    def native_fixture(self):
        record = {**self.record(), "schema": "keep-mutation-native-cache-v1", "publisher_id": 53}
        del record["trust"]
        routes = self.routes()
        routes["/projects/70/jobs/100/artifacts/mutation-admission-plan.json"]["original_jobs"] = {
            "suite": ["suite", 0, 1, DIGEST]}
        current = {**pipeline(21, "parent_pipeline"), "sha": SHA}
        routes["/projects/70/pipelines/21"] = current
        routes["/projects/70/pipelines/21/jobs"] = [{"id": 201, "name": "suite", "status": "running",
            "user": {"id": 53, "state": "active"}, "pipeline": current, "allow_failure": False}]
        target = Path(self.tmp.name, ".mutation-receipt/native/suite-0.json")
        target.parent.mkdir(parents=True, exist_ok=True)
        return record, routes, target

    def registry_fixture(self):
        record, routes, target = self.native_fixture()
        raw = (json.dumps(record, sort_keys=True) + "\n").encode()
        version = receipt.registry_version(record)
        base = "/projects/70/packages"
        package = {"id": 30, "name": receipt.REGISTRY, "version": version, "package_type": "generic"}
        routes[base] = [package]
        routes[base + "/30/package_files"] = [{"id": 40, "file_name": "receipt.json",
            "file_sha256": hashlib.sha256(raw).hexdigest(), "pipelines": [pipeline(11, "parent_pipeline")]}]
        routes[base + f"/generic/{receipt.REGISTRY}/{version}/receipt.json"] = (200, raw)
        routes["/projects/70/jobs/101/artifacts/.mutation-receipt/native/suite-0.json"] = (200, raw)
        routes["PUT " + base + f"/generic/{receipt.REGISTRY}/access/access.json"] = (201, b"{}")
        routes["/projects/70"] = (404, b"credential-body-canary")
        return record, routes, target

    def registry_lookup(self, routes, child=True):
        current = {"CI_PIPELINE_SOURCE": "parent_pipeline", "CI_PIPELINE_ID": "21",
                   "PARENT_PIPELINE_ID": "20", "CI_JOB_NAME": "suite"} if child else {"CI_JOB_NAME": "mutation-range"}
        output = io.StringIO()
        with patch.dict(os.environ, current), gitlab(routes) as seen, contextlib.redirect_stdout(output):
            found = receipt.registry_lookup({"suite": {"digest": DIGEST, "shards": [0], "total": 1}}, child)
        self.assertNotIn("credential-body-canary", output.getvalue())
        self.assertNotIn("admission-test-canary", output.getvalue())
        return found, seen

    def test_registry_cross_runner_requires_exact_artifact_and_file_provenance(self):
        record, routes, target = self.registry_fixture()
        found, seen = self.registry_lookup(routes)
        self.assertEqual(found["suite"][0], {**record, "registry": {"package_id": 30, "version": receipt.registry_version(record)}})
        self.assertFalse(target.exists(), "registry bytes must not enter the native cache trust boundary")
        self.assertTrue(any("jobs/101/artifacts/" in p for p in seen))
        self.assertFalse(any("/members/" in p or "/repository/" in p or p == "/projects/70" for p in seen))

    def test_registry_ambiguous_replaced_foreign_or_unreadable_proof_runs_suite(self):
        for case in ("duplicate-file", "duplicate-package", "hash", "artifact", "pipeline", "publisher",
                     "foreign", "foreign-origin", "consumer", "failed", "optional", "expired", "plan", "role", "api"):
            with self.subTest(case=case):
                record, routes, _ = self.registry_fixture()
                files = routes["/projects/70/packages/30/package_files"]
                if case == "duplicate-file": files.append(copy.deepcopy(files[0]))
                elif case == "duplicate-package": routes["/projects/70/packages"].append(copy.deepcopy(routes["/projects/70/packages"][0]))
                elif case == "hash": files[0]["file_sha256"] = "0" * 64
                elif case == "artifact": routes["/projects/70/jobs/101/artifacts/.mutation-receipt/native/suite-0.json"] = (200, b"credential-body-canary")
                elif case == "pipeline": files[0]["pipelines"][0]["id"] = 999
                elif case == "publisher": files[0]["pipelines"][0]["user"]["id"] = 54
                elif case == "foreign": routes["/projects/70/packages"][0]["name"] = "other-project"
                elif case == "foreign-origin": files[0]["pipelines"][0]["project_id"] = 71
                elif case == "consumer": record["action"] = "reused"
                elif case == "failed": routes["/projects/70/pipelines/11/jobs"][0]["status"] = "failed"
                elif case == "optional": routes["/projects/70/pipelines/11/jobs"][0]["allow_failure"] = True
                elif case == "expired": routes["/projects/70/pipelines/11/jobs"][0]["finished_at"] = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
                elif case == "plan": routes["/projects/70/jobs/100/artifacts/mutation-admission-plan.json"]["original_jobs"] = {}
                elif case == "role": routes["PUT /projects/70/packages/generic/" + receipt.REGISTRY + "/access/access.json"] = (403, b"credential-body-canary")
                elif case == "api": routes["/projects/70/packages/30/package_files"] = (500, b"credential-body-canary")
                if case == "consumer":
                    raw = (json.dumps(record, sort_keys=True) + "\n").encode()
                    routes["/projects/70/packages/generic/" + receipt.REGISTRY + "/" + receipt.registry_version(record) + "/receipt.json"] = (200, raw)
                    files[0]["file_sha256"] = hashlib.sha256(raw).hexdigest()
                    routes["/projects/70/jobs/101/artifacts/.mutation-receipt/native/suite-0.json"] = (200, raw)
                self.assertEqual(self.registry_lookup(routes)[0], {})

    def test_registry_discovery_preserves_original_named_jobs_and_revalidates(self):
        record, routes, _ = self.registry_fixture()
        routes["/projects/70/pipelines/20/jobs"] = [{"id": 201, "name": "mutation-range", "status": "running",
            "allow_failure": False, "user": {"id": 53, "state": "active"},
            "pipeline": {**pipeline(20, "api"), "sha": SHA}}]
        found, _ = self.registry_lookup(routes, child=False)
        self.assertIn("suite", found)
        config = {"suite": {"stage": "post-review", "script": ["exit 1"], "resource_group": "heavy"}}
        rendered = yaml.safe_load(gen.render(config, ["suite"], digests={"suite": DIGEST}, batch=True, reuse=found))
        self.assertEqual(rendered["suite"]["tags"], ["ci-fast"])
        self.assertNotIn("resource_group", rendered["suite"])
        plan = Path(self.tmp.name, receipt.PLAN)
        plan.write_text(json.dumps([found["suite"][0]]))
        current = {"CI_PIPELINE_SOURCE": "parent_pipeline", "CI_PIPELINE_ID": "21",
                   "PARENT_PIPELINE_ID": "20", "CI_JOB_NAME": "suite"}
        with patch.dict(os.environ, current), gitlab(routes):
            receipt.verify(plan, ("suite", 0, 1, DIGEST))
        routes["/projects/70/packages/30/package_files"] = []
        with patch.dict(os.environ, current), gitlab(routes):
            with self.assertRaises(receipt.Unavailable):
                receipt.verify(plan, ("suite", 0, 1, DIGEST))
        self.assertFalse(Path(self.tmp.name, ".mutation-receipt/consumer-suite-0.json").exists())

    def test_registry_generated_entry_skips_only_proven_body_and_never_promotes_consumer(self):
        for valid in (True, False):
            with self.subTest(valid=valid):
                record, routes, target = self.registry_fixture()
                target.unlink(missing_ok=True)
                if not valid:
                    routes["/projects/70/packages/30/package_files"][0]["file_sha256"] = "0" * 64
                marker = Path(self.tmp.name, "registry-body")
                marker.unlink(missing_ok=True)
                config = {"suite": {"stage": "post-review", "script": ['printf executed > "$CI_PROJECT_DIR/registry-body"']}}
                child = yaml.safe_load(gen.render(config, ["suite"], digests={"suite": DIGEST}, batch=True))
                job = child["suite"]
                current = {"CI_PIPELINE_SOURCE": "parent_pipeline", "CI_PIPELINE_ID": "21",
                           "PARENT_PIPELINE_ID": "20", "CI_JOB_NAME": "suite", "PATH": "/opt/homebrew/bin:/usr/bin:/bin"}
                with patch.dict(os.environ, current), gitlab(routes) as seen:
                    result = subprocess.run(["sh", "-ec", "\n".join(job["before_script"] + job["script"])],
                                            cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(marker.exists(), not valid)
                if valid:
                    self.assertFalse(target.exists())
                    proof = json.loads(Path(self.tmp.name, ".mutation-receipt/consumer-suite-0.json").read_text())
                    self.assertEqual(proof["producers"][0]["job_id"], 101)
                    self.assertFalse(any(p.endswith("/receipt.json") and p.startswith("PUT ") for p in seen))
                self.assertNotIn("credential-body-canary", result.stdout + result.stderr)
                self.assertNotIn("admission-test-canary", result.stdout + result.stderr)

    def test_registry_publication_matches_original_artifact_and_permission_failure_keeps_success(self):
        record, routes, target = self.registry_fixture()
        current = {"CI_PIPELINE_SOURCE": "parent_pipeline", "CI_PIPELINE_ID": "21",
                   "PARENT_PIPELINE_ID": "20", "CI_JOB_NAME": "suite"}
        original = {**record, "sha": SHA, "root_pipeline_id": 20, "pipeline_id": 21, "job_id": 201}
        path = "/projects/70/packages/generic/" + receipt.REGISTRY + "/" + receipt.registry_version(original) + "/receipt.json"
        uploaded = []
        routes["PUT " + path] = lambda raw: (uploaded.append(raw) or (201, b"{}"))
        with patch.dict(os.environ, current), gitlab(routes):
            receipt.publish("suite", DIGEST)
        self.assertEqual(uploaded, [target.read_bytes()])
        self.assertEqual(json.loads(uploaded[0])["job_id"], 201)
        routes["PUT " + path] = (403, b"credential-body-canary")
        output = io.StringIO()
        with patch.dict(os.environ, current), gitlab(routes), contextlib.redirect_stdout(output):
            receipt.publish("suite", DIGEST)
        self.assertNotIn("credential-body-canary", output.getvalue())
        self.assertNotIn("admission-test-canary", output.getvalue())

    def native_consume(self, record, routes, target, shard=0, total=1):
        target.write_text(json.dumps(record))
        output = io.StringIO()
        with patch.dict(os.environ, {"CI_PIPELINE_SOURCE": "parent_pipeline", "CI_PIPELINE_ID": "21",
                                    "PARENT_PIPELINE_ID": "20", "CI_JOB_NAME": receipt.job_name("suite", shard, total),
                                    "CI_NODE_INDEX": str(shard), "CI_NODE_TOTAL": str(total)}), \
                gitlab(routes) as seen, contextlib.redirect_stdout(output):
            result = receipt.consume_native("suite", DIGEST)
        self.assertNotIn("credential-body-canary", output.getvalue())
        self.assertNotIn("admission-test-canary", output.getvalue())
        return result, seen

    def test_native_cache_bad_record_never_leaks_content(self):
        record, routes, target = self.native_fixture()
        record["unexpected"] = "credential-body-canary"
        self.assertFalse(self.native_consume(record, routes, target)[0])

    def test_native_cache_cross_runner_uses_supported_metadata_and_keeps_original_ref(self):
        record, routes, target = self.native_fixture()
        ok, seen = self.native_consume(record, routes, target)
        self.assertTrue(ok)
        self.assertTrue(all("/jobs/" not in p or "/artifacts/" in p for p in seen), seen)
        self.assertFalse(any("/members/" in p or "/repository/" in p or p == "/projects/70" for p in seen))
        proof = json.loads(Path(self.tmp.name, ".mutation-receipt/consumer-suite-0.json").read_text())
        self.assertEqual(proof["producers"], [record])
        self.assertEqual(json.loads(target.read_text()), record, "forwarding cannot relabel a consumer as producer")

    def test_native_cache_bad_scope_digest_shard_or_unreadable_producer_runs_body(self):
        for change in ({"project_id": 71}, {"project_path": "other/project"}, {"digest": "e" * 64},
                       {"ref": "other"}, {"purpose": "other"}, {"shard": 1}, {"publisher_id": 54},
                       {"schema": "keep-mutation-job-consumer-v1"}, {"sha": SHA}, {"job_id": 999}):
            with self.subTest(change=change):
                record, routes, target = self.native_fixture()
                self.assertFalse(self.native_consume({**record, **change}, routes, target)[0])
        for path, value in (("/projects/70/pipelines/11/jobs", (403, b"credential-body-canary")),
                            ("/projects/70/pipelines/11/jobs", []),
                            ("/projects/70/jobs/100/artifacts/mutation-admission-plan.json", {})):
            with self.subTest(path=path, value=value):
                record, routes, target = self.native_fixture()
                routes[path] = value
                self.assertFalse(self.native_consume(record, routes, target)[0])

    def test_native_cache_parallel_and_publisher_boundary(self):
        record, routes, target = self.native_fixture()
        record.update(shard=2, total=4)
        target = target.with_name("suite-2.json")
        routes["/projects/70/pipelines/11/jobs"][0]["name"] = "suite 2/4"
        routes["/projects/70/pipelines/21/jobs"][0]["name"] = "suite 2/4"
        plan = routes["/projects/70/jobs/100/artifacts/mutation-admission-plan.json"]
        plan.update(jobs=["suite 2/4"], original_jobs={"suite 2/4": ["suite", 2, 4, DIGEST]})
        self.assertTrue(self.native_consume(record, routes, target, shard=2, total=4)[0])
        routes["/projects/70/pipelines/20"]["user"] = {"id": 54, "state": "active"}
        self.assertFalse(self.native_consume(record, routes, target, shard=2, total=4)[0])
        for change in ({"status": "failed"}, {"allow_failure": True},
                       {"user": {"id": 54, "state": "active"}},
                       {"finished_at": (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()}):
            with self.subTest(change=change):
                record, routes, target = self.native_fixture()
                routes["/projects/70/pipelines/11/jobs"][0].update(change)
                self.assertFalse(self.native_consume(record, routes, target)[0])

    def test_native_cache_generated_entry_skips_body_only_after_verification(self):
        for valid in (True, False):
            with self.subTest(valid=valid):
                record, routes, target = self.native_fixture()
                if not valid:
                    record["digest"] = "e" * 64
                target.write_text(json.dumps(record))
                marker = Path(self.tmp.name, "body")
                marker.unlink(missing_ok=True)
                config = {"suite": {"stage": "post-review", "script": [
                    'printf executed > "$CI_PROJECT_DIR/body"']}}
                child = yaml.safe_load(gen.render(config, ["suite"], digests={"suite": DIGEST}, batch=True))
                job = child["suite"]
                self.assertEqual(job["cache"][-1]["paths"], [".mutation-receipt/native/"])
                self.assertEqual(len(job["cache"]), 1)
                with patch.dict(os.environ, {"KEEP_MUTATION_PURPOSE": "another-consumer"}):
                    other = yaml.safe_load(gen.render(config, ["suite"], digests={"suite": DIGEST}, batch=True))
                self.assertNotEqual(job["cache"][-1]["key"], other["suite"]["cache"][-1]["key"])
                # Even a matching legacy hash cannot bypass native scope verification.
                Path(self.tmp.name, ".mutation-receipt/suite-0").write_text(DIGEST + "\n")
                with patch.dict(os.environ, {"CI_PIPELINE_SOURCE": "parent_pipeline", "CI_PIPELINE_ID": "21",
                        "PARENT_PIPELINE_ID": "20", "CI_JOB_NAME": "suite",
                        "PATH": "/opt/homebrew/bin:/usr/bin:/bin"}), gitlab(routes):
                    result = subprocess.run(["sh", "-ec", "\n".join(job["before_script"] + job["script"])],
                                            cwd=ROOT, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(marker.exists(), not valid)
                saved = json.loads(target.read_text())
                self.assertEqual(saved["job_id"], 101 if valid else 201)
                self.assertNotIn("admission-test-canary", result.stdout + result.stderr)
                self.assertNotIn("credential-body-canary", result.stdout + result.stderr)

    def test_published_receipt_is_artifact_after_body_not_merely_cache_or_stdout(self):
        config = {"suite": {"stage": "post-review", "script": ["false"],
                            "artifacts": {"when": "always", "paths": ["existing-proof.json"]}}}
        child = yaml.safe_load(gen.render(config, ["suite"], digests={"suite": DIGEST}, batch=True))
        job = child["suite"]
        self.assertIn("existing-proof.json", job["artifacts"]["paths"])
        self.assertIn(".mutation-receipt/*.json", job["artifacts"]["paths"])
        self.assertIn("mutation-job-receipt.py publish", job["script"][-1])
        with patch.dict(os.environ, {"CI_PIPELINE_SOURCE": "parent_pipeline", "PARENT_PIPELINE_ID": "10",
                                     "CI_JOB_ID": "101", "CI_PIPELINE_ID": "11", "CI_JOB_NAME": "suite"}):
            result = subprocess.run(["sh", "-ec", "\n".join(job["script"])], env=os.environ,
                                    capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list(Path(self.tmp.name).glob(".mutation-receipt/*.json")))


if __name__ == "__main__":
    unittest.main()
