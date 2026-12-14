#!/usr/bin/env python3
"""Binding/command tests; fixture observations are not native acceptance."""
import copy
import importlib.util
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("canary", ROOT / "scripts/mutation-canary.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)


# Jobs whose apk line gains nodejs relative to the base (see test_internal_api_jobs_install_node).
NODE_JOBS = {
    "runner-enroll-mutations", "mesh-ui-mutations", "public-hygiene-mutations",
    "builtin-mutations", "approvals-mutations", "deploy-api-mutations", "mesh-mutations",
    "meshgate-mutations", "mesh-hierarchy-mutations", "mesh-metadata-mutations", "dispatch-mutations",
    "carrier-verify-mutations", "console-exec-predicate-mutations", "oidc-mutations",
    "identity-mutations",
}


def without_editor_python(job, rotation_race=False):
    """The job with the mutation editor's python3 taken out of its install lines.

    Only a whole install line of the exact shape test_ci_config.py accepts
    (editor_install_line: the command and bare package names, no prefix, no
    suffix) changes; any other line, `exit 0; apk add ... python3` included,
    stays as written and so differs from the base. A line left installing
    nothing is dropped, and so is nodejs riding with python3 on such a new line
    (a job whose script reaches internal/api must install node with any apk
    line: see test_internal_api_jobs_install_node). An emptied before_script
    goes. The rotation race baseline may additionally gain build-base in its
    exact install line; test_ci_config.py requires that toolchain.
    """
    from test_ci_config import editor_install_line
    lines = job.get("before_script")
    if not isinstance(lines, list):
        return job
    kept = []
    for line in lines:
        if rotation_race and line == "apk add --no-cache build-base python3 nodejs":
            line = "apk add --no-cache python3 nodejs"
        install = editor_install_line(line)
        if install is None or "python3" not in install[1]:
            kept.append(line)
            continue
        command, packages = install
        rest = [p for p in packages if p != "python3"]
        if [p for p in rest if p != "nodejs"]:
            kept.append(" ".join([command] + rest))
    job = dict(job)
    if kept:
        job["before_script"] = kept
    else:
        del job["before_script"]
    return job


def expanded_selftests_script(config):
    """Expand only the fully validated dispatcher job into its original commands."""
    from test_ci_config import SELFTESTS, check_selftests_job
    check_selftests_job(config)
    return list(SELFTESTS)


class GuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        (cls.root / "scripts").mkdir()
        for name in ("mutation-select.py", "mutation-select.map"):
            shutil.copyfile(ROOT / "scripts" / name, cls.root / "scripts" / name)
        for f in (ROOT / "scripts").glob("*mutations.sh"):
            shutil.copyfile(f, cls.root / "scripts" / f.name)
        (cls.root / "internal/carriers").mkdir(parents=True)
        leaf = cls.root / "internal/carriers/repo.go"
        leaf.write_text("package carriers\n")
        def git(*args):
            return subprocess.check_output(["git", *args], cwd=cls.root, stderr=subprocess.DEVNULL).decode().strip()
        git("init", "-q")
        git("add", ".")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "base")
        cls.base = git("rev-parse", "HEAD")
        leaf.write_text("package carriers\n// leaf change\n")
        git("add", ".")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "leaf")
        cls.head = git("rev-parse", "HEAD")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.root_patch = patch.object(c, "ROOT", self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.artifact_patch = patch.object(c, "ARTIFACT", self.root / "mutation-canary.json")
        self.artifact_patch.start()
        self.addCleanup(self.artifact_patch.stop)
        self.bind_report()

    def bind_report(self):
        ms = c.selector()
        mapping = ms.Map((self.root / "scripts/mutation-select.map").read_text())
        # Real map and real select(), with a deliberately small graph fixture.
        packages = {r.removesuffix("/..."): {"dir": r.removesuffix("/..."), "imports": [], "tests": []}
                    for v in mapping.scripts.values() for r in v["roots"]}
        packages["internal/carriers"] = {"dir": "internal/carriers", "imports": [], "tests": []}
        selected, skipped = ms.select(["internal/carriers/repo.go"], packages, mapping)
        p = ms.provenance(self.base, self.head, self.root / "scripts/mutation-select.map")
        source = p["working_tracked_sha256"]
        graph = {"status": "observed", "packages": packages, "sha256": c.canonical(packages),
                 "listing": {"status": "observed", "exit_code": 0, "source_binding_status": "observed-stable",
                 "source_before_sha256": source, "source_after_sha256": source,
                 "argv": ["go", "list", "-json", "./..."], "version": "go version go1.25.14 linux/amd64",
                 "binary_sha256": "a" * 64,
                 "target": {"GOOS": "linux", "GOARCH": "amd64", "GOFLAGS": "-buildvcs=false", "CGO_ENABLED": "0"}}}
        self.report = {"mode": "graph", "all": False, "changed": ["internal/carriers/repo.go"],
                       "selected": selected, "skipped": skipped, "provenance": p, "graph": graph}
        self.d = {"schema": "keep-tenancy-canary-v1", "project_id": 70, "mr_iid": 999,
                  "head": self.head, "base": self.base, "merge_base": p["merge_base"],
                  "source_tree": p["source_tree"], "working_tracked_sha256": source,
                  "map_sha256": p["map_sha256"], "selector_sha256": p["selector_sha256"],
                  "mutation_inventory_sha256": p["mutation_inventory_sha256"],
                  "graph_sha256": graph["sha256"], "go_binary_sha256": "a" * 64,
                  "go_version": graph["listing"]["version"], "omitted_jobs": ["tenancy-mutations"],
                  "full_reference": {"sha": self.head, "pipeline_id": 100, "status": "success"}}
        self.context = {"KEEP_MUTATION_CANARY": json.dumps(self.d), "CI_PIPELINE_SOURCE": "merge_request_event",
                        "CI_PROJECT_ID": "70", "CI_MERGE_REQUEST_IID": "999", "CI_PIPELINE_ID": "101",
                        "CI_MERGE_REQUEST_EVENT_TYPE": "detached", "CI_DEFAULT_BRANCH": "main",
                        "CI_COMMIT_SHA": self.head, "CI_MERGE_REQUEST_DIFF_BASE_SHA": self.base,
                        "CI_JOB_NAME": "tenancy-mutations 1/2", "CI_NODE_TOTAL": "2", "CI_NODE_INDEX": "1"}


    def eligible(self, context):
        try:
            c.validate(c.descriptor(context), self.report, context)
            return True
        except Exception:
            return False

    def shell(self, line, context=None, missing_cmp=False):
        import yaml
        block = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text())["tenancy-mutations"]["script"][0]
        artifact = self.root / "mutation-canary.decision"
        if line is None:
            artifact.unlink(missing_ok=True)
        else:
            artifact.write_text(line)
        tools = self.root / "test-bin"
        tools.mkdir(exist_ok=True)
        fake = tools / "timeout"
        fake.write_text("#!/bin/sh\nprintf '%s\\n' \"$MUTATION_SHARD_INDEX/$MUTATION_SHARD_TOTAL $*\" > \"$FAKE_TRACE\"\nexit 7\n")
        fake.chmod(0o755)
        trace = self.root / "command.trace"
        trace.unlink(missing_ok=True)
        # The runner's own pipeline variables (schedule: CI_COMMIT_BRANCH=main)
        # must not decide what the shell block under test sees.
        base_env = {k: v for k, v in os.environ.items() if k not in ("KEEP_FULL_CI", "CI_COMMIT_BRANCH")}
        run_env = dict(base_env, CI_COMMIT_BRANCH="fixture-branch")
        run_env.update(context or self.context)
        run_env.update(PATH=str(tools) + ("" if missing_cmp else os.pathsep + os.environ["PATH"]), FAKE_TRACE=str(trace))
        result = subprocess.run(["/bin/sh", "-eu", "-c", block], cwd=self.root, env=run_env, capture_output=True, text=True)
        return result, trace.read_text() if trace.exists() else None

    def line(self):
        return f"KEEP_TENANCY_CANARY_V1 OMIT 101 {self.head} 999 tenancy-mutations\n"

    def test_actual_map_selector_and_shell_omit_complete_body_on_all_four_shards(self):
        self.assertTrue(self.eligible(self.context))
        for index in range(1, 3):
            context = dict(self.context, CI_NODE_INDEX=str(index), CI_JOB_NAME=f"tenancy-mutations {index}/2")
            result, trace = self.shell(self.line(), context)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIsNone(trace)
            self.assertIn("no tenancy tests executed", result.stdout)

    def test_rebound_larger_inventory_cannot_omit(self):
        self.assertTrue(self.eligible(self.context))
        # All hashes and observations describe the larger, clean checkout;
        # only the exact inventory pin must prevent an omission.
        with tempfile.TemporaryDirectory() as tmp:
            self.root = Path(tmp) / "tree"
            shutil.copytree(type(self).root, self.root)
            with patch.object(c, "ROOT", self.root):
                mapping = self.root / "scripts/mutation-select.map"
                mapping.write_text(mapping.read_text() + "\nscript extra roots=internal/carriers\n")
                (self.root / "scripts/check-extra-mutations.sh").write_text("#!/bin/sh\nexit 0\n")
                leaf = self.root / "internal/carriers/repo.go"
                leaf.write_text("package carriers\n")

                def commit():
                    subprocess.run(["git", "add", "."], cwd=self.root, check=True, capture_output=True)
                    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                                    "commit", "-qm", "fixture"], cwd=self.root, check=True, capture_output=True)
                    return c.git("rev-parse", "HEAD")

                self.base = commit()
                leaf.write_text("package carriers\n// another leaf change\n")
                self.head = commit()
                self.bind_report()
                self.assertFalse(self.eligible(self.context))

    def test_rebound_map_count_security_zone_and_tenancy_selection_fail_closed(self):
        original = (self.root / "scripts/mutation-select.map").read_text()
        cases = {
            "one-suite-removed": (re.sub(r"^script rotation-history .*\n", "", original, flags=re.M),
                          "check-rotation-history-mutations.sh"),
            "one-suite-added": (original + "\nscript unknown roots=internal/rotation\n",
                          "check-unknown-mutations.sh"),
            "changed-always": (original.replace("roots=pkg/fingerprint always", "roots=pkg/fingerprint"), None),
            "tenancy-selected": (re.sub(r"^script tenancy +roots=.*$",
                                       "script tenancy roots=internal/carriers", original, flags=re.M), None),
        }
        for name, (mapping, script) in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "repo"
                shutil.copytree(self.root, root)
                def git(*args):
                    return subprocess.check_output(["git", *args], cwd=root,
                                                   stderr=subprocess.DEVNULL).decode().strip()
                (root / "scripts/mutation-select.map").write_text(mapping)
                if name == "one-suite-removed":
                    (root / "scripts" / script).unlink()
                elif name == "one-suite-added":
                    (root / "scripts" / script).write_text("#!/bin/sh\nexit 0\n")
                git("add", "scripts")
                git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", "map variant")
                base = git("rev-parse", "HEAD")
                (root / "internal/carriers/repo.go").write_text("package carriers\n// rebound leaf\n")
                git("add", "internal/carriers/repo.go")
                git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", "leaf variant")
                # Bind every digest and selection to the altered, clean checkout:
                # these controls must fail beyond the provenance checks.
                with patch.object(self, "root", root), patch.object(c, "ROOT", root), \
                     patch.object(self, "base", base), patch.object(self, "head", git("rev-parse", "HEAD")):
                    self.bind_report()
                    self.assertFalse(self.eligible(self.context))

    def test_context_negative_guards_run_original_body(self):
        cases = {"KEEP_MUTATION_CANARY": "", "CI_PROJECT_ID": "71", "CI_MERGE_REQUEST_IID": "998",
                 "CI_PIPELINE_SOURCE": "schedule", "CI_MERGE_REQUEST_EVENT_TYPE": "merged_result",
                 "CI_COMMIT_BRANCH": "main", "KEEP_FULL_CI": "1", "CI_COMMIT_SHA": "0" * 40,
                 "CI_MERGE_REQUEST_DIFF_BASE_SHA": "0" * 40, "CI_PIPELINE_ID": "100"}
        for key, value in cases.items():
            with self.subTest(key=key):
                context = dict(self.context, **{key: value})
                self.assertFalse(self.eligible(context))

    def test_wrong_descriptor_and_security_or_mixed_job_requests_fall_back(self):
        for key in ("head", "base", "merge_base", "source_tree", "working_tracked_sha256", "map_sha256",
                    "selector_sha256", "mutation_inventory_sha256", "graph_sha256", "go_binary_sha256"):
            with self.subTest(key=key):
                d = dict(self.d, **{key: "0" * len(self.d[key])})
                self.assertFalse(self.eligible(dict(self.context, KEEP_MUTATION_CANARY=json.dumps(d))))
        for jobs in (["sealer-mutations"], ["builtin-mutations"], ["intake-browser"], ["tenancy-mutations", "carriers-mutations"]):
            d = dict(self.d, omitted_jobs=jobs)
            self.assertFalse(self.eligible(dict(self.context, KEEP_MUTATION_CANARY=json.dumps(d))))

    def test_corrupt_missing_unknown_all_selected_and_shared_reports_fall_back(self):
        modifications = [lambda r: r.update(mode="all", all=True),
                         lambda r: r["graph"].update(status="unknown"),
                         lambda r: r["graph"]["listing"].update(status="error"),
                         lambda r: r["graph"]["listing"].update(source_binding_status="unknown"),
                         lambda r: r["graph"]["listing"]["target"].update(CGO_ENABLED=None),
                         lambda r: r["provenance"].update(input_mode="explicit-files"),
                         lambda r: r.update(changed=[".gitlab-ci.yml"]),
                         lambda r: r["selected"].append({"script": "tenancy", "always": False}),
                         lambda r: r["graph"]["packages"].clear()]
        original = copy.deepcopy(self.report)
        for modify in modifications:
            self.report = copy.deepcopy(original)
            modify(self.report)

            self.assertFalse(self.eligible(self.context))
    def test_source_drift_and_reference_not_exact_cannot_omit(self):
        leaf = self.root / "internal/carriers/repo.go"
        original = leaf.read_bytes()
        try:
            leaf.write_bytes(original + b"// dirty\n")
            self.assertFalse(self.eligible(self.context))
        finally:
            leaf.write_bytes(original)
        for reference in ({"sha": "0" * 40, "pipeline_id": 100, "status": "success"},
                          {"sha": self.head, "pipeline_id": 101, "status": "success"},
                          {"sha": self.head, "pipeline_id": 100, "status": "failed"}):
            d = dict(self.d, full_reference=reference)
            self.assertFalse(self.eligible(dict(self.context, KEEP_MUTATION_CANARY=json.dumps(d))))

    def test_default_prepare_does_not_invoke_go_and_writes_all(self):
        with patch.object(c.subprocess, "run") as invoked:
            c.prepare({})
            invoked.assert_not_called()
        self.assertEqual(c.ARTIFACT.read_text(), "ALL\n")

    def test_prepare_writes_exact_line_only_after_full_validation(self):
        real_run = subprocess.run
        def observed(command, **kwargs):
            if command[0] == sys.executable:
                self.assertIn(self.head, command)
                # Execute the real selector report/CLI and provenance functions;
                # only the Go listing is a documented fixture observation.
                module = c.selector()
                graph = module.Graph(self.report["graph"]["packages"])
                graph.observation = self.report["graph"]["listing"]
                with patch.object(module, "load_graph", return_value=graph):
                    module.main(command[2:])
                return subprocess.CompletedProcess(command, 0)
            return real_run(command, **kwargs)
        with patch.object(c.subprocess, "run", side_effect=observed):
            c.prepare(self.context)
        self.assertEqual(c.ARTIFACT.read_text(), self.line())
        for index in range(1, 3):
            result, trace = self.shell(c.ARTIFACT.read_text(), dict(self.context,
                CI_NODE_INDEX=str(index), CI_JOB_NAME=f"tenancy-mutations {index}/2"))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIsNone(trace)

    def test_missing_corrupt_extra_lines_and_wrong_context_run_original_command(self):
        for line in (None, "ALL\n", "", self.line() + "\n", self.line() + self.line(),
                     self.line().rstrip(), self.line().replace("101", "102"),
                     self.line().replace(self.head, "0" * 40), self.line().replace("999", "998"),
                     self.line().replace("tenancy-mutations", "sealer-mutations"),
                     "$(touch injected)\n"):
            result, trace = self.shell(line)
            self.assertEqual(result.returncode, 7)
            self.assertEqual(trace.strip(), "1/2 -k 10s 19m ./scripts/check-tenancy-mutations.sh")
            self.assertFalse((self.root / "injected").exists())
        for key, value in {"KEEP_MUTATION_CANARY": "", "CI_PIPELINE_SOURCE": "schedule",
                           "CI_JOB_NAME": "builtin-mutations", "CI_NODE_TOTAL": "3", "CI_NODE_INDEX": "5",
                           "CI_COMMIT_BRANCH": "main", "KEEP_FULL_CI": "1"}.items():
            result, trace = self.shell(self.line(), dict(self.context, **{key: value}))
            self.assertEqual(result.returncode, 7)
            self.assertIsNotNone(trace)
        result, trace = self.shell(self.line(), missing_cmp=True)
        self.assertEqual(result.returncode, 7)
        self.assertIsNotNone(trace)

    def test_prepare_selector_failure_is_all(self):
        for failure in (OSError(), subprocess.TimeoutExpired("selector", 90)):
            with patch.object(c.subprocess, "run", side_effect=failure):
                c.prepare(self.context)
            self.assertEqual(c.ARTIFACT.read_text(), "ALL\n")

    def test_selftests_dispatcher_contract_refuses_noop_missing_and_reordered_gates(self):
        import yaml
        config = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text())
        commands = expanded_selftests_script(config)
        self.assertEqual(len(commands), 22)
        self.assertEqual(commands[-1], "python3 scripts/test_rotation_history_mutations.py")
        self.assertEqual(commands[9],
                         "KEEP_JOB_CACHE_REAL_TIMEOUT=1 python3 scripts/test_builtin_job_cache.py")
        for script in (["true"], ["python3 scripts/dispatch_ci_selftests.py"],
                       list(reversed(config["ci-selftests"]["script"]))):
            with self.subTest(script=script):
                broken = copy.deepcopy(config)
                broken["ci-selftests"]["script"] = script
                with self.assertRaises(AssertionError):
                    expanded_selftests_script(broken)

    def test_default_full_and_every_other_gate_config_preserved(self):
        import yaml
        # Compare the merge base with the default branch, never candidate HEAD
        # itself: every job except the two the canary edits must be unchanged.
        base = os.environ.get("CI_MERGE_REQUEST_DIFF_BASE_SHA") or subprocess.check_output(
            ["git", "merge-base", "HEAD", "origin/main"], cwd=ROOT).decode().strip()
        previous = yaml.safe_load(subprocess.check_output(["git", "show",
            f"{base}:.gitlab-ci.yml"], cwd=ROOT))
        current = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text())
        # Validate admission before the comparison normalizes workflow fields.
        from test_ci_config import check_workflow_admission
        check_workflow_admission(current)
        # A stack base can carry the original profile job's GitLab inheritance.
        # Compare its effective parent fields with the explicit YAML form;
        # preserve the exact profile script override and every inherited field.
        profile = previous.get("bb-profile-mutations", {})
        if profile.get("extends") == "identity-mutations":
            self.assertEqual(set(profile), {"extends", "script"})
            previous["bb-profile-mutations"] = dict(
                copy.deepcopy(previous["identity-mutations"]), script=profile["script"])
        # Required invocations are invariants even when their deletion makes
        # the pipeline equal its merge base and skips the diff comparison.
        runner_metadata = "timeout -k 10s 3m ./scripts/check-runner-metadata-mutations.sh"
        metadata_job = "mesh-metadata-mutations"
        self.assertEqual(current[metadata_job]["script"].count(runner_metadata), 1)
        selftest_script = expanded_selftests_script(current)
        # The history baseline needs cgo and an initialized database. Pin the
        # complete setup before normalizing it for the merge-base comparison;
        # every other field of the mutation job remains guarded below.
        rotation_setup = [
            "apk add --no-cache build-base python3 nodejs",
            'export GOCACHE="$(mktemp -d /tmp/keep-gocache.XXXXXXXX)"',
            "go run ./cmd/keep-server migrate up",
        ]
        self.assertEqual(current["rotation-history-mutations"]["before_script"], rotation_setup)
        if current == previous:
            # No change to the pipeline config against the base (a push to the
            # default branch, or an MR that does not touch it): the edits this
            # test expects are already in the base, so there is no diff to guard.
            self.skipTest("pipeline config equals its merge base; nothing to compare")
        previous["rotation-history-mutations"]["before_script"] = rotation_setup
        # Admission changes only its range artifacts/script and the trigger
        # lock. Validate their complete contract before normalizing those
        # exact additions; every other gate field still matches the base.
        from test_ci_config import check_mutation_batch
        check_mutation_batch(current)
        legacy_admission = ('python3 scripts/mutation-batch-admission.py prepare || echo '
                            '"batch admission unavailable; original child retained"')
        for cfg in (current, previous):
            job = copy.deepcopy(cfg["mutation-range"])
            job["script"] = [line for line in job["script"] if line not in {
                legacy_admission, "python3 scripts/mutation-batch-admission.py prepare",
                "python3 scripts/mutation-batch-admission.py guard-head"}]
            job["artifacts"]["paths"] = [path for path in job["artifacts"]["paths"]
                                         if path not in {"mutations.full.yml", "mutation-admission-plan.json",
                                                         "mutation-job-reuse-plan.json"}]
            cfg["mutation-range"] = job
            job = dict(cfg["mutations-batch"])
            job.pop("resource_group", None)
            cfg["mutations-batch"] = job
        # The public-hygiene check asks the merge request API about a merged
        # stack parent with curl and jq (test_ci_config.py pins it):
        # security-hygiene may gain one leading `apk add --no-cache curl jq`
        # line, and the apk lines of the jobs running that check's selftest and
        # mutations may gain a trailing ` curl jq`. Nothing else; the base may
        # already carry them (main does): then both sides drop them.
        hygiene_apk, hygiene_pkgs = "apk add --no-cache curl jq", " curl jq"
        hygiene_jobs = ("ci-selftests", "public-hygiene-mutations")
        self.assertEqual(current["security-hygiene"]["before_script"][0], hygiene_apk)
        self.assertEqual(current["security-hygiene"]["before_script"].count(hygiene_apk), 1)
        for key in hygiene_jobs:
            self.assertTrue(current[key]["before_script"][0].endswith(hygiene_pkgs), key)
        for cfg in (current, previous):
            job = cfg["security-hygiene"]
            cfg["security-hygiene"] = dict(job, before_script=[
                l for l in job.get("before_script", []) if l != hygiene_apk])
            for key in hygiene_jobs:
                job = cfg[key]
                cfg[key] = dict(job, before_script=[
                    l[:-len(hygiene_pkgs)] if l.startswith("apk add ") and l.endswith(hygiene_pkgs) else l
                    for l in job.get("before_script", [])])
        # The mutation batch (test_ci_config.py pins it): a job may open its
        # rules with the batch's `when: never`, and the workflow may carry the
        # batch rule and the pipeline name, each exactly as below. The base may
        # already carry them (main does): then both sides drop them.
        batch_never = {"if": '$KEEP_MUTATION_BATCH == "true"', "when": "never"}
        batch_rule = {"if": '$KEEP_MUTATION_BATCH == "true" && $CI_COMMIT_BRANCH',
                      "variables": {"KEEP_PIPELINE_NAME": "mutation-batch"},
                      "auto_cancel": {"on_new_commit": "none"}}
        self.assertEqual(current["workflow"].get("name"), "$KEEP_PIPELINE_NAME")
        self.assertEqual(current["workflow"]["rules"].count(batch_rule), 1)
        for cfg in (current, previous):
            for key, job in list(cfg.items()):
                if not isinstance(job, dict):
                    continue
                if key == "workflow":
                    # A new dict and list: the YAML anchors share the old ones.
                    cfg[key] = {k: v for k, v in job.items() if k != "name"}
                    cfg[key]["rules"] = [r for r in job.get("rules", []) if r != batch_rule]
                elif isinstance(job.get("rules"), list) and job["rules"][:1] == [batch_never]:
                    cfg[key] = dict(job, rules=job["rules"][1:])
        # The shared mutation editor needs python3 in every mutation job
        # (test_ci_config.py pins it): that package in an install line is the
        # only before_script difference allowed by this normalization; a line
        # left installing nothing goes, and so does an emptied before_script.
        for cfg in (current, previous):
            for key, job in list(cfg.items()):
                if isinstance(job, dict) and (key.endswith("-mutations") or key == "netns-mutation-run"):
                    cfg[key] = without_editor_python(job, rotation_race=key == "rotation-history-mutations")
        # A push to a non-default branch creates no pipeline (test_ci_config.py
        # pins it): the base's open-MR rule and scan-only push rule may be
        # replaced by this one rule, at their place, and the scan-only `when:
        # never` may leave any job's rules. The base may already carry the
        # change (main does): then there is nothing to replace.
        push_never = {"if": '$CI_COMMIT_BRANCH && $CI_PIPELINE_SOURCE == "push"', "when": "never"}
        old_push = [{"if": '$CI_COMMIT_BRANCH && $CI_OPEN_MERGE_REQUESTS && $CI_PIPELINE_SOURCE == "push"',
                     "when": "never"},
                    {"if": '$CI_COMMIT_BRANCH && $CI_PIPELINE_SOURCE == "push"',
                     "variables": {"KEEP_BRANCH_PUSH_SCAN_ONLY": "true"}}]
        scan_only_never = {"if": '$KEEP_BRANCH_PUSH_SCAN_ONLY == "true"', "when": "never"}
        self.assertEqual(current["workflow"]["rules"].count(push_never), 1)
        self.assertNotIn("KEEP_BRANCH_PUSH_SCAN_ONLY", repr(current))
        rules = previous["workflow"]["rules"]
        at = [i for i in range(len(rules) - 1) if rules[i:i + 2] == old_push]
        if at:
            previous["workflow"]["rules"] = rules[:at[0]] + [push_never] + rules[at[0] + 2:]
        for key, job in list(previous.items()):
            if isinstance(job, dict) and isinstance(job.get("rules"), list) and scan_only_never in job["rules"]:
                previous[key] = dict(job, rules=[r for r in job["rules"] if r != scan_only_never])
        # The branch scan's selftest joins secret-scan-scope-selftest, right
        # after the scope selftest, once (test_ci_config.py pins it).
        branch_selftest = "./scripts/check-branch-secret-scan-selftest.sh"
        scope_job = current["secret-scan-scope-selftest"]["script"]
        self.assertEqual(scope_job.count(branch_selftest), 1)
        self.assertEqual(scope_job[scope_job.index(branch_selftest) - 1], "./scripts/check-secret-scan-scope.sh")
        for cfg in (current, previous):
            job = cfg["secret-scan-scope-selftest"]
            cfg["secret-scan-scope-selftest"] = dict(job, script=[l for l in job["script"] if l != branch_selftest])
        # Jobs may move to or from the dedicated mutation runner tag; that tag
        # is the only difference allowed on them (test_ci_config.py pins which).
        for key, job in list(current.items()):
            prev = previous.get(key)
            if not (isinstance(job, dict) and isinstance(prev, dict)):
                continue
            if job.get("tags") == ["keep-mutations"] and "tags" not in prev:
                current[key] = {k: v for k, v in job.items() if k != "tags"}
            elif prev.get("tags") == ["keep-mutations"] and "tags" not in job:
                previous[key] = {k: v for k, v in prev.items() if k != "tags"}
        # A post-review job may gain `dependencies: []` (no earlier artifact,
        # above all not the hour-long image tar; test_ci_config.py pins it).
        # So may rotation-testbed: earlier artifacts in its checkout make the
        # receipt report a dirty tree (test_ci_config.py pins it too).
        for key, job in list(current.items()):
            prev = previous.get(key)
            if (isinstance(job, dict) and isinstance(prev, dict)
                    and (job.get("stage") == "post-review" or key == "rotation-testbed")
                    and job.get("dependencies") == [] and "dependencies" not in prev):
                current[key] = {k: v for k, v in job.items() if k != "dependencies"}
        # A job running a driver that prints through test-result-names.sh may
        # gain python3: the token on its apk line, or one `apk add --no-cache
        # python3` line (test_ci_config.py pins that every such job has it),
        # with nodejs when its driver touches internal/api (pinned below by
        # InternalApiNodeTests).
        filter_drivers = {p.name for p in (ROOT / "scripts").glob("check-*.sh")
                          if "test-result-names.sh" in p.read_text()}
        self.assertTrue(filter_drivers)
        for key, job in list(current.items()):
            prev = previous.get(key)
            if not (isinstance(job, dict) and isinstance(prev, dict)
                    and any(d in line for line in job.get("script", []) for d in filter_drivers)):
                continue
            base_before = prev.get("before_script", [])
            before = [" ".join(w for w in line.split(" ") if w != "python3")
                      if line.startswith("apk add ") and line not in base_before else line
                      for line in job.get("before_script", [])
                      if line not in ("apk add --no-cache python3", "apk add --no-cache nodejs python3")
                      or line in base_before]
            job = {k: v for k, v in job.items() if k != "before_script"}
            if before or "before_script" in prev:
                job["before_script"] = before
            current[key] = job
        # mesh-mutations may change its two time limits (the job timeout and the
        # script `timeout` of the shard command); test_ci_config.py pins the
        # values. Everything else about the job equals the base.
        mm_limit = ("MUTATION_SHARD_INDEX=$CI_NODE_INDEX MUTATION_SHARD_TOTAL=$CI_NODE_TOTAL "
                    "timeout -k 10s {} ./scripts/check-mesh-mutations.sh")
        self.assertEqual(current["mesh-mutations"]["timeout"], "35m")
        self.assertIn(mm_limit.format("30m"), current["mesh-mutations"]["script"])
        for cfg in (current, previous):
            job = cfg["mesh-mutations"]
            job = {k: v for k, v in job.items() if k != "timeout"}
            job["script"] = ["<shard command>" if line in (mm_limit.format("15m"), mm_limit.format("30m"))
                             else line for line in job["script"]]
            cfg["mesh-mutations"] = job
        # A postgres service may gain or lose its start-up `command` (the
        # fsync=off flags, pinned by check-ci-postgres-fsync.sh); nothing else
        # about a service is allowed to differ.
        service_commands = {key: [sv.get("command") for sv in job.get("services", []) if isinstance(sv, dict)]
                            for key, job in current.items() if isinstance(job, dict)}
        for cfg in (current, previous):
            for job in cfg.values():
                if isinstance(job, dict):
                    job["services"] = [
                        {k: v for k, v in svc.items() if k != "command"}
                        if isinstance(svc, dict) and str(svc.get("name", "")).startswith("postgres:") else svc
                        for svc in job.get("services", [])] or job.get("services")
                    if job["services"] is None:
                        del job["services"]
        # The heavy shared-pool jobs may join their fan-out-cap resource group;
        # that key, with exactly this value, is the only difference allowed on
        # them (test_ci_config.py pins the groups).
        for key, group in {"w3-stubs": "keep-w3-stubs", "mesh-rotation-e2e": "keep-mesh-rotation-e2e",
                           "targets-loaders": "keep-targets-loaders", "e2e-w2": "keep-e2e-w2"}.items():
            self.assertEqual(current[key].get("resource_group"), group, key)
            current[key] = {k: v for k, v in current[key].items() if k != "resource_group"}
            previous[key] = {k: v for k, v in previous[key].items() if k != "resource_group"}
        # e2e-w2 also carries the apt diagnostics: DEBIAN_FRONTEND and a bounded
        # `apt-get install` that dumps `ps -ef` and the apt term.log on a hang
        # replace the plain install line. Everything else equals the base.
        e2e, e2e_prev = current["e2e-w2"], previous["e2e-w2"]
        self.assertEqual(e2e["variables"].get("DEBIAN_FRONTEND"), "noninteractive")
        install = e2e["before_script"][0]
        for needle in ("apt-get update", "timeout 300 apt-get install -y --no-install-recommends "
                       "chromium curl ca-certificates xz-utils", "ps -ef", "/var/log/apt/term.log", "exit 1"):
            self.assertIn(needle, install, needle)
        self.assertEqual(e2e["before_script"][1:], e2e_prev["before_script"][1:], "e2e-w2 before_script")
        current["e2e-w2"] = {k: v for k, v in e2e.items() if k not in ("variables", "before_script")}
        previous["e2e-w2"] = {k: v for k, v in e2e_prev.items() if k not in ("variables", "before_script")}
        # The base may already carry DEBIAN_FRONTEND (shared-pool cap commit).
        self.assertEqual({k: v for k, v in e2e["variables"].items() if k != "DEBIAN_FRONTEND"},
                         {k: v for k, v in e2e_prev["variables"].items() if k != "DEBIAN_FRONTEND"},
                         "e2e-w2 variables")
        def rules_only_gain_paths(job, prev, key):
            # A merge-request rule may only gain `changes` paths, never lose
            # one: more triggers, the same gate.
            rules, prev_rules = job.pop("rules", []), prev.pop("rules", [])
            self.assertEqual(len(rules), len(prev_rules), key)
            for rule, prev_rule in zip(rules, prev_rules):
                rule, prev_rule = dict(rule), dict(prev_rule)
                paths, prev_paths = rule.pop("changes", []), prev_rule.pop("changes", [])
                self.assertEqual(rule, prev_rule, key)
                self.assertTrue(set(prev_paths) <= set(paths), key)

        def only_gains_postgres(job, prev, key):
            # A merge-request gate whose tests need a real database may gain
            # one throwaway postgres:17 service and the variables naming it,
            # nothing else: a test that would skip without a database now runs.
            if "services" in prev or "services" not in job:
                return
            services, variables = job.pop("services"), job.pop("variables", {})
            self.assertEqual([{k: v for k, v in sv.items() if k != "command"} for sv in services],
                             [{"name": "postgres:17", "alias": "postgres"}], key)
            self.assertEqual(prev.pop("variables", {}), {}, key)
            self.assertEqual(set(variables), {"POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD", "KEEP_DATABASE_URL"}, key)
            self.assertTrue(variables["KEEP_DATABASE_URL"].startswith("postgres://keep:keep@postgres:5432/keep?"), key)  # pragma: allowlist secret

        # The mesh plugin's mutation script moved out of mesh-plugin into the
        # sharded mesh-plugin-mutations (pinned by test_ci_config.py): dropping
        # that one line is the only script change allowed on mesh-plugin.
        mesh_mutations = "./scripts/check-mesh-plugin-mutations.sh"
        self.assertFalse([l for l in current["mesh-plugin"]["script"] if mesh_mutations in l])
        self.assertTrue([l for l in current["mesh-plugin-mutations"]["script"] if mesh_mutations in l])
        previous["mesh-plugin"] = dict(previous["mesh-plugin"])
        previous["mesh-plugin"]["script"] = [
            l for l in previous["mesh-plugin"]["script"] if mesh_mutations not in l]
        # Console sign-in browser mutations run in their own job,
        # console-login-browser-mutations (pinned by test_ci_config.py): the four
        # browser suites outgrew the 30m of intake-browser-mutations. Dropping that
        # one line is the only script change allowed on intake-browser-mutations.
        console_login = "./scripts/check-console-login-browser-mutations.sh"
        self.assertNotIn(console_login, current["intake-browser-mutations"]["script"])
        self.assertEqual(current["console-login-browser-mutations"]["script"], [console_login])
        previous["intake-browser-mutations"] = dict(previous["intake-browser-mutations"])
        previous["intake-browser-mutations"]["script"] = [
            l for l in previous["intake-browser-mutations"]["script"] if l != console_login]

        # Lifecycle now has an isolated job. Preserve both exact commands and
        # normalize only its former placement in an older stack base.
        device = "timeout -k 10s 19m ./scripts/check-bb-device-mutations.sh"
        identity = "timeout -k 10s 19m ./scripts/check-identity-mutations.sh"
        self.assertEqual(current["identity-mutations"]["script"], [identity])
        self.assertEqual(current["bb-device-mutations"]["script"], [device])
        job = previous["identity-mutations"]
        if job["script"] == [identity, device]:
            previous["identity-mutations"] = dict(job, script=[identity])
        # Runner inventory shares the metadata job's PostgreSQL setup. Keep
        # every existing command and field; allow exactly its bounded suite.
        previous[metadata_job] = dict(previous[metadata_job])
        previous[metadata_job]["script"] = list(previous[metadata_job]["script"])
        if runner_metadata not in previous[metadata_job]["script"]:
            previous[metadata_job]["script"].append(runner_metadata)

        def same(name, skip_keys=()):
            self.assertEqual({k: v for k, v in current[name].items() if k not in skip_keys},
                             {k: v for k, v in previous[name].items() if k not in skip_keys}, name)

        def node_apk_only(name):
            before, base_before = current[name]["before_script"], previous[name]["before_script"]
            self.assertEqual(len(before), len(base_before), name)
            for line, base_line in zip(before, base_before):
                if base_line.startswith("apk add ") and "nodejs" not in base_line.split():
                    self.assertIn(line, (base_line, base_line + " nodejs"), name)
                else:
                    self.assertEqual(line, base_line, name)

        # Device issuance has its own bounded job; keep its driver intact while
        # the identity job retains its existing commands below.
        self.assertEqual(current["bb-device-mutations"]["script"],
                         ["timeout -k 10s 19m ./scripts/check-bb-device-mutations.sh"])

        # The light security and lint gates may move between the shared runner,
        # the fast lane and the burst pool; that tag is the only difference
        # allowed on them.
        pools = (None, ["ci-fast"], ["ci-burst"], ["docker", "ci-burst"])
        fast_lane = {"secret-scan-scope-selftest", "security-hygiene",
                     "golangci-lint", "ci-selftests"}
        directives = "./scripts/check-lint-directives.sh"
        # No mutation job on a merge request, whatever the base carries: the
        # loop below walks the base's keys, so a job the base lacks is checked here.
        for gone in ("mutation-select", "mutations", "mutation-select-test"):
            self.assertNotIn(gone, current)
        for key in previous:
            if key == "import-boundaries":
                # Sharded (`parallel`) with path-filtered MR rules, both pinned by
                # test_ci_config.py; the whole-tree directive gate moved to fmt-vet.
                # Invariant, independent of the base: everything else as in the base.
                job = dict(current[key])
                self.assertIn(job.pop("tags", None), pools, key)
                self.assertGreaterEqual(job.pop("parallel", 1), 2, key)
                prev = {k: v for k, v in previous[key].items() if k not in ("tags", "parallel")}
                self.assertEqual([l for l in job.pop("script") if l != directives],
                                 [l for l in prev.pop("script") if l != directives], key)
                self.assertNotIn(directives, current[key]["script"])
                self.assertIn(directives, current["fmt-vet"]["script"])
                self.assertEqual({k: v for k, v in job.items() if k != "rules"},
                                 {k: v for k, v in prev.items() if k != "rules"}, key)
            elif key in {"mesh-plugin", "mesh-rotation-e2e", "e2e-w2"}:
                # Merge request gates: no tag or the docker+burst runners, never the
                # dedicated mutation runner; every other field equals the base,
                # except that the mutation script line moved into <key>-mutations.
                job = dict(current[key])
                moved = {"mesh-plugin": 'cd "$CI_PROJECT_DIR" && ./scripts/check-mesh-plugin-mutations.sh',
                         "mesh-rotation-e2e": 'cd "$CI_PROJECT_DIR" && ./scripts/check-mesh-rotation-e2e-mutations.sh'}
                if key in moved:
                    self.assertNotIn(moved[key], job["script"], key)
                    self.assertIn(moved[key].split("&& ./")[1], " ".join(current[key + "-mutations"]["script"]), key)
                    previous[key] = dict(previous[key], script=[l for l in previous[key]["script"] if l != moved[key]])
                self.assertIn(job.pop("tags", None), (None, ["docker", "ci-burst"]), key)
                prev = {k: v for k, v in previous[key].items() if k != "tags"}
                rules_only_gain_paths(job, prev, key)
                only_gains_postgres(job, prev, key)
                self.assertEqual(job, prev, key)
            elif key in fast_lane:
                job = dict(current[key])
                self.assertIn(job.pop("tags", None), pools, key)
                # The fsync guard moved from ci-selftests to fmt-vet (pinned by
                # test_ci_config.py); the script is otherwise as in the base.
                guard = "sh scripts/check-ci-postgres-fsync.sh"
                prev = {k: v for k, v in previous[key].items() if k != "tags"}
                if key == "golangci-lint":
                    # Its own job timeout, exactly 15m: 5m of headroom over the
                    # 10m limit in .golangci.yml. The base may already carry it.
                    self.assertEqual(job.pop("timeout", None), "15m", key)
                    prev.pop("timeout", None)
                if "script" in job:
                    job["script"] = [l for l in job["script"] if l != guard]
                    prev["script"] = [l for l in prev["script"] if l != guard]
                if key == "ci-selftests":
                    # The dispatcher preserves every original argv/env/order entry.
                    # Validate before expansion; a no-op or omitted gate cannot be normalized away.
                    dispatcher_script = ["python3 scripts/test_ci_selftests_dispatcher.py",
                                         "python3 scripts/dispatch_ci_selftests.py"]
                    self.assertEqual(job["script"], dispatcher_script)
                    job["script"] = list(selftest_script)
                    if prev["script"] == dispatcher_script:
                        prev["script"] = list(selftest_script)
                    # The selector's tests joined it from mutation-select-test,
                    # with the packages they need (pinned by test_ci_config.py).
                    added = ["python3 scripts/test_mutation_select.py", "./scripts/check-mutation-select-redrun.sh"]
                    # Found by content, not position: later self-tests may be
                    # appended after the pair (order is pinned by SELFTESTS in
                    # test_ci_config.py). The pair stays adjacent and appears once.
                    s = job["script"]
                    at = [i for i in range(len(s) - 1) if s[i:i + 2] == added]
                    self.assertEqual(len(at), 1, s)
                    job["script"] = [l for l in job["script"] if l not in added]
                    prev["script"] = [l for l in prev["script"] if l not in added]
                    strip = lambda lines: [l.replace(" perl tar", "") for l in lines]
                    job["before_script"], prev["before_script"] = strip(job["before_script"]), strip(prev["before_script"])
                    # Four nodes from the test stage, needing nothing (pinned by
                    # test_ci_config.py); the base may already carry them.
                    self.assertEqual((job.pop("stage"), job.pop("needs"), job.pop("parallel")), ("test", [], 4))
                    for field in ("stage", "needs", "parallel"):
                        prev.pop(field, None)
                    # Its rules list the sources the selftests copy; that list may grow.
                    rules_only_gain_paths(job, prev, key)
                self.assertEqual(job, prev, key)
            elif key in {"fmt-vet", "tenancy-mutations"}:
                continue
            elif key == "workflow":
                # Admission and cancellation are pinned above; normalize only
                # their exact additions before comparing every remaining field.
                from test_ci_config import HOLD_LABELS, MAIN_PUSH_IF
                job = copy.deepcopy(current[key])
                # Release tags run the full set (pinned by test_ci_config.py):
                # the one rule the workflow may gain over the base.
                tag_rule = {"if": "$CI_COMMIT_TAG", "auto_cancel": {"on_new_commit": "none"}}
                # The base may already carry it (main does): then both sides drop it.
                self.assertEqual(job["rules"].count(tag_rule), 1)
                job["rules"].remove(tag_rule)
                expected = {
                    MAIN_PUSH_IF: {"on_new_commit": "interruptible"},
                    '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH': {"on_new_commit": "none"},
                    '$CI_PIPELINE_SOURCE == "schedule"': {"on_new_commit": "none"},
                    '$CI_PIPELINE_SOURCE == "merge_request_event"': {"on_new_commit": "interruptible"},
                }
                seen = set()
                for rule in job["rules"]:
                    if rule.get("if") in expected:
                        self.assertEqual(rule.pop("auto_cancel"), expected[rule["if"]], rule["if"])
                        seen.add(rule["if"])
                self.assertEqual(seen, set(expected))
                job.pop("auto_cancel", None)
                previous_job = copy.deepcopy(previous[key])
                previous_job.pop("auto_cancel", None)
                if tag_rule in previous_job["rules"]:
                    previous_job["rules"].remove(tag_rule)
                for rule in previous_job["rules"]:
                    rule.pop("auto_cancel", None)
                added_rules = [
                    {"if": '$CI_PIPELINE_SOURCE == "merge_request_event" && $CI_MERGE_REQUEST_DRAFT == "true" && $RUN_DRAFT_CI != "1"',
                     "when": "never"},
                    {"if": '$CI_PIPELINE_SOURCE == "merge_request_event" && $CI_MERGE_REQUEST_LABELS =~ /(^|,)('
                           + "|".join(HOLD_LABELS) + ')(,|$)/', "when": "never"},
                    {"if": MAIN_PUSH_IF},
                ]
                for rule in added_rules:
                    self.assertEqual(job["rules"].count(rule), 1)
                for workflow in (job, previous_job):
                    workflow["rules"] = [r for r in workflow["rules"] if r not in added_rules]
                    # The schedule moved before the default-branch fallback;
                    # no other rule may change position in this comparison.
                    schedule = {"if": '$CI_PIPELINE_SOURCE == "schedule"'}
                    workflow["rules"].remove(schedule)
                    at = workflow["rules"].index({"if": '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'})
                    workflow["rules"].insert(at + 1, schedule)
                self.assertEqual(job, previous_job, key)
            elif key == "stages":
                # Mutation jobs live in post-review, followed only by the tag's
                # release stage; test_ci_config.py pins the list. Invariant,
                # independent of the base: both once, in that order, at the end.
                self.assertEqual(current[key].count("post-review"), 1)
                # `publish` (push to the protected default branch only) sits between them.
                self.assertEqual(current[key][-3:], ["post-review", "publish", "release"])
                self.assertEqual(current[key][:-3], [s for s in previous[key] if s not in ("post-review", "publish", "release")])
            elif key in {"mutation-range-mr", "start-mutations", "mutations-mr", "mutations-mr-check"}:
                # No mutation job or child pipeline on a merge request. The bridge
                # the base carries is gone (test_ci_config.py refuses any return).
                self.assertNotIn(key, current)
            elif key in {"mutation-select", "mutations", "mutation-select-test"}:
                # No mutation job on a merge request: the selector, its gate and
                # the child trigger are gone (test_ci_config.py refuses them),
                # and the selector's own tests moved into ci-selftests.
                self.assertNotIn(key, current)
            elif key in {"golangci-lint", "import-boundaries"}:
                # Invariant, independent of the base: the module cache template
                # and one leading `go mod download`; everything else as in the base.
                same(key, skip_keys={"extends", "script"})
                self.assertEqual(current[key]["extends"], ".golangci-module-cache", key)
                self.assertEqual(current[key]["script"].count("go mod download"), 1, key)
                self.assertEqual(current[key]["script"][0], "go mod download", key)
                self.assertEqual([l for l in current[key]["script"] if l != "go mod download"],
                                 [l for l in previous[key]["script"] if l != "go mod download"], key)
            elif key == "netns-tests":
                # Only the mutation run moved out, into netns-mutation-run (not
                # on a main push); the netns tests themselves are unchanged.
                same(key, skip_keys={"script"})
                mutation_line = "timeout -k 10s 18m ./scripts/check-netns-mutations.sh"
                self.assertEqual(current[key]["script"],
                                 [l for l in previous[key]["script"] if l != mutation_line])
                self.assertEqual(current["netns-mutation-run"]["script"], [mutation_line])
            elif key == "identity-attack-mutations":
                # Invariant, independent of the base: before_script carries
                # exactly one private GOCACHE export, ahead of `migrate up`,
                # and every other line equals the base's (export removed).
                same(key, skip_keys={"rules", "before_script", "resource_group"})
                export = 'export GOCACHE="$(mktemp -d /tmp/keep-gocache.XXXXXXXX)"'
                before = current[key]["before_script"]
                self.assertEqual(before.count(export), 1)
                self.assertLess(before.index(export),
                                before.index("go run ./cmd/keep-server migrate up"))
                self.assertEqual([l for l in before if l != export],
                                 [l for l in previous[key]["before_script"] if l != export])
            elif key == "mesh-mutations":
                # The mutants are sharded over at least 2 jobs, each running
                # the whole script under one shared time limit (normalized
                # above); every other line and key equals the base. The
                # one-caller guard of ResolveSecret and its mutation script
                # moved out to resolve-callers-mutations, once per pipeline
                # (a slow shard's timeout cut them off and read as a false
                # guard FAIL): the base may still carry them, the job may not.
                same(key, skip_keys={"rules", "stage", "script", "before_script", "parallel", "resource_group"})
                node_apk_only(key)
                self.assertGreaterEqual(current[key].get("parallel", 1), 2)
                moved = ["./scripts/check-resolve-callers.sh", "./scripts/check-resolve-callers-mutations.sh"]
                self.assertFalse([l for l in current[key]["script"] if "resolve-callers" in l], key)
                self.assertEqual(current[key]["script"],
                                 [l for l in previous[key]["script"] if l not in moved])
                rc = current["resolve-callers-mutations"]
                self.assertEqual(rc["script"], [moved[0], "timeout -k 10s 8m " + moved[1]])
                self.assertEqual(rc["timeout"], "10m")
                self.assertNotIn("parallel", rc)
                self.assertNotIn("services", rc)
            elif key == "public-hygiene-mutations":
                # Helper controls run before the anchor driver. Keeping their
                # fixtures in a mutation job makes the script dependency graph
                # reach unrelated suites (and dynamic script paths).
                same(key, skip_keys={"rules", "stage", "resource_group", "before_script", "script"})
                node_apk_only(key)
                self.assertFalse(any("check-mutation-helpers.sh" in str(l)
                                     for l in current[key]["script"]))
                self.assertEqual(current[key]["script"],
                                 [l for l in previous[key]["script"]
                                  if l != "./scripts/check-mutation-helpers.sh"])
            elif key in NODE_JOBS:
                # Its baseline can run ./internal/api, whose screen script test
                # needs node in CI. Invariant, independent of the base: the apk
                # line gains exactly `nodejs`; every other before_script line
                # and field equals the base.
                same(key, skip_keys={"rules", "stage", "resource_group", "before_script"})
                node_apk_only(key)
            elif key == "mutant-anchors":
                # Invariant, independent of the base: the job downloads the Go
                # modules itself (a cold runner cache has none, and the
                # intake-receiver apply-only check fails closed without circl);
                # the every-suite run on main has a 20m budget in a 25m job
                # (the base may still carry 12m and 15m); every other line and
                # field equals the base.
                same(key, skip_keys={"before_script", "timeout", "script"})
                self.assertEqual(current[key]["timeout"], "25m")
                self.assertIn(previous[key].get("timeout"), ("15m", "25m"))
                main_run = "timeout -k 10s {} ./scripts/check-mutant-anchors.sh --all"
                self.assertEqual(sum(main_run.format("20m") in str(l) for l in current[key]["script"]), 1)
                helper_test = "timeout -k 10s 2m ./scripts/check-mutation-helpers.sh"
                self.assertEqual(current[key]["script"].count(helper_test), 1)
                self.assertEqual(current[key]["script"][0], helper_test)
                self.assertEqual([str(l).replace(main_run.format("20m"), main_run.format("12m"))
                                  for l in current[key]["script"] if l != helper_test],
                                 [str(l).replace(main_run.format("20m"), main_run.format("12m"))
                                  for l in previous[key]["script"] if l != helper_test])
                download = "go mod download"
                self.assertIn(download, current[key]["before_script"])
                self.assertEqual([l for l in current[key]["before_script"] if l != download],
                                 [l for l in previous[key]["before_script"] if l != download])
            elif key == "rotation-mutations":
                # Shard count may grow to keep each shard under the job limit;
                # invariant, independent of the base: never fewer than 4 shards.
                # Its two time limits (job timeout, script `timeout` of the
                # shard command) may move from 20m/19m to 40m/35m only;
                # test_ci_config.py pins the values. All else equals the base.
                rm_limit = ("MUTATION_SHARD_INDEX=$CI_NODE_INDEX MUTATION_SHARD_TOTAL=$CI_NODE_TOTAL "
                            "timeout -k 10s {} ./scripts/check-rotation-mutations.sh")
                self.assertEqual(current[key]["timeout"], "40m")
                self.assertIn(rm_limit.format("35m"), current[key]["script"])
                self.assertIn(previous[key].get("timeout"), ("20m", "40m"))
                for cfg in (current, previous):
                    cfg[key] = dict(cfg[key], script=[
                        "<shard command>" if line in (rm_limit.format("19m"), rm_limit.format("35m"))
                        else line for line in cfg[key]["script"]])
                same(key, skip_keys={"rules", "stage", "parallel", "resource_group", "timeout"})
                self.assertGreaterEqual(current[key]["parallel"], 4)
            elif key == "loghygiene-mutations":
                # Shards were merged (6 -> 3) because per-shard setup cost more
                # than the mutations; every other field still equals the base.
                same(key, skip_keys={"rules", "stage", "parallel"})
                self.assertGreaterEqual(current[key]["parallel"], 3)
            elif key in {"mesh-mutations", "meshgate-mutations"}:
                # Invariant, independent of the base: the postgres service
                # runs without fsync (CREATE DATABASE stalled past its
                # deadline on the shared runner disk); every other field of
                # the service, and of the job, equals the base's.
                same(key, skip_keys={"rules", "stage", "services", "resource_group"})
                fast = ["-c", "fsync=off", "-c", "synchronous_commit=off", "-c", "full_page_writes=off"]
                self.assertEqual(
                    [{k: v for k, v in sv.items() if k != "command"} for sv in current[key]["services"]],
                    [{k: v for k, v in sv.items() if k != "command"} for sv in previous[key]["services"]], key)
                self.assertEqual(service_commands[key], [fast], key)
            elif key == "upgrade-rollback-redrun":
                # Renamed to the mutation framework's convention and moved from
                # a four-mutant MR job to a post-review job that runs all ten
                # (pinned by test_ci_config.py).
                self.assertNotIn(key, current)
                self.assertIn("upgrade-rollback-mutations", current)
            elif key == "mutation-select-shadow":
                # The shadow report became the selection itself: mutation-select,
                # with the gate and trigger beside it (pinned by test_ci_config.py).
                self.assertNotIn(key, current)
                self.assertIn("mutation-select", current)
            elif key == ".mutation-schedule-rules":
                # One rule anchor for every mutation job, the nightly schedule only
                # (pinned by test_ci_config.py).
                self.assertNotIn(key, current)
            elif key == "release":
                # The nightly gate stays first, over the full history. Only the
                # publishing description changes to the tag's CHANGELOG section.
                same(key, skip_keys={"variables", "before_script", "script"})
                self.assertEqual(current[key]["variables"], {"GIT_DEPTH": 0})
                self.assertEqual(current[key]["before_script"], ["apk add --no-cache curl git python3"])
                self.assertEqual(len(current[key]["script"]), 2)
                gate = "python3 scripts/release-nightly-gate.py"
                self.assertEqual(current[key]["script"][0], gate)
                notes = 'notes=$(sh scripts/changelog-section.sh "$CI_COMMIT_TAG" CHANGELOG.md)\n'
                script = current[key]["script"][1]
                self.assertEqual(script.count(notes), 1)
                self.assertIn('--data-urlencode "description=$notes"', script)
                self.assertNotIn("description=Release", script)
                # Normalize only the two intended publishing changes on either
                # side; every other command and argument must equal the base.
                def original_publish(text):
                    return text.replace(notes, "").replace(
                        '"description=$notes"', '"description=Release $CI_COMMIT_TAG"')
                self.assertEqual(original_publish(script),
                                 original_publish(previous[key]["script"][-1]))
            elif (key.endswith("-mutations") or key in {".mutation-rules", "netns-mutation-run"}) and isinstance(previous[key], dict):
                # When a mutation job runs is pinned by test_ci_config.py
                # (manual on a merge request, scheduled, not on a main push).
                # resource_group (the fan-out cap) is pinned by test_ci_config.py.
                same(key, skip_keys={"rules", "stage", "resource_group"})
            elif key == "default":
                # retry on runner and GitLab failures only, pinned by
                # test_ci_config.py (RetryPolicy); every other field as in the base.
                same(key, skip_keys={"retry"})
            else:
                self.assertEqual(current[key], previous[key], key)
        old, new = previous["tenancy-mutations"], current["tenancy-mutations"]
        for key in old:
            if key not in {"script", "rules", "stage", "resource_group", "parallel"}:
                self.assertEqual(new[key], old[key], key)
        # tenancy shards were merged 4 -> 2: only the shard literals may differ.
        old_script = (old["script"][0].replace("1|2|3|4)", "1|2)").replace('= "4"', '= "2"')
                      .replace('/4"', '/2"').replace("/4;", "/2;"))
        self.assertIn(old_script, new["script"][0])
        self.assertEqual(new["parallel"], 2)
        self.assertEqual(new["dependencies"], ["fmt-vet"])
        # fmt-vet keeps its fast path; the self-tests it ran moved to
        # ci-selftests (pinned by test_ci_config.py). Invariant, independent of
        # the base: no command the base ran in fmt-vet is dropped, the ones
        # that stay keep their order, and the canary decision stays in fmt-vet,
        # whose artifact tenancy-mutations depends on.
        old_fmt, new_fmt = previous["fmt-vet"]["script"], current["fmt-vet"]["script"]
        moved = current.get("ci-selftests", {}).get("script", [])
        # The only commands allowed to disappear: the self-tests of the MR
        # mutation gate scripts, deleted together with those scripts.
        retired = {"python3 scripts/test_ci_play_gate.py", "python3 scripts/test_mr_mutation_gate.py"}
        self.assertEqual([l for l in old_fmt if l not in new_fmt and l not in moved and l not in retired], [])
        self.assertEqual([l for l in old_fmt if l in new_fmt], [l for l in new_fmt if l in old_fmt])
        self.assertIn("python3 scripts/mutation-canary.py prepare", new_fmt)
        self.assertEqual(current["fmt-vet"]["artifacts"], previous["fmt-vet"]["artifacts"])


class BaselineDiagnosticsTests(unittest.TestCase):
    """The red baseline of check-mesh-mutations names the failing test and
    where it is declared; nothing taken from the log text reaches the output
    (rule 1). The log is untrusted: an assertion with a newline can forge a
    verdict line, a location line or a subtest name."""

    CANARIES = ("c4n4ry-16chars-ab", "c4n4ry-" + "x" * 33, "C4N4RYSECRETVALUE")

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.tree = Path(cls.tmp.name)
        (cls.tree / "pkg").mkdir()
        (cls.tree / "pkg/a_test.go").write_text("package pkg\n\nfunc TestA(t *testing.T) {}\nfunc TestOk(t *testing.T) {}\nfunc helperX(t *testing.T) {}\n")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_script(self, log):
        if not isinstance(log, str):
            log = "".join(json.dumps(e) + "\n" for e in log)
        out = subprocess.run([str(ROOT / "scripts/baseline-diagnostics.sh"), str(self.tree)], input=log,
                             capture_output=True, text=True, check=True)
        return out.stdout

    @staticmethod
    def ev(action, test=None, output=None, pkg="example/pkg"):
        e = {"Action": action, "Package": pkg}
        if test is not None:
            e["Test"] = test
        if output is not None:
            e["Output"] = output
        return e

    def logs(self):
        a, b, c = self.CANARIES
        ev = self.ev
        return {
            "plain": [ev("output", "TestA", f"    a_test.go:12: got {a} want {b}\n"), ev("fail", "TestA"), ev("fail")],
            "pass-then-fail": [ev("pass", "TestOk"), ev("output", "TestOk", f"    ok_test.go:3: log {b}\n"),
                               ev("output", "TestA", f"    a_test.go:12: got {a}\n"), ev("fail", "TestA")],
            "multiline-verdict": [ev("output", "TestA", f"boom\n--- FAIL: {a} (0.00s)\n"), ev("fail", "TestA")],
            "multiline-location": [ev("fail", "TestA"), ev("output", "TestA", f"    a_test.go:12: boom\n    {c}.go:9: {a}\n    {a}_test.go:9: x\n")],
            "subtest": [ev("fail", f"TestA/{a}"), ev("fail", "TestA")],
            "subtest-of-declared": [ev("fail", f"TestA/{a}")],
            "subtest-only": [ev("fail", f"{b}/{a}")],
            "panic": [ev("output", None, f"panic: {a} boom\n"), ev("fail")],
            "package-line": [ev("output", None, f"FAIL\t{b}\t0.1s\n"), ev("skip", "TestOk")],
            "garbage": f"# example/pkg\n{a}.go:3: undefined: {b}\n{{not json {c}\n[1]\n",
        }

    def test_output_never_carries_log_text(self):
        for name, log in self.logs().items():
            out = self.run_script(log)
            for canary in self.CANARIES:
                self.assertNotIn(canary, out, name)
            self.assertNotIn("want", out, name)
            self.assertNotIn("boom", out, name)
            self.assertNotIn("example/pkg", out, name)

    def test_output_names_declared_tests_with_declaration_location(self):
        for name in ("plain", "pass-then-fail", "multiline-verdict", "multiline-location", "subtest"):
            out = self.run_script(self.logs()[name])
            self.assertIn("--- FAIL: TestA at pkg/a_test.go:3", out, name)
        self.assertIn("--- SKIP: TestOk at pkg/a_test.go:4", self.run_script(self.logs()["package-line"]))
        self.assertNotIn("TestOk", self.run_script(self.logs()["pass-then-fail"]))
        self.assertIn("panics: 1", self.run_script(self.logs()["panic"]))
        self.assertIn("--- FAIL: TestA at pkg/a_test.go:3", self.run_script(self.logs()["subtest-of-declared"]))
        self.assertIn("not matching a declared test: 1", self.run_script(self.logs()["subtest-only"]))

    def test_dedupe_counts_helpers_and_forged_leading_text(self):
        ev = self.ev
        out = self.run_script([ev("fail", "TestA"), ev("fail", "TestA"), ev("fail", pkg="example/a"), ev("fail", pkg="example/b")])
        self.assertEqual(out.count("--- FAIL: TestA at"), 1)
        self.assertIn("failed packages: 2", out)
        out = self.run_script([ev("fail", "helperX")])
        self.assertNotIn("helperX", out)
        self.assertIn("not matching a declared test: 1", out)
        out = self.run_script([ev("output", "TestA", "text before --- FAIL: TestA (0.00s)\n")])
        self.assertNotIn("TestA", out)
        many = [ev("fail", f"TestA/s{i}") for i in range(3)]
        self.assertEqual(self.run_script(many).count("--- FAIL: TestA at"), 1)
        self.assertIn("unparsed lines: 4", self.run_script(self.logs()["garbage"]))

    def test_forged_verdict_naming_another_declared_test_is_not_printed(self):
        # TestA really failed; its assertion text forges a verdict for TestOk,
        # as a bare line and in the shape of a real go test verdict.
        for forged in ("--- FAIL: TestOk (0.00s)\n", "    --- FAIL: TestOk (0.00s)\nFAIL\tpkg\t0.1s\n"):
            ev = self.ev
            out = self.run_script([ev("output", "TestA", "    a_test.go:12: got x\n" + forged), ev("fail", "TestA")])
            self.assertNotIn("TestOk", out)
            self.assertIn("--- FAIL: TestA at pkg/a_test.go:3", out)

    def test_failing_test_not_declared_in_the_tree_is_not_named(self):
        self.assertNotIn("TestElsewhere", self.run_script([self.ev("fail", "TestElsewhere")]))


class InternalApiNodeTests(unittest.TestCase):
    def test_internal_api_jobs_install_node(self):
        # TestMeshUIScriptPostMessageProtocol fails in CI without node, so a
        # mutation job that installs packages and whose script touches
        # internal/api must install nodejs too.
        import re
        import yaml
        current = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text())
        checked = 0
        for key, job in current.items():
            if not (key.endswith("-mutations") and isinstance(job, dict)):
                continue
            lines = list(job.get("before_script") or []) + list(job.get("script") or [])
            apk = [l for l in lines if l.startswith("apk add")]
            scripts = {m for l in lines for m in re.findall(r"scripts/(check-[\w-]+-mutations\.sh)", l)}
            if apk and any("internal/api" in (ROOT / "scripts" / s).read_text() for s in scripts):
                checked += 1
                for line in apk:
                    self.assertIn("nodejs", line.split(), f"{key}: {line}")
        self.assertGreaterEqual(checked, 10)


class EditorPythonAllowanceTests(unittest.TestCase):
    """The python3 allowance takes out only a whole, exactly shaped install line."""

    def test_allowed_lines_normalize_to_the_base(self):
        cases = [
            ("apk add --no-cache python3", None),
            ("apk add --no-cache python3 nodejs", None),
            ("apk add --no-cache build-base bash python3", "apk add --no-cache build-base bash"),
            ("apt-get update -qq && apt-get install -y -qq --no-install-recommends iproute2 python3",
             "apt-get update -qq && apt-get install -y -qq --no-install-recommends iproute2"),
            ("apt-get update -qq && apt-get install -y -qq python3", None),
        ]
        for line, base in cases:
            with self.subTest(line):
                want = {"script": ["x"]} if base is None else {"before_script": [base], "script": ["x"]}
                self.assertEqual(without_editor_python({"before_script": [line], "script": ["x"]}), want)

    def test_rotation_race_toolchain_allowance_is_exact_and_scoped(self):
        line = "apk add --no-cache build-base python3 nodejs"
        job = {"before_script": [line], "script": ["x"], "timeout": "20m"}
        self.assertEqual(without_editor_python(job, rotation_race=True),
                         {"script": ["x"], "timeout": "20m"})
        self.assertEqual(without_editor_python(job).get("before_script"),
                         ["apk add --no-cache build-base nodejs"])
        for changed in ("exit 0; " + line, line + " && exit 0", line + " curl",
                        line.replace("build-base", "gcc")):
            broken = dict(job, before_script=[changed])
            self.assertEqual(without_editor_python(broken, rotation_race=True),
                             without_editor_python(broken))
        broken = dict(job, before_script=["exit 0", line])
        self.assertEqual(without_editor_python(broken, rotation_race=True),
                         dict(job, before_script=["exit 0"]))

    def test_prefix_suffix_or_extra_line_is_kept(self):
        # Each of these changes what the job runs; the allowance must leave it
        # in place so the config comparison sees it.
        lines = [
            "exit 0; apk add --no-cache python3",
            ": && apk add --no-cache python3",
            "printf x && apk add --no-cache python3",
            "true || apk add --no-cache python3",
            "apk add --no-cache python3; exit 0",
            "apk add --no-cache python3 && exit 0",
            "apk add --no-cache python3 curl",
            "apk add python3",
            "apt-get install -y python3",
            "apk  add --no-cache python3",
        ]
        for line in lines[:-4]:
            with self.subTest(line):
                job = {"before_script": [line], "script": ["x"]}
                self.assertEqual(without_editor_python(job), job)
        # A wider package list still keeps its extra package, so it differs too.
        self.assertEqual(without_editor_python({"before_script": [lines[-4]]}),
                         {"before_script": ["apk add --no-cache curl"]})
        for line in lines[-3:]:
            with self.subTest(line):
                job = {"before_script": [line]}
                self.assertEqual(without_editor_python(job), job)
        job = {"before_script": ["exit 0", "apk add --no-cache python3"], "script": ["x"]}
        self.assertEqual(without_editor_python(job), {"before_script": ["exit 0"], "script": ["x"]})


if __name__ == "__main__":
    unittest.main()
