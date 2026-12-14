#!/usr/bin/env python3
"""The operator entry point talks only to the canonical GitLab API."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("start-mutation-batch.py")
spec = importlib.util.spec_from_file_location("start_batch", SCRIPT)
start = importlib.util.module_from_spec(spec)
if SCRIPT.exists():
    spec.loader.exec_module(start)
SHA = "a" * 40
ARGS = ["--ref", "fix/example", "--head", SHA, "--purpose", "rotation-history-runtime"]


class StartBatch(unittest.TestCase):
    def invoke(self, args=ARGS, changes=None, error=False):
        calls = []
        replies = [
            {"id": 70, "path_with_namespace": "entire-vc/evc-keep", "default_branch": "main"},
            {"name": "fix/example", "commit": {"id": SHA}},
            {"id": 123, "project_id": 70, "ref": "fix/example", "sha": SHA, "status": "pending"},
        ]
        for index, delta in (changes or {}).items():
            replies[index].update(delta)

        def glab(argv, **kwargs):
            # mock: external boundary — the glab CLI and its GitLab responses.
            calls.append((argv, kwargs))
            if error:
                return subprocess.CompletedProcess(argv, 1, "", "credential-body-canary")
            return subprocess.CompletedProcess(argv, 0, json.dumps(replies[len(calls) - 1]), "")

        output = io.StringIO()
        with patch.object(start.subprocess, "run", side_effect=glab), contextlib.redirect_stdout(output):
            code = start.main(args)
        return code, calls, output.getvalue()

    def test_cli_failure_never_prints_credentials_or_response(self):
        code, calls, output = self.invoke(error=True)
        self.assertEqual(code, 1)
        self.assertEqual(len(calls), 1)
        self.assertNotIn("credential-body-canary", output)

    def test_ordinary_entry_sends_stable_purpose_on_every_request(self):
        for _ in range(2):
            code, calls, output = self.invoke()
            self.assertEqual(code, 0, output)
            self.assertEqual(len(calls), 3)
            self.assertIn("projects/70/repository/branches/fix%2Fexample", calls[1][0])
            self.assertEqual(calls[2][0], ["glab", "api", "projects/70/pipeline", "--method", "POST",
                                          "--header", "Content-Type: application/json", "--input", "-"])
            self.assertEqual(json.loads(calls[2][1]["input"]), {
                "ref": "fix/example", "variables": [
                    {"key": "KEEP_MUTATION_BATCH", "value": "true", "variable_type": "env_var"},
                    {"key": "KEEP_MUTATION_PURPOSE", "value": "rotation-history-runtime", "variable_type": "env_var"},
                    {"key": "KEEP_MUTATION_EXPECTED_SHA", "value": SHA, "variable_type": "env_var"}]})
            self.assertIn("pipeline 123", output)

    def test_ref_race_carries_expected_head_and_ci_rejects_before_child(self):
        code, calls, _ = self.invoke(changes={2: {"sha": "b" * 40}})
        self.assertEqual(code, 1)
        payload = json.loads(calls[2][1]["input"])
        variables = {item["key"]: item["value"] for item in payload["variables"]}
        self.assertEqual(variables.get("KEEP_MUTATION_EXPECTED_SHA"), SHA)
        base = {"CI_COMMIT_SHA": "b" * 40, "CI_COMMIT_BRANCH": "fix/example",
                "CI_DEFAULT_BRANCH": "main", "CI_PIPELINE_SOURCE": "api"}
        guard = [sys.executable, str(SCRIPT.with_name("mutation-batch-admission.py")), "guard-head"]
        with tempfile.TemporaryDirectory() as tmp:
            for actual, purpose, expected_code in (("b" * 40, "rotation-history-runtime", 1),
                                                    (SHA, "rotation-history-runtime", 0),
                                                    ("b" * 40, "", 0)):
                with self.subTest(actual=actual, purpose=purpose):
                    env = {**os.environ, **base, **variables, "CI_COMMIT_SHA": actual,
                           "KEEP_MUTATION_PURPOSE": purpose}
                    result = subprocess.run(guard, env=env, cwd=tmp, capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, expected_code, result.stdout)
                    self.assertFalse(Path(tmp, "mutations.generated.yml").exists())

    def test_required_operator_statement_binds_the_full_consumer_tuple(self):
        card = "12345678-1234-4234-8234-123456789abc"
        reason = "Required runtime evidence for the owning change"
        code, calls, output = self.invoke(ARGS + ["--required", "--owner-card", card, "--reason", reason])
        self.assertEqual(code, 0, output)
        payload = json.loads(calls[-1][1]["input"])
        values = {row["key"]: row["value"] for row in payload["variables"]}
        self.assertEqual(values, {"KEEP_MUTATION_BATCH": "true", "KEEP_MUTATION_PURPOSE": "rotation-history-runtime",
                                 "KEEP_MUTATION_EXPECTED_SHA": SHA, "KEEP_MUTATION_EXPECTED_REF": "fix/example",
                                 "KEEP_MUTATION_REQUIRED": "true", "KEEP_MUTATION_OWNER_CARD": card,
                                 "KEEP_MUTATION_REASON": reason})
        self.assertIn("operator attests agreement", output)
        self.assertNotIn(reason, output)

    def test_incomplete_or_invalid_attestation_never_calls_api_or_echoes_reason(self):
        card = "12345678-1234-4234-8234-123456789abc"
        for extra in (["--required"], ["--owner-card", card], ["--reason", "orphan-reason"],
                      ["--required", "--owner-card", card, "--reason", "  "],
                      ["--required", "--owner-card", card, "--reason", " " * 256 + "x"],
                      ["--required", "--owner-card", card, "--reason", "unsafe\nreason-canary"],
                      ["--required", "--owner-card", "short", "--reason", "runtime evidence"]):
            with self.subTest(extra=extra):
                code, calls, output = self.invoke(ARGS + extra)
                self.assertEqual(code, 1)
                self.assertEqual(calls, [])
                self.assertNotIn("reason-canary", output)

    def test_no_post_for_wrong_project_main_or_changed_head(self):
        cases = [({0: {"id": 71}}, ARGS), ({0: {"path_with_namespace": "other/project"}}, ARGS),
                 ({1: {"commit": {"id": "b" * 40}}}, ARGS),
                 ({1: {"name": "another-ref"}}, ARGS),
                 ({}, ["--ref", "main", "--head", SHA, "--purpose", "runtime"]),
                 ({}, ["--ref", "fix/example", "--head", "short", "--purpose", "runtime"]),
                 ({}, ["--ref", "fix/example", "--head", SHA, "--purpose", ""])]
        for changes, args in cases:
            with self.subTest(changes=changes, args=args):
                code, calls, _ = self.invoke(args=args, changes=changes)
                self.assertEqual(code, 1)
                self.assertFalse(any("POST" in argv for argv, _ in calls))

    def test_created_pipeline_must_match_requested_commit(self):
        for delta in ({"sha": "b" * 40}, {"project_id": 71}, {"ref": "other"}):
            with self.subTest(delta=delta):
                code, calls, _ = self.invoke(changes={2: delta})
                self.assertEqual(code, 1)
                self.assertEqual(len(calls), 3)


if __name__ == "__main__":
    unittest.main()
