import ast
from contextlib import redirect_stdout
import io
import json
import subprocess
from types import SimpleNamespace
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
SOURCE = (ROOT / "scripts/check-rotation-history-mutations.sh").read_text().split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]


class BaselineDiagnostics(unittest.TestCase):
    def run_baseline(self, status, raw):
        tree = ast.parse(SOURCE)
        definitions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                       and node.name in ("events", "baseline_diagnostics", "run_tests")]
        scope = {"json": json, "subprocess": subprocess, "work": Path(".")}
        exec(compile(ast.Module(body=definitions, type_ignores=[]), "helpers", "exec"), scope)
        tail = SOURCE[SOURCE.index("run = run_tests('^(TestBBRotationHistory"):]
        captured = io.StringIO()
        code = 0
        # mock: external boundary — the Go toolchain's JSON stream and exit status.
        with patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=status, stdout=raw)):
            with redirect_stdout(captured):
                try:
                    exec(compile(tail, "baseline", "exec"), scope)
                except SystemExit as error:
                    code = error.code
        return code, captured.getvalue()

    def diagnose(self, output):
        tree = ast.parse(SOURCE)
        definitions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "baseline_diagnostics"]
        self.assertEqual(len(definitions), 1)
        scope = {}
        exec(compile(ast.Module(body=definitions, type_ignores=[]), "diagnostics", "exec"), scope)
        captured = io.StringIO()
        with redirect_stdout(captured):
            scope["baseline_diagnostics"](1, output)
        return captured.getvalue()

    def test_baseline_failure_path_redacts_raw_test_and_tool_output(self):
        for raw in (b"go: -race requires cgo private-baseline-canary",
                    (json.dumps({"Action": "output", "Test": "TestBBRotationHistoryReadMetadata",
                                 "Output": "history_test.go:12 private-baseline-canary"}) + "\n").encode()):
            with self.subTest(raw=raw):
                code, output = self.run_baseline(1, raw)
                self.assertNotEqual(code, 0)
                self.assertIn("baseline:", output)
                self.assertIn("exit=1", output)
                self.assertNotIn("private-baseline-canary", output)

    def test_pre_json_toolchain_errors_are_classified_without_raw_output(self):
        for message, reason in (
            (b"go: -race requires cgo; enable cgo by setting CGO_ENABLED=1", "race requires cgo"),
            (b'cgo: C compiler "gcc" not found: exec: "gcc": executable file not found', "C compiler unavailable"),
            (b"other tool failure", "unclassified tool/test failure"),
        ):
            with self.subTest(reason=reason):
                output = self.diagnose(message + b" private-diagnostic-canary")
                self.assertIn(reason, output)
                self.assertIn("exit=1", output)
                self.assertNotIn("private-diagnostic-canary", output)
                self.assertNotIn(message.decode(), output)

    def test_baseline_event_names_cannot_leak_values(self):
        canary = "private-event-name-canary"
        for action, status in (("fail", 1), ("skip", 0), ("build-fail", 1)):
            for field in ("Test", "Package"):
                with self.subTest(action=action, field=field):
                    raw = json.dumps({
                        "Action": action,
                        field: "TestBBRotationHistoryReadMetadata/" + canary,
                        "Output": canary,
                    }).encode()
                    code, output = self.run_baseline(status, raw)
                    self.assertNotEqual(code, 0)
                    self.assertIn("exit=" + str(status), output)
                    self.assertIn("baseline: " + action, output)
                    self.assertFalse(canary in output, "baseline leaked an untrusted event field")

    def test_green_baseline_keeps_success_message_without_event_fields(self):
        code, output = self.run_baseline(0, json.dumps({"Action": "pass"}).encode())
        self.assertEqual(code, 0)
        self.assertIn("rotation history race tests green, no skips", output)


if __name__ == "__main__":
    unittest.main()
