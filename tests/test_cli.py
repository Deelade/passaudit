"""End-to-end tests for the command line interface."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
ALL_RULE_IDS = [f"PA-{i:03d}" for i in range(1, 18)]


def run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "passaudit", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "passaudit 1.0.0")

    def test_no_arguments_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_audit_help_mentions_authorization(self):
        proc = run_cli("audit", "--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("authorized", proc.stdout.lower())


class AuditExitCodeTests(unittest.TestCase):
    def test_weak_example_exits_one(self):
        proc = run_cli("audit", "examples/weak.csv")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("passaudit 1.0.0: audited 8 accounts, 21 findings (critical 6, high 5, medium 5, low 5)", proc.stdout)
        self.assertIn("[CRITICAL] PA-004 Common password", proc.stdout)

    def test_mixed_example_exits_one_by_default(self):
        proc = run_cli("audit", "examples/mixed.csv")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("audited 5 accounts, 4 findings", proc.stdout)
        self.assertIn("[HIGH] PA-017 Reused password", proc.stdout)

    def test_strong_example_exits_zero(self):
        proc = run_cli("audit", "examples/strong.csv")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("audited 3 accounts, 0 findings", proc.stdout)
        self.assertIn("No findings.", proc.stdout)

    def test_strong_example_with_min_severity_low_exits_zero(self):
        proc = run_cli("audit", "examples/strong.csv", "--min-severity", "low")
        self.assertEqual(proc.returncode, 0)

    def test_mixed_example_with_min_severity_critical_exits_zero(self):
        proc = run_cli("audit", "examples/mixed.csv", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("4 findings", proc.stdout)

    def test_weak_example_with_min_severity_critical_exits_one(self):
        proc = run_cli("audit", "examples/weak.csv", "--min-severity", "critical")
        self.assertEqual(proc.returncode, 1)

    def test_weak_example_with_min_severity_low_exits_one(self):
        proc = run_cli("audit", "examples/weak.csv", "--min-severity", "low")
        self.assertEqual(proc.returncode, 1)

    def test_low_only_file_passes_default_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "low.csv"
            path.write_text("username,password\nonly,Vx7#kMp2wZq9\n", encoding="utf-8")
            proc = run_cli("audit", str(path))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("PA-003", proc.stdout)

    def test_low_only_file_fails_low_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "low.csv"
            path.write_text("username,password\nonly,Vx7#kMp2wZq9\n", encoding="utf-8")
            proc = run_cli("audit", str(path), "--min-severity", "low")
        self.assertEqual(proc.returncode, 1)


class ReportOutputTests(unittest.TestCase):
    def test_json_format_stdout(self):
        proc = run_cli("audit", "examples/mixed.csv", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["tool"], "passaudit")
        self.assertEqual(report["accounts_audited"], 5)
        self.assertEqual(report["summary"]["total"], 4)
        self.assertEqual(len(report["findings"]), 4)
        self.assertEqual(len(report["accounts"]), 5)

    def test_json_format_clean_file(self):
        proc = run_cli("audit", "examples/strong.csv", "--format", "json")
        self.assertEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertEqual(report["summary"], {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
        self.assertEqual(report["findings"], [])

    def test_output_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            proc = run_cli("audit", "examples/mixed.csv", "--format", "json", "-o", str(out))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["total"], 4)

    def test_output_to_missing_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "nope" / "report.txt"
            proc = run_cli("audit", "examples/strong.csv", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot write", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unknown_format_is_usage_error(self):
        proc = run_cli("audit", "examples/mixed.csv", "--format", "xml")
        self.assertEqual(proc.returncode, 2)

    def test_unknown_min_severity_is_usage_error(self):
        proc = run_cli("audit", "examples/mixed.csv", "--min-severity", "severe")
        self.assertEqual(proc.returncode, 2)


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_path_exits_two(self):
        proc = run_cli("audit", "examples/does-not-exist.csv")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("passaudit: error:", proc.stderr)
        self.assertIn("no such file or directory", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_directory_path_exits_two(self):
        proc = run_cli("audit", "examples")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("is a directory", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_empty_file_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.csv"
            path.write_text("", encoding="utf-8")
            proc = run_cli("audit", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("file is empty", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_missing_columns_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.csv"
            path.write_text("name,secret\nalice,password\n", encoding="utf-8")
            proc = run_cli("audit", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("missing required column(s): username, password", proc.stderr)

    def test_short_row_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "short.csv"
            path.write_text("username,password\nalice\n", encoding="utf-8")
            proc = run_cli("audit", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("line 2: expected at least 2 columns", proc.stderr)

    def test_invalid_utf8_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.csv"
            path.write_bytes(b"username,password\n\xff\xfe,password\n")
            proc = run_cli("audit", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not valid UTF-8", proc.stderr)


class RulesCommandTests(unittest.TestCase):
    def test_rules_command_lists_all_rules(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        for rule_id in ALL_RULE_IDS:
            self.assertEqual(proc.stdout.count(rule_id), 1, rule_id)
        self.assertIn("Very short password", proc.stdout)
        self.assertIn("Fix:", proc.stdout)

    def test_rules_command_has_no_stderr(self):
        proc = run_cli("rules")
        self.assertEqual(proc.stderr, "")


class PasswordSafetyTests(unittest.TestCase):
    def test_text_reports_never_print_raw_passwords(self):
        secret_words = [
            "carol1999", "Qwerty!", "aaaaaaaa", "Passw0rd123", "welcome",
            "Tr0ub4dor&3-Vine", "Summer2024!", "Quiet-Harbor-83-Pebble$",
            "Bright-Path-82-Candle*", "Velvet-Canyon-47-Lantern#",
            "Copper-Falcon-29-Meadow%", "Mossy-River-58-Compass&",
        ]
        for name, expected in (("examples/weak.csv", 1), ("examples/mixed.csv", 1), ("examples/strong.csv", 0)):
            proc = run_cli("audit", name)
            self.assertEqual(proc.returncode, expected, name)
            for password in secret_words:
                self.assertNotIn(password, proc.stdout, f"{name} leaked a password")
                self.assertNotIn(password, proc.stderr, f"{name} leaked a password")

    def test_json_reports_never_print_raw_passwords(self):
        proc = run_cli("audit", "examples/mixed.csv", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        for password in ("Tr0ub4dor&3-Vine", "Summer2024!", "Quiet-Harbor-83-Pebble$", "Bright-Path-82-Candle*"):
            self.assertNotIn(password, proc.stdout)


if __name__ == "__main__":
    unittest.main()
