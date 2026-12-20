"""Text, JSON and rule-list renderer tests."""

import json
import unittest

from passaudit.formats import (
    build_report,
    format_json,
    format_rules_text,
    format_text,
    render,
)
from passaudit.rules import RULES

from tests.support import audit_csv


class TextFormatTests(unittest.TestCase):
    def test_clean_report_header_and_no_findings(self):
        result = audit_csv("username,password\ndiego,Velvet-Canyon-47-Lantern#\n")
        text = format_text(result)
        self.assertIn("passaudit 1.0.0: audited 1 account, 0 findings (critical 0, high 0, medium 0, low 0)", text)
        self.assertIn("Accounts:", text)
        self.assertIn("No findings.", text)

    def test_plural_accounts_and_findings(self):
        result = audit_csv("username,password\na,password\nb,password\n")
        text = format_text(result)
        self.assertIn("audited 2 accounts, 8 findings", text)
        self.assertNotIn("No findings.", text)

    def test_singular_finding_grammar(self):
        result = audit_csv("username,password\nonly,Vx7#kMp2wZq9\n")
        text = format_text(result)
        self.assertIn("passaudit 1.0.0: audited 1 account, 1 finding (critical 0, high 0, medium 0, low 1)", text)
        self.assertIn("1 finding (PA-003)", text)

    def test_account_risk_lines(self):
        result = audit_csv("username,password\nalice,password\nbob,Quiet-Harbor-83-Pebble$\n")
        text = format_text(result)
        self.assertIn("Accounts:", text)
        self.assertIn("alice", text)
        self.assertIn("critical", text)
        self.assertIn("3 findings (PA-004, PA-002, PA-012)", text)
        self.assertIn("bob", text)
        self.assertIn("none", text)
        self.assertIn("0 findings", text)

    def test_finding_block_format(self):
        result = audit_csv("username,password\nalice,Qwerty!\n")
        text = format_text(result)
        self.assertIn("[CRITICAL] PA-001 Very short password - test.csv account 0 (alice)", text)
        self.assertIn("  Password length 7 is below the minimum of 8 characters.", text)
        self.assertIn("  Evidence: length=7; minimum=8", text)
        self.assertIn("  Fix: Use a unique password or passphrase of at least 16 characters", text)

    def test_list_evidence_is_json_encoded(self):
        result = audit_csv("username,password\nalice,password\nbob,password\n")
        text = format_text(result)
        self.assertIn('Evidence: shared_with=["bob"]; accounts_sharing=2', text)

    def test_finding_severity_labels_are_uppercase(self):
        result = audit_csv("username,password\nalice,password\n")
        text = format_text(result)
        for label in ("[CRITICAL]", "[HIGH]", "[LOW]"):
            self.assertIn(label, text)

    def test_text_ends_with_newline(self):
        result = audit_csv("username,password\nalice,password\n")
        self.assertTrue(format_text(result).endswith("\n"))


class JsonFormatTests(unittest.TestCase):
    def setUp(self):
        self.result = audit_csv("username,password,role\namanda,Summer2024!,analyst\nbrian,Quiet-Harbor-83-Pebble$,engineer\n", "custom.csv")
        self.report = json.loads(format_json(self.result))

    def test_top_level_keys(self):
        self.assertEqual(
            set(self.report),
            {"tool", "version", "file", "accounts_audited", "summary", "accounts", "findings"},
        )

    def test_top_level_values(self):
        self.assertEqual(self.report["tool"], "passaudit")
        self.assertEqual(self.report["version"], "1.0.0")
        self.assertEqual(self.report["file"], "custom.csv")
        self.assertEqual(self.report["accounts_audited"], 2)

    def test_summary_counts(self):
        self.assertEqual(
            self.report["summary"],
            {"total": 2, "critical": 0, "high": 1, "medium": 0, "low": 1},
        )

    def test_account_entries(self):
        self.assertEqual(
            self.report["accounts"][0],
            {
                "index": 0,
                "username": "amanda",
                "role": "analyst",
                "risk": "high",
                "finding_count": 2,
                "rule_ids": ["PA-002", "PA-009"],
            },
        )
        self.assertEqual(
            self.report["accounts"][1],
            {
                "index": 1,
                "username": "brian",
                "role": "engineer",
                "risk": "none",
                "finding_count": 0,
                "rule_ids": [],
            },
        )

    def test_finding_entries_have_expected_fields(self):
        finding = self.report["findings"][0]
        self.assertEqual(
            set(finding),
            {
                "rule_id", "severity", "file", "account_index", "username",
                "title", "detail", "remediation", "evidence",
            },
        )
        self.assertEqual(finding["rule_id"], "PA-002")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["file"], "custom.csv")
        self.assertEqual(finding["account_index"], 0)
        self.assertEqual(finding["username"], "amanda")
        self.assertEqual(finding["title"], "Short password")
        self.assertEqual(finding["evidence"], {"length": 11, "preferred": 16})

    def test_findings_are_ordered(self):
        self.assertEqual([f["rule_id"] for f in self.report["findings"]], ["PA-002", "PA-009"])

    def test_json_report_never_contains_passwords(self):
        blob = format_json(self.result)
        self.assertNotIn("Summer2024!", blob)
        self.assertNotIn("Quiet-Harbor-83-Pebble$", blob)

    def test_json_ends_with_newline(self):
        self.assertTrue(format_json(self.result).endswith("\n"))


class RenderTests(unittest.TestCase):
    def test_render_text(self):
        result = audit_csv("username,password\na,password\n")
        self.assertEqual(render(result, "text"), format_text(result))

    def test_render_json(self):
        result = audit_csv("username,password\na,password\n")
        self.assertEqual(json.loads(render(result, "json")), build_report(result))

    def test_render_unknown_format_raises(self):
        result = audit_csv("username,password\na,password\n")
        with self.assertRaises(ValueError):
            render(result, "sarif")


class RulesTextTests(unittest.TestCase):
    def setUp(self):
        self.text = format_rules_text()

    def test_every_rule_id_appears_once(self):
        for rule in RULES:
            self.assertEqual(self.text.count(rule.id), 1, rule.id)

    def test_every_rule_has_a_fix_line(self):
        self.assertEqual(self.text.count("Fix:"), len(RULES))

    def test_rule_line_format(self):
        self.assertIn("PA-004  critical  Common password", self.text)
        self.assertIn("PA-003  low       Medium-short password", self.text)

    def test_rule_description_present(self):
        self.assertIn("Password matches one of the 50 most common passwords", self.text)

    def test_rules_text_ends_with_newline(self):
        self.assertTrue(self.text.endswith("\n"))


if __name__ == "__main__":
    unittest.main()
