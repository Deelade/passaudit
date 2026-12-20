"""CSV parsing, loading and end-to-end auditing tests."""

import tempfile
import unittest
from pathlib import Path

from passaudit.engine import audit_accounts, audit_path, load_accounts, parse_accounts
from passaudit.models import Account, PassAuditError

from tests.support import audit_csv, ids

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


class ParsingTests(unittest.TestCase):
    def test_parse_basic_two_columns(self):
        accounts = parse_accounts("username,password\nalice,Quiet-Harbor-83#\nbob,Velvet-Canyon-47#\n")
        self.assertEqual(len(accounts), 2)
        self.assertEqual(accounts[0].username, "alice")
        self.assertEqual(accounts[0].password, "Quiet-Harbor-83#")
        self.assertEqual(accounts[0].role, "")
        self.assertEqual(accounts[1].username, "bob")

    def test_parse_with_role_column(self):
        accounts = parse_accounts("username,password,role\nalice,Secret-92#k,admin\n")
        self.assertEqual(accounts[0].role, "admin")

    def test_parse_missing_optional_role_is_empty(self):
        accounts = parse_accounts("username,password,role\nalice,Secret-92#k\n")
        self.assertEqual(accounts[0].role, "")

    def test_parse_reordered_columns(self):
        accounts = parse_accounts("password,username\nSecret-92#k,alice\n")
        self.assertEqual(accounts[0].username, "alice")
        self.assertEqual(accounts[0].password, "Secret-92#k")

    def test_parse_extra_columns_are_ignored(self):
        accounts = parse_accounts("username,password,role,department,notes\nalice,Secret-92#k,admin,IT,hello\n")
        self.assertEqual((accounts[0].username, accounts[0].role), ("alice", "admin"))

    def test_parse_header_is_case_and_space_insensitive(self):
        accounts = parse_accounts(" Username , PASSWORD , Role \nalice,Secret-92#k,analyst\n")
        self.assertEqual((accounts[0].username, accounts[0].password, accounts[0].role), ("alice", "Secret-92#k", "analyst"))

    def test_parse_blank_lines_are_skipped(self):
        accounts = parse_accounts("\n\nusername,password\n\nalice,Secret-92#k\n\nbob,Other-92#k\n\n")
        self.assertEqual([a.username for a in accounts], ["alice", "bob"])

    def test_parse_whitespace_only_lines_are_skipped(self):
        accounts = parse_accounts("username,password\n   \nalice,Secret-92#k\n,,\n")
        self.assertEqual([a.username for a in accounts], ["alice"])

    def test_parse_quoted_password_with_comma(self):
        accounts = parse_accounts('username,password\nalice,"Vault,Leaf,92#"\n')
        self.assertEqual(accounts[0].password, "Vault,Leaf,92#")

    def test_parse_quoted_password_with_spaces_is_preserved(self):
        accounts = parse_accounts('username,password\nalice," Secret-92#k "\n')
        self.assertEqual(accounts[0].password, " Secret-92#k ")

    def test_parse_unquoted_password_with_spaces_is_preserved(self):
        accounts = parse_accounts("username,password\nalice, Secret-92#k \n")
        self.assertEqual(accounts[0].password, " Secret-92#k ")

    def test_parse_username_is_trimmed(self):
        accounts = parse_accounts("username,password\n  alice  ,Secret-92#k\n")
        self.assertEqual(accounts[0].username, "alice")

    def test_parse_indices_are_sequential_from_zero(self):
        accounts = parse_accounts("username,password\na,Vx7#kMp2wZq9\nb,Vx7#kMp2wZq9\nc,Vx7#kMp2wZq9\n")
        self.assertEqual([a.index for a in accounts], [0, 1, 2])

    def test_parse_empty_password_is_allowed(self):
        accounts = parse_accounts("username,password\nalice,\n")
        self.assertEqual(accounts[0].password, "")

    def test_parse_bom_is_stripped(self):
        accounts = parse_accounts("\ufeffusername,password\nalice,Secret-92#k\n")
        self.assertEqual(accounts[0].username, "alice")
        self.assertEqual(accounts[0].password, "Secret-92#k")

    def test_parse_windows_line_endings(self):
        accounts = parse_accounts("username,password\r\nalice,Secret-92#k\r\nbob,Other-92#k\r\n")
        self.assertEqual(len(accounts), 2)
        self.assertEqual(accounts[0].password, "Secret-92#k")

    def test_parse_without_trailing_newline(self):
        accounts = parse_accounts("username,password\nalice,Secret-92#k")
        self.assertEqual(accounts[0].username, "alice")

    def test_parse_unicode_usernames_and_passwords(self):
        accounts = parse_accounts("username,password\njose,Contraseña-Árbol-92#\n")
        self.assertEqual(accounts[0].username, "jose")
        self.assertEqual(accounts[0].password, "Contraseña-Árbol-92#")

    def test_parse_returns_tuple_of_accounts(self):
        accounts = parse_accounts("username,password\nalice,Secret-92#k\n")
        self.assertIsInstance(accounts, tuple)
        self.assertIsInstance(accounts[0], Account)


class ParsingErrorTests(unittest.TestCase):
    def test_empty_file_is_rejected(self):
        with self.assertRaises(PassAuditError) as ctx:
            parse_accounts("", "empty.csv")
        self.assertIn("empty.csv: file is empty", str(ctx.exception))

    def test_whitespace_only_file_is_rejected(self):
        with self.assertRaises(PassAuditError) as ctx:
            parse_accounts("\n  \n", "blank.csv")
        self.assertIn("file is empty", str(ctx.exception))

    def test_header_only_file_is_rejected(self):
        with self.assertRaises(PassAuditError) as ctx:
            parse_accounts("username,password\n")
        self.assertIn("no account rows found", str(ctx.exception))

    def test_missing_password_column(self):
        with self.assertRaises(PassAuditError) as ctx:
            parse_accounts("username,role\nalice,admin\n")
        self.assertIn("missing required column(s): password", str(ctx.exception))

    def test_missing_username_column(self):
        with self.assertRaises(PassAuditError) as ctx:
            parse_accounts("password,role\nSecret-92#k,admin\n")
        self.assertIn("missing required column(s): username", str(ctx.exception))

    def test_missing_both_columns_are_listed(self):
        with self.assertRaises(PassAuditError) as ctx:
            parse_accounts("name,secret\nalice,Secret-92#k\n")
        self.assertIn("missing required column(s): username, password", str(ctx.exception))

    def test_duplicate_username_column(self):
        with self.assertRaises(PassAuditError) as ctx:
            parse_accounts("username,password,username\nalice,Secret-92#k,alice2\n")
        self.assertIn("duplicate 'username' column", str(ctx.exception))

    def test_duplicate_password_column(self):
        with self.assertRaises(PassAuditError) as ctx:
            parse_accounts("username,password,password\nalice,Secret-92#k,Other-92#k\n")
        self.assertIn("duplicate 'password' column", str(ctx.exception))

    def test_row_too_short(self):
        with self.assertRaises(PassAuditError) as ctx:
            parse_accounts("username,password\nalice\n")
        self.assertIn("line 2: expected at least 2 columns, found 1", str(ctx.exception))

    def test_row_missing_password_when_columns_reordered(self):
        with self.assertRaises(PassAuditError) as ctx:
            parse_accounts("password,username\nSecret-92#k\n")
        self.assertIn("line 2: expected at least 2 columns, found 1", str(ctx.exception))

    def test_empty_username_is_rejected(self):
        with self.assertRaises(PassAuditError) as ctx:
            parse_accounts("username,password\n,Secret-92#k\n")
        self.assertIn("line 2: username is empty", str(ctx.exception))

    def test_blank_username_in_later_line_reports_line_number(self):
        with self.assertRaises(PassAuditError) as ctx:
            parse_accounts("username,password\nalice,Secret-92#k\nbob,Other-92#k\n,Secret-92#k\n")
        self.assertIn("line 4: username is empty", str(ctx.exception))


class LoadAccountsTests(unittest.TestCase):
    def test_load_accounts_from_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "accounts.csv"
            path.write_text("username,password,role\nalice,Secret-92#k,admin\n", encoding="utf-8")
            accounts = load_accounts(path)
        self.assertEqual(accounts[0].username, "alice")
        self.assertEqual(accounts[0].role, "admin")

    def test_load_accounts_accepts_string_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "accounts.csv"
            path.write_text("username,password\nalice,Secret-92#k\n", encoding="utf-8")
            accounts = load_accounts(str(path))
        self.assertEqual(len(accounts), 1)

    def test_load_accounts_strips_utf8_bom(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "accounts.csv"
            path.write_bytes(b"\xef\xbb\xbfusername,password\nalice,Secret-92#k\n")
            accounts = load_accounts(path)
        self.assertEqual(accounts[0].username, "alice")

    def test_load_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing.csv"
            with self.assertRaises(PassAuditError) as ctx:
                load_accounts(path)
        self.assertIn("no such file or directory", str(ctx.exception))

    def test_load_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(PassAuditError) as ctx:
                load_accounts(tmp)
        self.assertIn("is a directory", str(ctx.exception))

    def test_load_invalid_utf8_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.csv"
            path.write_bytes(b"username,password\n\xff\xfe,Secret-92#k\n")
            with self.assertRaises(PassAuditError) as ctx:
                load_accounts(path)
        self.assertIn("not valid UTF-8", str(ctx.exception))


class AuditTests(unittest.TestCase):
    def test_audit_counts_and_summary(self):
        result = audit_csv("username,password\nalice,password\n")
        self.assertEqual(result.accounts_audited, 1)
        self.assertEqual(result.summary()["total"], len(result.findings))
        self.assertEqual(result.summary()["critical"], 1)
        self.assertEqual(result.summary()["high"], 1)
        self.assertEqual(result.summary()["medium"], 0)
        self.assertEqual(result.summary()["low"], 1)

    def test_audit_file_label_is_preserved(self):
        result = audit_csv("username,password\nalice,password\n", file="custom/export.csv")
        self.assertEqual(result.file, "custom/export.csv")
        self.assertTrue(all(f.file == "custom/export.csv" for f in result.findings))

    def test_risk_levels_for_each_account(self):
        csv_text = (
            "username,password,role\n"
            "alice,Quiet-Harbor-83-Pebble$,user\n"
            "bob,Vx7#kMp2wZq9,user\n"
            "carol,Quartz1234Vault7#,user\n"
            "dave,Summer2024!,user\n"
            "erin,password,user\n"
        )
        result = audit_csv(csv_text)
        risks = [(a.username, a.risk, a.finding_count) for a in result.accounts]
        self.assertEqual(
            risks,
            [
                ("alice", "none", 0),
                ("bob", "low", 1),
                ("carol", "medium", 1),
                ("dave", "high", 2),
                ("erin", "critical", 3),
            ],
        )

    def test_account_roles_are_kept(self):
        result = audit_csv("username,password,role\nalice,password,admin\n")
        self.assertEqual(result.accounts[0].role, "admin")

    def test_findings_are_sorted_by_severity_then_account_then_rule(self):
        csv_text = (
            "username,password\n"
            "alice,password\n"
            "bob,Summer2024!\n"
            "carol,aabbccdd\n"
            "dave,Vx7#kMp2wZq9\n"
        )
        result = audit_csv(csv_text)
        self.assertEqual(
            ids(result.findings),
            ["PA-004", "PA-002", "PA-002", "PA-002", "PA-015", "PA-012", "PA-009", "PA-012", "PA-003"],
        )

    def test_account_rule_ids_follow_finding_order(self):
        result = audit_csv("username,password\nalice,password\n")
        self.assertEqual(result.accounts[0].rule_ids, ("PA-004", "PA-002", "PA-012"))

    def test_account_summary_indices_match_accounts(self):
        csv_text = "username,password\na,password\nb,password\nc,Quiet-Harbor-83-Pebble$\n"
        result = audit_csv(csv_text)
        self.assertEqual([a.index for a in result.accounts], [0, 1, 2])
        self.assertEqual([a.risk for a in result.accounts], ["critical", "critical", "none"])

    def test_audit_accounts_accepts_empty_sequence(self):
        result = audit_accounts((), "empty.csv")
        self.assertEqual(result.accounts_audited, 0)
        self.assertEqual(result.findings, ())
        self.assertEqual(result.summary()["total"], 0)

    def test_audit_path_loads_and_audits(self):
        result = audit_path(EXAMPLES / "mixed.csv")
        self.assertEqual(result.accounts_audited, 5)
        self.assertEqual(result.summary()["total"], 4)


class ExampleFileTests(unittest.TestCase):
    def test_weak_example_counts(self):
        result = audit_path(EXAMPLES / "weak.csv")
        self.assertEqual(result.accounts_audited, 8)
        self.assertEqual(
            result.summary(),
            {"total": 21, "critical": 6, "high": 5, "medium": 5, "low": 5},
        )

    def test_weak_example_risks(self):
        result = audit_path(EXAMPLES / "weak.csv")
        risks = {a.username: a.risk for a in result.accounts}
        self.assertEqual(
            risks,
            {
                "alice": "critical",
                "bob": "critical",
                "carol": "high",
                "dave": "critical",
                "erin": "high",
                "frank": "high",
                "grace": "none",
                "heidi": "critical",
            },
        )

    def test_mixed_example_counts(self):
        result = audit_path(EXAMPLES / "mixed.csv")
        self.assertEqual(result.accounts_audited, 5)
        self.assertEqual(
            result.summary(),
            {"total": 4, "critical": 0, "high": 3, "medium": 0, "low": 1},
        )

    def test_mixed_example_accounts(self):
        result = audit_path(EXAMPLES / "mixed.csv")
        by_name = {a.username: (a.risk, a.rule_ids) for a in result.accounts}
        self.assertEqual(by_name["amanda"], ("high", ("PA-002", "PA-009")))
        self.assertEqual(by_name["brian"], ("high", ("PA-017",)))
        self.assertEqual(by_name["carmen"], ("high", ("PA-017",)))
        self.assertEqual(by_name["derek"], ("none", ()))
        self.assertEqual(by_name["erin"], ("none", ()))

    def test_strong_example_has_no_findings(self):
        result = audit_path(EXAMPLES / "strong.csv")
        self.assertEqual(result.accounts_audited, 3)
        self.assertEqual(result.summary(), {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
        self.assertEqual([a.risk for a in result.accounts], ["none", "none", "none"])

    def test_examples_have_no_raw_passwords_in_findings(self):
        passwords = [
            "123456", "carol1999", "Qwerty!", "aaaaaaaa",
            "Passw0rd123", "Tr0ub4dor&3-Vine", "welcome",
            "Summer2024!", "Quiet-Harbor-83-Pebble$", "Bright-Path-82-Candle*",
            "Velvet-Canyon-47-Lantern#", "Copper-Falcon-29-Meadow%", "Mossy-River-58-Compass&",
        ]
        for name in ("weak.csv", "mixed.csv", "strong.csv"):
            result = audit_path(EXAMPLES / name)
            blob = repr([f.to_dict() for f in result.findings])
            for password in passwords:
                self.assertNotIn(password, blob, name)


if __name__ == "__main__":
    unittest.main()
