"""Reused-password detection tests."""

import json
import unittest

from passaudit.models import Account
from passaudit.rules import reuse_findings

from tests.support import audit_csv, has, ids


def accounts(*rows):
    return tuple(
        Account(index=index, username=username, password=password, role="")
        for index, (username, password) in enumerate(rows)
    )


class ReuseRuleTests(unittest.TestCase):
    def test_shared_password_across_two_usernames_flags_both(self):
        items = reuse_findings(accounts(("alice", "Shared-Vault-92#k"), ("bob", "Shared-Vault-92#k")), "t.csv")
        self.assertEqual(ids(items), ["PA-017", "PA-017"])
        self.assertEqual(items[0].username, "alice")
        self.assertEqual(items[0].evidence, {"shared_with": ["bob"], "accounts_sharing": 2})
        self.assertEqual(items[1].username, "bob")
        self.assertEqual(items[1].evidence, {"shared_with": ["alice"], "accounts_sharing": 2})

    def test_three_accounts_sharing_are_all_flagged(self):
        items = reuse_findings(
            accounts(
                ("alice", "Shared-Vault-92#k"),
                ("bob", "Shared-Vault-92#k"),
                ("carol", "Shared-Vault-92#k"),
            ),
            "t.csv",
        )
        self.assertEqual(len(items), 3)
        self.assertEqual(items[0].evidence["shared_with"], ["bob", "carol"])
        self.assertEqual(items[0].evidence["accounts_sharing"], 3)
        self.assertEqual(items[2].evidence["shared_with"], ["alice", "bob"])

    def test_unique_passwords_are_not_flagged(self):
        items = reuse_findings(
            accounts(("alice", "Quiet-Harbor-83-Pebble$"), ("bob", "Velvet-Canyon-47-Lantern#")),
            "t.csv",
        )
        self.assertEqual(items, [])

    def test_duplicate_rows_for_same_username_are_not_reuse(self):
        items = reuse_findings(
            accounts(("alice", "Shared-Vault-92#k"), ("alice", "Shared-Vault-92#k")),
            "t.csv",
        )
        self.assertEqual(items, [])

    def test_duplicate_username_and_other_username_flags_all_rows(self):
        items = reuse_findings(
            accounts(
                ("alice", "Shared-Vault-92#k"),
                ("alice", "Shared-Vault-92#k"),
                ("bob", "Shared-Vault-92#k"),
            ),
            "t.csv",
        )
        self.assertEqual(len(items), 3)
        for item in items:
            self.assertEqual(item.evidence["accounts_sharing"], 2)
        self.assertEqual(items[2].username, "bob")
        self.assertEqual(items[2].evidence["shared_with"], ["alice"])

    def test_empty_passwords_are_not_flagged_as_reused(self):
        items = reuse_findings(accounts(("alice", ""), ("bob", "")), "t.csv")
        self.assertEqual(items, [])

    def test_password_reuse_is_case_sensitive(self):
        items = reuse_findings(
            accounts(("alice", "Vault-92#k"), ("bob", "vault-92#k")),
            "t.csv",
        )
        self.assertEqual(items, [])

    def test_finding_metadata_and_no_password_leak(self):
        password = "Shared-Vault-92#k"
        items = reuse_findings(accounts(("alice", password), ("bob", password)), "t.csv")
        item = items[0]
        self.assertEqual(item.rule_id, "PA-017")
        self.assertEqual(item.severity, "high")
        self.assertEqual(item.title, "Reused password")
        self.assertEqual(item.file, "t.csv")
        self.assertEqual(item.account_index, 0)
        self.assertNotIn(password, item.detail)
        self.assertNotIn(password, json.dumps(item.evidence))

    def test_detail_lists_other_usernames(self):
        items = reuse_findings(accounts(("alice", "Shared-Vault-92#k"), ("bob", "Shared-Vault-92#k")), "t.csv")
        self.assertIn("bob", items[0].detail)

    def test_reuse_is_reported_in_full_audit(self):
        csv_text = "username,password\n" "alice,Shared-Vault-92#k\n" "bob,Shared-Vault-92#k\n"
        result = audit_csv(csv_text)
        self.assertEqual([f.rule_id for f in result.findings], ["PA-017", "PA-017"])
        self.assertEqual(result.summary()["high"], 2)
        self.assertEqual(result.accounts[0].risk, "high")
        self.assertEqual(result.accounts[0].rule_ids, ("PA-017",))
        self.assertEqual(result.accounts[1].rule_ids, ("PA-017",))

    def test_reuse_combines_with_other_rules(self):
        csv_text = "username,password\n" "alice,password\n" "bob,password\n"
        result = audit_csv(csv_text)
        self.assertTrue(has(result.findings, "PA-017"))
        self.assertTrue(has(result.findings, "PA-004"))
        self.assertEqual(result.accounts[0].risk, "critical")
        self.assertIn("PA-017", result.accounts[0].rule_ids)


if __name__ == "__main__":
    unittest.main()
