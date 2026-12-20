"""Shared helpers for the passaudit test suite."""

from passaudit.engine import audit_accounts, parse_accounts
from passaudit.models import Account
from passaudit.rules import evaluate_account


def make_account(username="user1", password="Xy7#kLm2qRsT", role="", index=0):
    """Build an Account with test-friendly defaults."""
    return Account(index=index, username=username, password=password, role=role)


def findings_for(password, username="user1", role="", index=0, file="test.csv"):
    """Evaluate one account against every single-account rule."""
    account = make_account(username, password, role, index)
    return evaluate_account(account, file)


def ids(findings):
    """Return the rule IDs of findings in order."""
    return [finding.rule_id for finding in findings]


def has(findings, rule_id):
    """True when the finding list contains the rule ID."""
    return any(finding.rule_id == rule_id for finding in findings)


def finding(findings, rule_id):
    """Return the first finding with the rule ID, or None."""
    for item in findings:
        if item.rule_id == rule_id:
            return item
    return None


def audit_csv(text, file="test.csv"):
    """Parse CSV text and audit it end to end."""
    return audit_accounts(parse_accounts(text, file), file)
