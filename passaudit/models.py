"""Data models shared by the passaudit modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
RISK_NONE = "none"


class PassAuditError(Exception):
    """Raised when an account list cannot be read, parsed or understood."""


@dataclass(frozen=True)
class Rule:
    """Metadata for one detection rule."""

    id: str
    title: str
    severity: str
    description: str
    remediation: str
    security_severity: str
    tags: tuple[str, ...]


@dataclass(frozen=True)
class Account:
    """One account row from the CSV export. The password is never printed in reports."""

    index: int
    username: str
    password: str
    role: str = ""


@dataclass(frozen=True)
class Finding:
    """One rule hit on one account."""

    rule_id: str
    severity: str
    file: str
    account_index: int
    username: str
    title: str
    detail: str
    remediation: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "account_index": self.account_index,
            "username": self.username,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class AccountSummary:
    """Per-account risk line shown in text and JSON reports."""

    index: int
    username: str
    role: str
    risk: str
    finding_count: int
    rule_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "username": self.username,
            "role": self.role,
            "risk": self.risk,
            "finding_count": self.finding_count,
            "rule_ids": list(self.rule_ids),
        }


@dataclass(frozen=True)
class AuditResult:
    """Result of auditing one CSV export."""

    file: str
    accounts_audited: int
    findings: tuple[Finding, ...] = field(default_factory=tuple)
    accounts: tuple[AccountSummary, ...] = field(default_factory=tuple)

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {"total": len(self.findings)}
        for severity in SEVERITIES:
            counts[severity] = sum(1 for f in self.findings if f.severity == severity)
        return counts
