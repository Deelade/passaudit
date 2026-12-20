"""Report renderers: text and JSON."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import SEVERITIES, AuditResult, Rule
from .rules import RULES

FORMATS = ("text", "json")


def _account_count(count: int) -> str:
    return f"{count} account" if count == 1 else f"{count} accounts"


def _finding_count(count: int) -> str:
    return f"{count} finding" if count == 1 else f"{count} findings"


def _evidence_text(evidence: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, value in evidence.items():
        if isinstance(value, str):
            parts.append(f"{key}={value}")
        else:
            parts.append(f"{key}={json.dumps(value)}")
    return "; ".join(parts)


def _account_label(username: str, role: str) -> str:
    return f"{username}, {role}" if role else username


def format_text(result: AuditResult) -> str:
    """Human readable report: summary, per-account risk lines and findings."""
    summary = result.summary()
    lines = [
        f"passaudit {__version__}: audited {_account_count(result.accounts_audited)}, "
        f"{_finding_count(summary['total'])} "
        f"(critical {summary['critical']}, high {summary['high']}, "
        f"medium {summary['medium']}, low {summary['low']})"
    ]
    if result.accounts:
        lines.append("")
        lines.append("Accounts:")
        width = max(len(account.username) for account in result.accounts)
        for account in result.accounts:
            count = _finding_count(account.finding_count)
            lines.append(
                f"  {account.username:<{width}}  {account.risk:<8}  {count}"
                + (f" ({', '.join(account.rule_ids)})" if account.rule_ids else "")
            )
    if not result.findings:
        lines.append("")
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    for finding in result.findings:
        lines.append("")
        lines.append(
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.title} - "
            f"{finding.file} account {finding.account_index} "
            f"({finding.username})"
        )
        lines.append(f"  {finding.detail}")
        lines.append(f"  Evidence: {_evidence_text(finding.evidence)}")
        lines.append(f"  Fix: {finding.remediation}")
    return "\n".join(lines) + "\n"


def build_report(result: AuditResult) -> dict[str, Any]:
    """Build the JSON report structure."""
    summary = result.summary()
    return {
        "tool": "passaudit",
        "version": __version__,
        "file": result.file,
        "accounts_audited": result.accounts_audited,
        "summary": {
            "total": summary["total"],
            **{severity: summary[severity] for severity in SEVERITIES},
        },
        "accounts": [account.to_dict() for account in result.accounts],
        "findings": [finding.to_dict() for finding in result.findings],
    }


def format_json(result: AuditResult) -> str:
    return json.dumps(build_report(result), indent=2) + "\n"


def render(result: AuditResult, fmt: str) -> str:
    """Render an audit result in the requested format."""
    if fmt == "text":
        return format_text(result)
    if fmt == "json":
        return format_json(result)
    raise ValueError(f"unknown format: {fmt}")


def format_rules_text(rules: tuple[Rule, ...] = RULES) -> str:
    """Plain text listing of every rule with its fix."""
    lines: list[str] = []
    for rule in rules:
        lines.append(f"{rule.id}  {rule.severity:<8}  {rule.title}")
        lines.append(f"    {rule.description}")
        lines.append(f"    Fix: {rule.remediation}")
    return "\n".join(lines) + "\n"
