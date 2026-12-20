"""CSV loading, account parsing and auditing for passaudit."""

from __future__ import annotations

import csv
import io
from pathlib import Path

from .models import (
    RISK_NONE,
    SEVERITY_RANK,
    Account,
    AccountSummary,
    AuditResult,
    Finding,
    PassAuditError,
)
from .rules import evaluate_account, reuse_findings

REQUIRED_COLUMNS = ("username", "password")


def parse_accounts(text: str, label: str = "accounts.csv") -> tuple[Account, ...]:
    """Validate and normalize CSV text into account rows.

    The header needs ``username`` and ``password`` columns (case-insensitive).
    A ``role`` column is optional; extra columns are ignored. The password is
    kept exactly as written, including whitespace and control characters.
    """
    if text.startswith("\ufeff"):
        text = text[1:]
    rows = [row for row in csv.reader(io.StringIO(text)) if any(cell.strip() != "" for cell in row)]
    if not rows:
        raise PassAuditError(
            f"{label}: file is empty; expected a header row with username,password"
        )

    header = [cell.strip().lower() for cell in rows[0]]
    missing = [column for column in REQUIRED_COLUMNS if column not in header]
    if missing:
        raise PassAuditError(
            f"{label}: missing required column(s): {', '.join(missing)}"
        )
    for column in REQUIRED_COLUMNS:
        if header.count(column) > 1:
            raise PassAuditError(f"{label}: duplicate '{column}' column in header")

    user_idx = header.index("username")
    pass_idx = header.index("password")
    role_idx = header.index("role") if "role" in header else None
    needed = max(user_idx, pass_idx)

    accounts: list[Account] = []
    for line_number, row in enumerate(rows[1:], start=2):
        if len(row) <= needed:
            raise PassAuditError(
                f"{label}: line {line_number}: expected at least {needed + 1} "
                f"columns, found {len(row)}"
            )
        username = row[user_idx].strip()
        if not username:
            raise PassAuditError(f"{label}: line {line_number}: username is empty")
        password = row[pass_idx]
        role = ""
        if role_idx is not None and len(row) > role_idx:
            role = row[role_idx].strip()
        accounts.append(
            Account(index=len(accounts), username=username, password=password, role=role)
        )

    if not accounts:
        raise PassAuditError(f"{label}: no account rows found")
    return tuple(accounts)


def load_accounts(path: str | Path) -> tuple[Account, ...]:
    """Read one CSV export from disk and parse its accounts."""
    root = Path(path)
    if not root.exists():
        raise PassAuditError(f"{root}: no such file or directory")
    if root.is_dir():
        raise PassAuditError(f"{root}: is a directory; pass one CSV export file")
    try:
        raw = root.read_bytes()
    except OSError as exc:
        raise PassAuditError(f"{root}: cannot read file: {exc.strerror or exc}") from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PassAuditError(f"{root}: file is not valid UTF-8 text") from exc
    return parse_accounts(text, root.as_posix())


def _account_summaries(
    accounts: tuple[Account, ...], findings: tuple[Finding, ...]
) -> tuple[AccountSummary, ...]:
    grouped: dict[int, list[Finding]] = {account.index: [] for account in accounts}
    for finding in findings:
        grouped.setdefault(finding.account_index, []).append(finding)

    summaries: list[AccountSummary] = []
    for account in accounts:
        hits = grouped.get(account.index, [])
        risk = RISK_NONE
        if hits:
            risk = max((finding.severity for finding in hits), key=SEVERITY_RANK.__getitem__)
        summaries.append(
            AccountSummary(
                index=account.index,
                username=account.username,
                role=account.role,
                risk=risk,
                finding_count=len(hits),
                rule_ids=tuple(finding.rule_id for finding in hits),
            )
        )
    return tuple(summaries)


def audit_accounts(accounts: tuple[Account, ...], file: str = "accounts.csv") -> AuditResult:
    """Run every rule on a parsed account list."""
    findings: list[Finding] = []
    for account in accounts:
        findings.extend(evaluate_account(account, file))
    findings.extend(reuse_findings(accounts, file))
    findings.sort(
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.account_index, f.rule_id)
    )
    frozen = tuple(findings)
    return AuditResult(
        file=file,
        accounts_audited=len(accounts),
        findings=frozen,
        accounts=_account_summaries(accounts, frozen),
    )


def audit_path(path: str | Path) -> AuditResult:
    """Load one CSV export and audit it."""
    root = Path(path)
    accounts = load_accounts(root)
    return audit_accounts(accounts, root.as_posix())
