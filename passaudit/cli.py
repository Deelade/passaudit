"""Command line interface for passaudit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .engine import audit_path
from .formats import FORMATS, format_rules_text, render
from .models import SEVERITIES, SEVERITY_RANK, PassAuditError

DESCRIPTION = (
    "Offline password hygiene auditor for CSV account exports (username,password[,role]). "
    "Use only on data you own or are authorized to audit. Findings never include the password."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="passaudit",
        description=DESCRIPTION,
    )
    parser.add_argument(
        "--version", action="version", version=f"passaudit {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit = subparsers.add_parser(
        "audit",
        help="audit a CSV export of accounts (username,password[,role])",
        description=DESCRIPTION,
    )
    audit.add_argument("path", help="path to the accounts CSV export")
    audit.add_argument(
        "--format",
        choices=FORMATS,
        default="text",
        help="report format (default: text)",
    )
    audit.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    audit.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="write the report to FILE instead of stdout",
    )

    subparsers.add_parser("rules", help="list all detection rules")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        sys.stdout.write(format_rules_text())
        return 0

    if args.command == "audit":
        try:
            result = audit_path(args.path)
        except PassAuditError as exc:
            print(f"passaudit: error: {exc}", file=sys.stderr)
            return 2

        report = render(result, args.format)
        if args.output:
            try:
                Path(args.output).write_text(report, encoding="utf-8")
            except OSError as exc:
                print(
                    f"passaudit: error: cannot write {args.output}: "
                    f"{exc.strerror or exc}",
                    file=sys.stderr,
                )
                return 2
        else:
            sys.stdout.write(report)

        threshold = SEVERITY_RANK[args.min_severity]
        if any(SEVERITY_RANK[finding.severity] >= threshold for finding in result.findings):
            return 1
        return 0

    parser.error(f"unknown command: {args.command}")  # pragma: no cover
    return 2
