# PassAudit

[![CI](https://github.com/Deelade/passaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/Deelade/passaudit/actions/workflows/ci.yml)

Offline password hygiene auditor for exported account lists. PassAudit reads a CSV export (`username,password[,role]`), checks every account against 17 rules mapped to stable IDs and severities, and reports findings as text or JSON. Reports never include the password itself. Written in Python 3.10+ with zero external dependencies.

## Authorized use

Use PassAudit only on exports you own or are explicitly authorized to audit. A password export is sensitive data: keep it out of git, delete it when the audit is done, and store it only on a trusted disk. The bundled `examples/` files use fake data. Findings show derived facts only (length, rule IDs, entropy, username fragments), never the password.

## Why

Weak and reused passwords remain a top way accounts get taken over. An account export often sits in a spreadsheet with no easy way to see which rows break basic hygiene rules (short passwords, common passwords, username-based passwords, reused passwords). PassAudit is a fast offline check you can run in a terminal, a help-desk workflow or a CI job on a test export before accounts are created or reviewed.

## How it works

1. **Parse** one CSV file with a header row. `username` and `password` are required; `role` is optional; extra columns are ignored. The password is kept exactly as written, including whitespace and control characters.
2. **Evaluate** every account against the single-account rule catalog (PA-001 to PA-016). Rules cover length tiers, the embedded top-50 common password list, username and email local-part overlap, repeated characters and blocks, sequential characters, keyboard walks, years, predictable endings, character sets, whitespace, control characters, Shannon entropy and very long passwords.
3. **Detect reuse** across accounts (PA-017): any password shared by two or more different usernames is flagged on every account that shares it.
4. **Report** findings sorted by severity (critical, high, medium, low), then file, account index and rule ID, with per-account risk levels and summary counts.

## Requirements

Python 3.10 or newer. No third-party packages.

## Usage

Run from the repository root:

```
python -m passaudit audit PATH [--format text|json] [--min-severity critical|high|medium|low] [-o FILE]
python -m passaudit rules
python -m passaudit --version
```

`PATH` is one CSV account export. Exit codes follow the `--min-severity` threshold (default `high`).

### Example: audit the bundled mixed export

```
$ python -m passaudit audit examples/mixed.csv
passaudit 1.0.0: audited 5 accounts, 4 findings (critical 0, high 3, medium 0, low 1)

Accounts:
  amanda  high      2 findings (PA-002, PA-009)
  brian   high      1 finding (PA-017)
  carmen  high      1 finding (PA-017)
  derek   none      0 findings
  erin    none      0 findings

[HIGH] PA-002 Short password - examples/mixed.csv account 0 (amanda)
  Password length 11 is short (8-11 characters).
  Evidence: length=11; preferred=16
  Fix: Extend the password or passphrase to at least 16 characters.

[HIGH] PA-017 Reused password - examples/mixed.csv account 1 (brian)
  Password is shared with 1 other account(s): carmen.
  Evidence: shared_with=["carmen"]; accounts_sharing=2
  Fix: Give every account a unique password, starting with email and admin accounts.

[HIGH] PA-017 Reused password - examples/mixed.csv account 2 (carmen)
  Password is shared with 1 other account(s): brian.
  Evidence: shared_with=["brian"]; accounts_sharing=2
  Fix: Give every account a unique password, starting with email and admin accounts.

[LOW] PA-009 Year in password - examples/mixed.csv account 0 (amanda)
  Password contains a four-digit year (19xx or 20xx).
  Evidence: year_pattern=19xx|20xx
  Fix: Remove years and dates from the password.
```

That run exits with code `1` because findings at or above the default `--min-severity high` threshold exist. The same file with `--min-severity critical` exits `0`.

### Second example: the weak export

```
$ python -m passaudit audit examples/weak.csv
passaudit 1.0.0: audited 8 accounts, 21 findings (critical 6, high 5, medium 5, low 5)

Accounts:
  alice  critical  3 findings (PA-004, PA-002, PA-012)
  bob    critical  4 findings (PA-001, PA-004, PA-007, PA-011)
  carol  high      3 findings (PA-002, PA-005, PA-009)
  dave   critical  3 findings (PA-001, PA-008, PA-010)
  erin   high      4 findings (PA-002, PA-006, PA-015, PA-012)
  frank  high      1 finding (PA-002)
  grace  none      0 findings
  heidi  critical  3 findings (PA-001, PA-004, PA-012)

[CRITICAL] PA-004 Common password - examples/weak.csv account 0 (alice)
  Password is on the embedded top-50 common password list.
  Evidence: in_common_list=true; list_size=50
  Fix: Choose a password that is not on any common-password list; a random passphrase of four to six words works well.
...
```

The full run lists all 21 findings and exits `1`. The `strong.csv` export (three unique passphrases, one per account) prints `No findings.` and exits `0`.

### Bundled examples

| File | What it contains | Result |
| --- | --- | --- |
| `examples/weak.csv` | 8 fake accounts: common passwords, a repeated-character password, a keyboard walk, a username-based password and a reused-free weak set | 21 findings (6 critical, 5 high, 5 medium, 5 low); exits 1 |
| `examples/mixed.csv` | 5 fake accounts: one short password with a year, one password shared by two users, two strong passphrases | 4 findings (3 high, 1 low); exits 1 |
| `examples/strong.csv` | 3 fake accounts with unique long passphrases | 0 findings; exits 0 |

### JSON output

```
$ python -m passaudit audit examples/mixed.csv --format json
{
  "tool": "passaudit",
  "version": "1.0.0",
  "file": "examples/mixed.csv",
  "accounts_audited": 5,
  "summary": {
    "total": 4,
    "critical": 0,
    "high": 3,
    "medium": 0,
    "low": 1
  },
  "accounts": [
    {
      "index": 0,
      "username": "amanda",
      "role": "analyst",
      "risk": "high",
      "finding_count": 2,
      "rule_ids": [
        "PA-002",
        "PA-009"
      ]
    },
    ...
  ],
  "findings": [
    {
      "rule_id": "PA-002",
      "severity": "high",
      "file": "examples/mixed.csv",
      "account_index": 0,
      "username": "amanda",
      "title": "Short password",
      "detail": "Password length 11 is short (8-11 characters).",
      "remediation": "Extend the password or passphrase to at least 16 characters.",
      "evidence": {
        "length": 11,
        "preferred": 16
      }
    },
    ...
  ]
}
```

The JSON report carries every account summary (`index`, `username`, `role`, `risk`, `finding_count`, `rule_ids`) and every finding. Use `-o report.json` to write to a file instead of stdout.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Audit completed, no finding at or above `--min-severity` (default `high`) |
| `1` | Audit completed and at least one finding is at or above `--min-severity` |
| `2` | Usage, I/O or parse error (missing path, directory, invalid UTF-8, missing header columns, short row, empty username, unwritable output) |

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| PA-001 | critical | Password shorter than 8 characters |
| PA-002 | high | Password length 8-11 characters |
| PA-003 | low | Password length 12-15 characters (below the 16-character target) |
| PA-004 | critical | Password matches one of the 50 most common passwords (case-insensitive, trimmed) |
| PA-005 | high | Password contains the username, a word from it (3+ characters) or the email local part |
| PA-006 | medium | Run of 4+ identical characters, or a repeated block such as `abcabc` |
| PA-007 | medium | 4+ sequential digits or letters, ascending or descending (`1234`, `abcd`, `dcba`) |
| PA-008 | medium | 4+ adjacent keyboard keys (`qwerty`, `asdf`, `1qaz`) |
| PA-009 | low | Four-digit year `19xx` or `20xx` |
| PA-010 | low | Ends with `!` or `1` right after a letter |
| PA-011 | medium | Digits only |
| PA-012 | low | Letters only |
| PA-013 | low | Leading or trailing whitespace |
| PA-014 | medium | Control characters (code points below 32 or DEL) |
| PA-015 | medium | Shannon entropy below 2.5 bits per character (for passwords of 4+ characters) |
| PA-016 | low | Password longer than 128 characters |
| PA-017 | high | Same password used by 2 or more different usernames |

Every finding carries the rule ID, severity, file, account index, username, plain detail, evidence (derived values only, never the password), and a concrete fix. Each account row gets a risk level: its highest finding severity, or `none`.

## Project layout

```
passaudit/
  __init__.py    version
  __main__.py    python -m passaudit entry point
  models.py      Rule, Account, Finding, AccountSummary, AuditResult, PassAuditError
  rules.py       rule catalog, common list, heuristics, account and reuse evaluation
  engine.py      CSV parsing, file loading, sorting, account summaries
  formats.py     text and JSON renderers
  cli.py         argparse CLI and exit codes
tests/           unittest suite (224 tests)
examples/        three sample account exports (fake data)
```

## Tests

```
python -m unittest discover -s tests -v
```

The suite has 224 tests and covers every rule positive and negative, username/email context checks, common-password matching, entropy math, repeated blocks, sequential and keyboard walks, control characters, whitespace, reuse detection, CSV parsing and error cases, finding order, both output formats, password-leak checks, and CLI exit codes and thresholds. CI runs the same tests and demo commands on Python 3.10, 3.11 and 3.12.

## Limitations

- Heuristic only. It does not crack hashes, call breach services or check a full leaked-password corpus; the embedded list is the 50 most common passwords.
- CSV only (`username,password[,role]`). It does not read Excel, JSON, KeePass or password-manager exports directly.
- Context checks are limited to the username and email local part. It does not know dates of birth, addresses or company names.
- Reuse detection compares exact passwords inside one export. It cannot tell whether a unique password leaked elsewhere.
- Shannon entropy is a rough signal, not a guessability score.
- The export stays plaintext in memory and is not deleted or encrypted by the tool. Do not commit real exports.
- It is not a certification tool and does not enforce a full NIST SP 800-63B policy; it is a hygiene review aid.

## License

MIT. See [LICENSE](LICENSE).
