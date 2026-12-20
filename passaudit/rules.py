"""Detection rules and password heuristics for passaudit."""

from __future__ import annotations

import math
import re
from collections import Counter

from .models import Account, Finding, Rule

# The 50 most common passwords, ranked. Compared case-insensitively after trimming.
COMMON_PASSWORDS: tuple[str, ...] = (
    "123456",
    "password",
    "123456789",
    "12345678",
    "12345",
    "qwerty",
    "abc123",
    "football",
    "1234567",
    "monkey",
    "111111",
    "letmein",
    "1234",
    "1234567890",
    "dragon",
    "baseball",
    "iloveyou",
    "trustno1",
    "sunshine",
    "master",
    "welcome",
    "shadow",
    "ashley",
    "bailey",
    "passw0rd",
    "password1",
    "123123",
    "654321",
    "123321",
    "qwerty123",
    "1q2w3e4r",
    "1qaz2wsx",
    "qazwsx",
    "000000",
    "666666",
    "121212",
    "7777777",
    "888888",
    "999999",
    "123qwe",
    "zxcvbnm",
    "asdfghjkl",
    "qwertyuiop",
    "access",
    "admin",
    "admin123",
    "root",
    "toor",
    "guest",
    "changeme",
)
COMMON_PASSWORD_SET = frozenset(COMMON_PASSWORDS)

MIN_LENGTH = 8
PREFERRED_LENGTH = 16
SHORT_LENGTH = 11
MEDIUM_SHORT_LENGTH = 15
VERY_LONG_LENGTH = 128
ENTROPY_MIN = 2.5
ENTROPY_MIN_LENGTH = 4
SEQUENCE_MIN = 4
REPEAT_RUN_MIN = 4

SEQUENTIAL_BASES: tuple[str, ...] = (
    "0123456789",
    "abcdefghijklmnopqrstuvwxyz",
)
KEYBOARD_ROWS: tuple[str, ...] = ("qwertyuiop", "asdfghjkl", "zxcvbnm")
KEYBOARD_WALKS: tuple[str, ...] = (
    "1qaz",
    "2wsx",
    "3edc",
    "4rfv",
    "5tgb",
    "6yhn",
    "7ujm",
    "8ik,",
    "9ol.",
    "0p;/",
)


def _keyboard_windows() -> frozenset[str]:
    windows: set[str] = set()
    for base in KEYBOARD_ROWS + KEYBOARD_WALKS:
        for direction in (base, base[::-1]):
            for start in range(0, len(direction) - 3):
                windows.add(direction[start : start + 4])
    return frozenset(windows)


KEYBOARD_WINDOWS = _keyboard_windows()
YEAR_RE = re.compile(r"(?:19|20)\d{2}")
REPEATED_BLOCK_RE = re.compile(r"(.{3,8})\1", re.DOTALL)
TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")

RULES: tuple[Rule, ...] = (
    Rule(
        id="PA-001",
        title="Very short password",
        severity="critical",
        description=(
            "Password is shorter than 8 characters, below the NIST SP 800-63B minimum "
            "of 8 and far below the 16 characters recommended for important accounts."
        ),
        remediation=(
            "Use a unique password or passphrase of at least 16 characters, or let a "
            "password manager generate one."
        ),
        security_severity="9.0",
        tags=("security", "password", "length"),
    ),
    Rule(
        id="PA-002",
        title="Short password",
        severity="high",
        description=(
            "Password length is between 8 and 11 characters. Short passwords fall "
            "quickly to offline cracking when a password hash leaks."
        ),
        remediation=(
            "Extend the password or passphrase to at least 16 characters."
        ),
        security_severity="7.5",
        tags=("security", "password", "length"),
    ),
    Rule(
        id="PA-003",
        title="Medium-short password",
        severity="low",
        description=(
            "Password length is between 12 and 15 characters. It is acceptable for "
            "many accounts but below the 16-character target used here."
        ),
        remediation="Add a few more words or characters to reach 16 or more.",
        security_severity="3.5",
        tags=("security", "password", "length"),
    ),
    Rule(
        id="PA-004",
        title="Common password",
        severity="critical",
        description=(
            "Password matches one of the 50 most common passwords (case-insensitive, "
            "after trimming whitespace). Attackers try these first."
        ),
        remediation=(
            "Choose a password that is not on any common-password list; a random "
            "passphrase of four to six words works well."
        ),
        security_severity="9.5",
        tags=("security", "password", "common-password"),
    ),
    Rule(
        id="PA-005",
        title="Password contains the account name",
        severity="high",
        description=(
            "Password contains the username, a word from it (3 or more characters) "
            "or the email local part. Attackers build these guesses from public data."
        ),
        remediation=(
            "Remove every part of the username and email address from the password."
        ),
        security_severity="7.5",
        tags=("security", "password", "username"),
    ),
    Rule(
        id="PA-006",
        title="Repeated characters or pattern",
        severity="medium",
        description=(
            "Password has a run of 4 or more identical characters or is a short unit "
            "repeated (for example abcabc). Repetition shrinks the search space."
        ),
        remediation=(
            "Avoid repeated characters and repeated blocks; use unrelated words or "
            "random characters."
        ),
        security_severity="5.5",
        tags=("security", "password", "pattern"),
    ),
    Rule(
        id="PA-007",
        title="Sequential characters",
        severity="medium",
        description=(
            "Password contains 4 or more sequential digits or letters in ascending or "
            "descending order (for example 1234, abcd or dcba)."
        ),
        remediation="Break up runs such as 1234 or abcd with unrelated characters.",
        security_severity="5.5",
        tags=("security", "password", "pattern"),
    ),
    Rule(
        id="PA-008",
        title="Keyboard walk",
        severity="medium",
        description=(
            "Password contains 4 or more adjacent keys from a keyboard row or column "
            "(for example qwerty, asdf or 1qaz)."
        ),
        remediation="Do not trace keyboard rows or columns; choose unrelated words.",
        security_severity="5.5",
        tags=("security", "password", "pattern"),
    ),
    Rule(
        id="PA-009",
        title="Year in password",
        severity="low",
        description=(
            "Password contains a four-digit year in the 1900s or 2000s. Years are "
            "among the first masks a password cracker tries."
        ),
        remediation="Remove years and dates from the password.",
        security_severity="3.0",
        tags=("security", "password", "pattern"),
    ),
    Rule(
        id="PA-010",
        title="Predictable ending",
        severity="low",
        description=(
            "Password ends with '!' or '1' immediately after a letter. Word plus '!' "
            "or word plus '1' is a pattern cracking rules target first."
        ),
        remediation=(
            "Do not add a single '!' or '1' to a word; use a longer passphrase or a "
            "generated password."
        ),
        security_severity="2.5",
        tags=("security", "password", "pattern"),
    ),
    Rule(
        id="PA-011",
        title="Digits only",
        severity="medium",
        description="Password is made only of digits, which sharply limits the character set.",
        remediation="Mix letters, digits and symbols, or use a passphrase.",
        security_severity="5.5",
        tags=("security", "password", "charset"),
    ),
    Rule(
        id="PA-012",
        title="Letters only",
        severity="low",
        description="Password is made only of letters and has no digits or symbols.",
        remediation="Add digits or symbols, or use a longer passphrase.",
        security_severity="3.0",
        tags=("security", "password", "charset"),
    ),
    Rule(
        id="PA-013",
        title="Leading or trailing whitespace",
        severity="low",
        description=(
            "Password starts or ends with whitespace. Some login forms and hashing "
            "tools trim it, which causes lockouts or silent changes."
        ),
        remediation="Remove leading and trailing spaces from the password.",
        security_severity="2.0",
        tags=("security", "password", "hygiene"),
    ),
    Rule(
        id="PA-014",
        title="Control characters",
        severity="medium",
        description=(
            "Password contains control characters (code points below 32 or DEL). "
            "These can break forms, logs and password managers."
        ),
        remediation="Replace control characters with printable characters.",
        security_severity="5.0",
        tags=("security", "password", "hygiene"),
    ),
    Rule(
        id="PA-015",
        title="Low character entropy",
        severity="medium",
        description=(
            "Shannon entropy is below 2.5 bits per character, which suggests a small "
            "or skewed character set."
        ),
        remediation=(
            "Use a longer password with a wider mix of unrelated characters or words."
        ),
        security_severity="5.0",
        tags=("security", "password", "entropy"),
    ),
    Rule(
        id="PA-016",
        title="Very long password",
        severity="low",
        description=(
            "Password is longer than 128 characters. Some hashing systems truncate at "
            "72 bytes (bcrypt) or slow down on very long input."
        ),
        remediation=(
            "Shorten the password to 16-64 characters, or use a password manager "
            "that respects the backend limit."
        ),
        security_severity="2.0",
        tags=("security", "password", "hygiene"),
    ),
    Rule(
        id="PA-017",
        title="Reused password",
        severity="high",
        description=(
            "The same password appears on 2 or more different usernames. One breach "
            "then opens every account that shares the password."
        ),
        remediation="Give every account a unique password, starting with email and admin accounts.",
        security_severity="8.0",
        tags=("security", "password", "reuse"),
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}


def normalize_for_common(password: str) -> str:
    """Fold a password for the common-password comparison."""
    return password.strip().lower()


def is_common_password(password: str) -> bool:
    """True when the trimmed, lowercased password is in the embedded list."""
    return normalize_for_common(password) in COMMON_PASSWORD_SET


def username_fragments(username: str) -> tuple[str, ...]:
    """Return the parts of a username that must not appear in its password."""
    lowered = username.strip().lower()
    if "@" in lowered:
        lowered = lowered.split("@", 1)[0]
    if not lowered:
        return ()
    candidates: list[str] = []
    if len(lowered) >= 3:
        candidates.append(lowered)
    for token in TOKEN_SPLIT_RE.split(lowered):
        if len(token) >= 3 and token not in candidates:
            candidates.append(token)
    return tuple(candidates)


def username_matches(password: str, username: str) -> list[str]:
    """Return the username fragments found inside the case-folded password."""
    lowered = password.lower()
    if not lowered:
        return []
    return [fragment for fragment in username_fragments(username) if fragment in lowered]


def longest_repeat_run(password: str) -> int:
    """Length of the longest run of one identical character."""
    longest = 0
    current = 0
    previous = None
    for char in password:
        if char == previous:
            current += 1
        else:
            current = 1
            previous = char
        if current > longest:
            longest = current
    return longest


def repeated_unit(password: str) -> str:
    """Return the shortest unit whose repetition is the whole password, or ''."""
    length = len(password)
    if length < 2:
        return ""
    for size in range(1, length // 2 + 1):
        if length % size == 0 and password[:size] * (length // size) == password:
            return password[:size]
    return ""


def has_repeated_block(password: str) -> bool:
    """True when a 3-8 character block repeats immediately (for example abcabc)."""
    return REPEATED_BLOCK_RE.search(password) is not None


def has_sequential(password: str, min_run: int = SEQUENCE_MIN) -> bool:
    """True when the password contains a forward or backward alphabet/digit run."""
    lowered = password.lower()
    for base in SEQUENTIAL_BASES:
        for direction in (base, base[::-1]):
            for start in range(0, len(direction) - min_run + 1):
                if direction[start : start + min_run] in lowered:
                    return True
    return False


def has_keyboard_walk(password: str) -> bool:
    """True when the password contains a 4+ character keyboard row or column walk."""
    lowered = password.lower()
    return any(window in lowered for window in KEYBOARD_WINDOWS)


def has_year(password: str) -> bool:
    return YEAR_RE.search(password) is not None


def has_predictable_ending(password: str) -> bool:
    return (
        len(password) >= 2
        and password[-1] in ("!", "1")
        and password[-2].isalpha()
    )


def count_control_chars(password: str) -> int:
    return sum(1 for char in password if ord(char) < 32 or ord(char) == 127)


def shannon_entropy(password: str) -> float:
    """Shannon entropy in bits per character."""
    length = len(password)
    if length == 0:
        return 0.0
    counts = Counter(password)
    total = -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
    return total if total != 0 else 0.0


def _finding(
    rule_id: str,
    account: Account,
    file: str,
    detail: str,
    evidence: dict[str, object],
) -> Finding:
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        file=file,
        account_index=account.index,
        username=account.username,
        title=rule.title,
        detail=detail,
        remediation=rule.remediation,
        evidence=evidence,
    )


def evaluate_account(account: Account, file: str) -> list[Finding]:
    """Evaluate every single-account rule; return findings in rule catalog order."""
    password = account.password
    length = len(password)
    findings: list[Finding] = []

    if length < MIN_LENGTH:
        findings.append(
            _finding(
                "PA-001",
                account,
                file,
                f"Password length {length} is below the minimum of {MIN_LENGTH} characters.",
                {"length": length, "minimum": MIN_LENGTH},
            )
        )
    elif length <= SHORT_LENGTH:
        findings.append(
            _finding(
                "PA-002",
                account,
                file,
                f"Password length {length} is short ({MIN_LENGTH}-{SHORT_LENGTH} characters).",
                {"length": length, "preferred": PREFERRED_LENGTH},
            )
        )
    elif length <= MEDIUM_SHORT_LENGTH:
        findings.append(
            _finding(
                "PA-003",
                account,
                file,
                f"Password length {length} is below the preferred minimum of {PREFERRED_LENGTH} characters.",
                {"length": length, "preferred": PREFERRED_LENGTH},
            )
        )

    if is_common_password(password):
        findings.append(
            _finding(
                "PA-004",
                account,
                file,
                "Password is on the embedded top-50 common password list.",
                {"in_common_list": True, "list_size": len(COMMON_PASSWORDS)},
            )
        )

    matched_fragments = username_matches(password, account.username)
    if matched_fragments:
        findings.append(
            _finding(
                "PA-005",
                account,
                file,
                f"Password contains part of the account name: {', '.join(matched_fragments)}.",
                {"matched_fragments": matched_fragments},
            )
        )

    run = longest_repeat_run(password)
    pattern = bool(repeated_unit(password)) or has_repeated_block(password)
    if run >= REPEAT_RUN_MIN or pattern:
        findings.append(
            _finding(
                "PA-006",
                account,
                file,
                "Password uses repeated characters or a repeated pattern.",
                {
                    "longest_repeat_run": run,
                    "repeated_pattern": pattern,
                    "min_repeat_run": REPEAT_RUN_MIN,
                },
            )
        )

    if has_sequential(password):
        findings.append(
            _finding(
                "PA-007",
                account,
                file,
                f"Password contains a run of {SEQUENCE_MIN} or more sequential characters.",
                {"min_run": SEQUENCE_MIN},
            )
        )

    if has_keyboard_walk(password):
        findings.append(
            _finding(
                "PA-008",
                account,
                file,
                f"Password contains a keyboard walk of {SEQUENCE_MIN} or more adjacent keys.",
                {"min_run": SEQUENCE_MIN},
            )
        )

    if has_year(password):
        findings.append(
            _finding(
                "PA-009",
                account,
                file,
                "Password contains a four-digit year (19xx or 20xx).",
                {"year_pattern": "19xx|20xx"},
            )
        )

    if has_predictable_ending(password):
        findings.append(
            _finding(
                "PA-010",
                account,
                file,
                "Password ends with '!' or '1' right after a letter.",
                {"final_character": password[-1]},
            )
        )

    if length > 0 and password.isdigit():
        findings.append(
            _finding(
                "PA-011",
                account,
                file,
                "Password is made of digits only.",
                {"length": length},
            )
        )

    if length > 0 and password.isalpha():
        findings.append(
            _finding(
                "PA-012",
                account,
                file,
                "Password is made of letters only.",
                {"length": length},
            )
        )

    if password != password.strip():
        findings.append(
            _finding(
                "PA-013",
                account,
                file,
                "Password has leading or trailing whitespace.",
                {
                    "leading": password[:1].isspace() if password else False,
                    "trailing": password[-1:].isspace() if password else False,
                },
            )
        )

    control_chars = count_control_chars(password)
    if control_chars:
        findings.append(
            _finding(
                "PA-014",
                account,
                file,
                f"Password contains {control_chars} control character(s).",
                {"control_chars": control_chars},
            )
        )

    entropy = shannon_entropy(password)
    if length >= ENTROPY_MIN_LENGTH and entropy < ENTROPY_MIN:
        findings.append(
            _finding(
                "PA-015",
                account,
                file,
                f"Character entropy is {entropy:.2f} bits per character, below the threshold of {ENTROPY_MIN}.",
                {"entropy": round(entropy, 2), "threshold": ENTROPY_MIN, "length": length},
            )
        )

    if length > VERY_LONG_LENGTH:
        findings.append(
            _finding(
                "PA-016",
                account,
                file,
                f"Password length {length} is above {VERY_LONG_LENGTH} characters.",
                {"length": length, "limit": VERY_LONG_LENGTH},
            )
        )

    return findings


def reuse_findings(accounts: tuple[Account, ...], file: str) -> list[Finding]:
    """Flag every account whose password is shared with a different username."""
    groups: dict[str, list[Account]] = {}
    for account in accounts:
        if account.password == "":
            continue
        groups.setdefault(account.password, []).append(account)

    findings: list[Finding] = []
    for password, group in groups.items():
        usernames = sorted({account.username for account in group})
        if len(usernames) < 2:
            continue
        for account in group:
            others = [name for name in usernames if name != account.username]
            findings.append(
                _finding(
                    "PA-017",
                    account,
                    file,
                    f"Password is shared with {len(others)} other account(s): {', '.join(others)}.",
                    {"shared_with": others, "accounts_sharing": len(usernames)},
                )
            )
    return findings
