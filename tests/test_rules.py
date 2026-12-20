"""Rule catalog and single-account rule tests."""

import json
import math
import unittest

from passaudit.models import SEVERITIES
from passaudit.rules import (
    COMMON_PASSWORDS,
    COMMON_PASSWORD_SET,
    ENTROPY_MIN,
    ENTROPY_MIN_LENGTH,
    KEYBOARD_WINDOWS,
    PREFERRED_LENGTH,
    REPEAT_RUN_MIN,
    RULES,
    RULES_BY_ID,
    SEQUENCE_MIN,
    VERY_LONG_LENGTH,
    count_control_chars,
    has_keyboard_walk,
    has_predictable_ending,
    has_repeated_block,
    has_sequential,
    has_year,
    is_common_password,
    longest_repeat_run,
    normalize_for_common,
    repeated_unit,
    shannon_entropy,
    username_fragments,
    username_matches,
)

from tests.support import finding, findings_for, has, ids


class RuleCatalogTests(unittest.TestCase):
    def test_rule_count(self):
        self.assertEqual(len(RULES), 17)

    def test_rule_ids_are_sequential(self):
        self.assertEqual([rule.id for rule in RULES], [f"PA-{i:03d}" for i in range(1, 18)])

    def test_rule_ids_are_unique(self):
        self.assertEqual(len({rule.id for rule in RULES}), len(RULES))

    def test_severities_are_valid(self):
        for rule in RULES:
            self.assertIn(rule.severity, SEVERITIES, rule.id)

    def test_rule_text_fields_are_non_empty(self):
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertTrue(rule.title)
                self.assertTrue(rule.description)
                self.assertTrue(rule.remediation)
                self.assertTrue(rule.tags)
                self.assertTrue(rule.security_severity)

    def test_security_severity_is_a_number_between_zero_and_ten(self):
        for rule in RULES:
            with self.subTest(rule=rule.id):
                value = float(rule.security_severity)
                self.assertGreaterEqual(value, 0.0)
                self.assertLessEqual(value, 10.0)

    def test_rules_by_id_matches_catalog(self):
        self.assertEqual(set(RULES_BY_ID), {rule.id for rule in RULES})

    def test_common_password_list_has_50_unique_lowercase_entries(self):
        self.assertEqual(len(COMMON_PASSWORDS), 50)
        self.assertEqual(len(COMMON_PASSWORD_SET), 50)
        for password in COMMON_PASSWORDS:
            self.assertEqual(password, password.lower())
            self.assertTrue(password)

    def test_keyboard_windows_cover_rows_and_columns(self):
        for expected in ("qwer", "asdf", "zxcv", "1qaz", "zaq1", "2wsx", "lkjh"):
            self.assertIn(expected, KEYBOARD_WINDOWS)

    def test_entropy_threshold_is_documented_constant(self):
        self.assertEqual(ENTROPY_MIN, 2.5)
        self.assertEqual(ENTROPY_MIN_LENGTH, 4)

    def test_length_thresholds_are_documented_constants(self):
        self.assertEqual(PREFERRED_LENGTH, 16)
        self.assertEqual(REPEAT_RUN_MIN, 4)
        self.assertEqual(SEQUENCE_MIN, 4)
        self.assertEqual(VERY_LONG_LENGTH, 128)


class LengthRuleTests(unittest.TestCase):
    def test_length_below_8_is_critical(self):
        for password in ("", "a", "Xy7#kLm"):
            with self.subTest(length=len(password)):
                result = findings_for(password)
                self.assertTrue(has(result, "PA-001"))
                self.assertFalse(has(result, "PA-002"))
                self.assertFalse(has(result, "PA-003"))

    def test_length_8_to_11_is_high(self):
        for password in ("Xy7#kLm2", "Xy7#kLm2qR", "Xy7#kLm2qRs"):
            with self.subTest(length=len(password)):
                result = findings_for(password)
                self.assertTrue(has(result, "PA-002"))
                self.assertFalse(has(result, "PA-001"))
                self.assertFalse(has(result, "PA-003"))

    def test_length_12_to_15_is_low(self):
        for password in ("Xy7#kLm2qRsT", "Xy7#kLm2qRsTuVw"):
            with self.subTest(length=len(password)):
                result = findings_for(password)
                self.assertTrue(has(result, "PA-003"))
                self.assertFalse(has(result, "PA-001"))
                self.assertFalse(has(result, "PA-002"))

    def test_length_16_and_above_has_no_length_finding(self):
        for password in ("Xy7#kLm2qRsTuVwX", "Xy7#kLm2qRsTuVwXy9", "X" * 40):
            with self.subTest(length=len(password)):
                result = findings_for(password)
                self.assertFalse(has(result, "PA-001"))
                self.assertFalse(has(result, "PA-002"))
                self.assertFalse(has(result, "PA-003"))

    def test_short_password_finding_details(self):
        item = finding(findings_for("Xy7#kLm2"), "PA-002")
        self.assertEqual(item.evidence["length"], 8)
        self.assertIn("length 8", item.detail)

    def test_very_short_password_evidence_and_detail(self):
        item = finding(findings_for("abc"), "PA-001")
        self.assertEqual(item.evidence, {"length": 3, "minimum": 8})
        self.assertIn("length 3", item.detail)

    def test_medium_short_password_detail(self):
        item = finding(findings_for("Xy7#kLm2qRsT"), "PA-003")
        self.assertIn("length 12", item.detail)
        self.assertEqual(item.evidence["preferred"], 16)


class CommonPasswordTests(unittest.TestCase):
    def test_every_common_password_is_flagged(self):
        for password in COMMON_PASSWORDS:
            with self.subTest(password=password):
                self.assertTrue(has(findings_for(password), "PA-004"))

    def test_common_password_is_case_insensitive(self):
        for password in ("PASSWORD", "QwErTy", "AdMiN"):
            with self.subTest(password=password):
                self.assertTrue(has(findings_for(password, username="user1"), "PA-004"))

    def test_common_password_with_surrounding_whitespace_is_flagged(self):
        result = findings_for(" password ")
        self.assertTrue(has(result, "PA-004"))
        self.assertTrue(has(result, "PA-013"))

    def test_non_common_passwords_are_not_flagged(self):
        for password in ("passwordx", "P@ssw0rd", "letmein2", "welcome1", "admin!", "password1!"):
            with self.subTest(password=password):
                self.assertFalse(has(findings_for(password), "PA-004"))

    def test_is_common_password_helper(self):
        self.assertTrue(is_common_password(" password "))
        self.assertTrue(is_common_password("ADMIN"))
        self.assertFalse(is_common_password("not-on-the-list"))

    def test_normalize_for_common_helper(self):
        self.assertEqual(normalize_for_common("  PaSsWoRd  "), "password")

    def test_common_password_finding_has_fixed_evidence(self):
        item = finding(findings_for("qwerty"), "PA-004")
        self.assertEqual(item.evidence, {"in_common_list": True, "list_size": 50})


class UsernameRuleTests(unittest.TestCase):
    def test_full_username_in_password_is_high(self):
        result = findings_for("alice-Strong-92-Cloud#", username="alice")
        item = finding(result, "PA-005")
        self.assertIsNotNone(item)
        self.assertEqual(item.severity, "high")
        self.assertEqual(item.evidence["matched_fragments"], ["alice"])

    def test_username_token_with_separator_is_matched(self):
        result = findings_for("orchid-smith-88-kite", username="alice.smith")
        item = finding(result, "PA-005")
        self.assertIn("smith", item.evidence["matched_fragments"])

    def test_username_match_is_case_insensitive(self):
        result = findings_for("ALICE-Vault-88#", username="Alice")
        self.assertTrue(has(result, "PA-005"))

    def test_email_local_part_is_matched(self):
        result = findings_for("Quiet-oluwademilade-77#", username="oluwademilade@example.com")
        item = finding(result, "PA-005")
        self.assertIn("oluwademilade", item.evidence["matched_fragments"])

    def test_email_domain_parts_are_not_checked(self):
        result = findings_for("Example-Vault-88#k", username="alice@example.com")
        self.assertFalse(has(result, "PA-005"))

    def test_short_username_is_ignored(self):
        result = findings_for("ab-Vault-88#k", username="ab")
        self.assertFalse(has(result, "PA-005"))

    def test_short_tokens_are_ignored(self):
        result = findings_for("abc-Vault-88#k", username="a.b.c")
        self.assertFalse(has(result, "PA-005"))

    def test_no_username_overlap_has_no_finding(self):
        result = findings_for("Quiet-Harbor-83-Pebble$", username="alice")
        self.assertFalse(has(result, "PA-005"))

    def test_username_fragments_helper(self):
        self.assertEqual(username_fragments("alice.smith"), ("alice.smith", "alice", "smith"))
        self.assertEqual(username_fragments("alice@example.com"), ("alice",))
        self.assertEqual(username_fragments("a.b.c"), ("a.b.c",))
        self.assertEqual(username_fragments(""), ())
        self.assertEqual(username_fragments("ab"), ())

    def test_username_fragments_deduplicates(self):
        self.assertEqual(username_fragments("alice-alice"), ("alice-alice", "alice"))

    def test_username_matches_helper(self):
        self.assertEqual(username_matches("Alice-Smith-Vault-88", "alice.smith"), ["alice", "smith"])
        self.assertEqual(username_matches("", "alice"), [])

    def test_multiple_matches_are_listed_once_each(self):
        item = finding(findings_for("aliceALICE-88-Vault", username="alice"), "PA-005")
        self.assertEqual(item.evidence["matched_fragments"], ["alice"])


class RepeatedPatternTests(unittest.TestCase):
    def test_repeat_run_of_four_flags(self):
        result = findings_for("Xaaaa9!kL")
        item = finding(result, "PA-006")
        self.assertIsNotNone(item)
        self.assertEqual(item.evidence["longest_repeat_run"], 4)
        self.assertFalse(item.evidence["repeated_pattern"])

    def test_repeat_run_of_three_is_not_enough(self):
        result = findings_for("Xaaa9!kLm")
        self.assertFalse(has(result, "PA-006"))

    def test_repeated_block_inside_password_flags(self):
        result = findings_for("XabcabcY9!")
        item = finding(result, "PA-006")
        self.assertIsNotNone(item)
        self.assertTrue(item.evidence["repeated_pattern"])

    def test_repeated_two_letter_block_inside_is_not_enough(self):
        result = findings_for("XababY-93-kite")
        self.assertFalse(has(result, "PA-006"))

    def test_whole_repeated_two_char_unit_flags(self):
        self.assertTrue(has(findings_for("pqrpqrpq"), "PA-006"))

    def test_longest_repeat_run_helper(self):
        self.assertEqual(longest_repeat_run(""), 0)
        self.assertEqual(longest_repeat_run("abcdef"), 1)
        self.assertEqual(longest_repeat_run("abcccde"), 3)
        self.assertEqual(longest_repeat_run("aaabbbb"), 4)

    def test_repeated_unit_helper(self):
        self.assertEqual(repeated_unit("abcabc"), "abc")
        self.assertEqual(repeated_unit("aaaa"), "a")
        self.assertEqual(repeated_unit("ababab"), "ab")
        self.assertEqual(repeated_unit("abcabd"), "")
        self.assertEqual(repeated_unit("a"), "")

    def test_has_repeated_block_helper(self):
        self.assertTrue(has_repeated_block("XabcabcY"))
        self.assertTrue(has_repeated_block("abcabcabc"))
        self.assertFalse(has_repeated_block("banana"))
        self.assertFalse(has_repeated_block("abcdef"))

    def test_run_and_block_evidence_both_true(self):
        item = finding(findings_for("abcabcabc"), "PA-006")
        self.assertEqual(item.evidence["longest_repeat_run"], 1)
        self.assertTrue(item.evidence["repeated_pattern"])


class SequentialRuleTests(unittest.TestCase):
    def test_ascending_digits(self):
        for password in ("Xy1234kL", "Xy0123kL", "Xy6789!k", "pre1234post"):
            with self.subTest(password=password):
                self.assertTrue(has(findings_for(password), "PA-007"))

    def test_descending_digits(self):
        for password in ("Xy4321kL", "Xy9876kL", "Xy3210!k"):
            with self.subTest(password=password):
                self.assertTrue(has(findings_for(password), "PA-007"))

    def test_digits_wrapping_around_are_not_sequential(self):
        for password in ("Xy7890!k", "Xy0987!k"):
            with self.subTest(password=password):
                self.assertFalse(has(findings_for(password), "PA-007"))

    def test_ascending_letters(self):
        for password in ("Xy-abcd-9k", "Xy-wxyz-9k"):
            with self.subTest(password=password):
                self.assertTrue(has(findings_for(password), "PA-007"))

    def test_descending_letters(self):
        for password in ("Xy-dcba-9k", "Xy-zyxw-9k"):
            with self.subTest(password=password):
                self.assertTrue(has(findings_for(password), "PA-007"))

    def test_uppercase_sequential(self):
        self.assertTrue(has(findings_for("X-ABCD-9q!"), "PA-007"))

    def test_three_character_run_is_not_enough(self):
        for password in ("Xy-abc-9k", "Xy-123-9k"):
            with self.subTest(password=password):
                self.assertFalse(has(findings_for(password), "PA-007"))

    def test_unrelated_password_has_no_sequence(self):
        self.assertFalse(has(findings_for("Xy-quartz-9k"), "PA-007"))

    def test_has_sequential_helper_custom_min_run(self):
        self.assertTrue(has_sequential("ab12", min_run=2))
        self.assertFalse(has_sequential("ab12", min_run=4))
        self.assertTrue(has_sequential("x4321x"))

    def test_sequence_finding_evidence(self):
        item = finding(findings_for("Xy1234kL"), "PA-007")
        self.assertEqual(item.evidence, {"min_run": 4})


class KeyboardWalkRuleTests(unittest.TestCase):
    def test_horizontal_rows(self):
        for password in ("Xqwerty9!", "XQWERTY9!", "Xasdfgh9!", "Xzxcvbnm9!"):
            with self.subTest(password=password):
                self.assertTrue(has(findings_for(password), "PA-008"))

    def test_vertical_columns(self):
        for password in ("X1qaz9!k", "Xzaq1-9k", "X2wsx-9k", "X3edc-9k"):
            with self.subTest(password=password):
                self.assertTrue(has(findings_for(password), "PA-008"))

    def test_four_characters_is_enough(self):
        self.assertTrue(has(findings_for("Xqwer9!kL"), "PA-008"))

    def test_three_characters_is_not_enough(self):
        self.assertFalse(has(findings_for("Xqwe9!kLm"), "PA-008"))

    def test_unrelated_words_are_not_flagged(self):
        for password in ("Xy-quartz-9k", "Xy-plumb-92k"):
            with self.subTest(password=password):
                self.assertFalse(has(findings_for(password), "PA-008"))

    def test_has_keyboard_walk_helper(self):
        self.assertTrue(has_keyboard_walk("QQWERTY"))
        self.assertTrue(has_keyboard_walk("x1qazx"))
        self.assertFalse(has_keyboard_walk("quartz"))

    def test_keyboard_finding_evidence(self):
        item = finding(findings_for("Xqwerty9!"), "PA-008")
        self.assertEqual(item.evidence, {"min_run": 4})


class YearRuleTests(unittest.TestCase):
    def test_years_are_flagged(self):
        for password in ("Vault-1999-x", "Vault-2024-x", "x1984x!", "Hello2000!"):
            with self.subTest(password=password):
                self.assertTrue(has(findings_for(password), "PA-009"))

    def test_boundary_years_are_flagged(self):
        for password in ("1900", "1999", "2000", "2099"):
            with self.subTest(password=password):
                self.assertTrue(has(findings_for(password), "PA-009"))

    def test_non_years_are_not_flagged(self):
        for password in ("Vault-1899-x", "Vault-2100-x", "Vault-202-x", "Vault-99-kite"):
            with self.subTest(password=password):
                self.assertFalse(has(findings_for(password), "PA-009"))

    def test_has_year_helper(self):
        self.assertTrue(has_year("abc2024xyz"))
        self.assertFalse(has_year("abc20245xyz") is False)  # 2024 is inside 20245
        self.assertFalse(has_year("abc1899"))

    def test_year_finding_severity_is_low(self):
        item = finding(findings_for("Vault-2024-x"), "PA-009")
        self.assertEqual(item.severity, "low")


class PredictableEndingRuleTests(unittest.TestCase):
    def test_word_with_exclamation_is_flagged(self):
        result = findings_for("VaultLeaf!")
        item = finding(result, "PA-010")
        self.assertIsNotNone(item)
        self.assertEqual(item.evidence["final_character"], "!")

    def test_word_with_one_is_flagged(self):
        result = findings_for("VaultLeaf1")
        item = finding(result, "PA-010")
        self.assertIsNotNone(item)
        self.assertEqual(item.evidence["final_character"], "1")

    def test_digit_before_bang_is_not_flagged(self):
        self.assertFalse(has(findings_for("VaultLeaf7!"), "PA-010"))

    def test_symbol_before_bang_is_not_flagged(self):
        self.assertFalse(has(findings_for("VaultLeaf#!"), "PA-010"))

    def test_single_character_is_not_flagged(self):
        self.assertFalse(has(findings_for("!"), "PA-010"))
        self.assertFalse(has(findings_for("1"), "PA-010"))

    def test_other_endings_are_not_flagged(self):
        for password in ("VaultLeaf#", "VaultLeaf", "VaultLeaf12", "VaultLeaf!!"):
            with self.subTest(password=password):
                self.assertFalse(has(findings_for(password), "PA-010"))

    def test_has_predictable_ending_helper(self):
        self.assertTrue(has_predictable_ending("hello!"))
        self.assertTrue(has_predictable_ending("hello1"))
        self.assertFalse(has_predictable_ending("hello2"))
        self.assertFalse(has_predictable_ending("7!"))
        self.assertFalse(has_predictable_ending("h!") is False)  # letter + ! counts
        self.assertFalse(has_predictable_ending(""))


class CharsetRuleTests(unittest.TestCase):
    def test_digits_only_is_flagged(self):
        result = findings_for("84736251")
        self.assertTrue(has(result, "PA-011"))
        self.assertEqual(finding(result, "PA-011").severity, "medium")

    def test_mixed_with_digit_is_not_digits_only(self):
        self.assertFalse(has(findings_for("8473625a"), "PA-011"))

    def test_letters_only_is_flagged(self):
        result = findings_for("Kxmtpqzr")
        self.assertTrue(has(result, "PA-012"))
        self.assertEqual(finding(result, "PA-012").severity, "low")

    def test_mixed_with_letter_is_not_letters_only(self):
        self.assertFalse(has(findings_for("Kxmtpqzr7"), "PA-012"))

    def test_empty_password_has_no_charset_finding(self):
        result = findings_for("")
        self.assertFalse(has(result, "PA-011"))
        self.assertFalse(has(result, "PA-012"))

    def test_symbols_only_is_neither_digits_nor_letters(self):
        result = findings_for("!@#$%^&*")
        self.assertFalse(has(result, "PA-011"))
        self.assertFalse(has(result, "PA-012"))

    def test_charset_evidence_has_length(self):
        self.assertEqual(finding(findings_for("84736251"), "PA-011").evidence, {"length": 8})
        self.assertEqual(finding(findings_for("Kxmtpqzr"), "PA-012").evidence, {"length": 8})


class WhitespaceRuleTests(unittest.TestCase):
    def test_leading_space_is_flagged(self):
        item = finding(findings_for(" VaultLeaf-92#"), "PA-013")
        self.assertEqual(item.evidence, {"leading": True, "trailing": False})

    def test_trailing_space_is_flagged(self):
        item = finding(findings_for("VaultLeaf-92# "), "PA-013")
        self.assertEqual(item.evidence, {"leading": False, "trailing": True})

    def test_both_edges_is_flagged(self):
        item = finding(findings_for(" VaultLeaf-92# "), "PA-013")
        self.assertEqual(item.evidence, {"leading": True, "trailing": True})

    def test_internal_space_is_not_flagged(self):
        self.assertFalse(has(findings_for("Vault Leaf 92#k"), "PA-013"))

    def test_only_spaces_is_flagged(self):
        item = finding(findings_for("   "), "PA-013")
        self.assertEqual(item.evidence, {"leading": True, "trailing": True})

    def test_trailing_tab_is_flagged(self):
        item = finding(findings_for("VaultLeaf-92#\t"), "PA-013")
        self.assertEqual(item.evidence, {"leading": False, "trailing": True})


class ControlCharacterTests(unittest.TestCase):
    def test_tab_is_counted(self):
        item = finding(findings_for("Vault\tLeaf-92"), "PA-014")
        self.assertEqual(item.evidence, {"control_chars": 1})

    def test_nul_is_counted(self):
        item = finding(findings_for("Vault\x00Leaf-92"), "PA-014")
        self.assertEqual(item.evidence, {"control_chars": 1})

    def test_del_is_counted(self):
        item = finding(findings_for("Vault\x7fLeaf-92"), "PA-014")
        self.assertEqual(item.evidence, {"control_chars": 1})

    def test_newline_is_counted(self):
        item = finding(findings_for("Vault\nLeaf-92"), "PA-014")
        self.assertEqual(item.evidence, {"control_chars": 1})

    def test_multiple_control_chars_are_counted(self):
        item = finding(findings_for("\x01Vault\x02Leaf\x1b"), "PA-014")
        self.assertEqual(item.evidence, {"control_chars": 3})
        self.assertIn("3 control", item.detail)

    def test_printable_password_has_no_control_finding(self):
        self.assertFalse(has(findings_for("Vault-Leaf-92#k"), "PA-014"))

    def test_count_control_chars_boundaries(self):
        self.assertEqual(count_control_chars("\x1f"), 1)
        self.assertEqual(count_control_chars(" "), 0)
        self.assertEqual(count_control_chars("~"), 0)
        self.assertEqual(count_control_chars("\x7f"), 1)
        self.assertEqual(count_control_chars("abc"), 0)


class EntropyRuleTests(unittest.TestCase):
    def test_entropy_of_empty_string_is_zero(self):
        self.assertEqual(shannon_entropy(""), 0.0)

    def test_entropy_of_repeated_character_is_positive_zero(self):
        value = shannon_entropy("aaaaaaaa")
        self.assertEqual(value, 0.0)
        self.assertEqual(math.copysign(1.0, value), 1.0)

    def test_entropy_of_even_distributions(self):
        self.assertAlmostEqual(shannon_entropy("ab"), 1.0)
        self.assertAlmostEqual(shannon_entropy("abcd"), 2.0)
        self.assertAlmostEqual(shannon_entropy("abcdefgh"), 3.0)
        self.assertAlmostEqual(shannon_entropy("aabb"), 1.0)

    def test_entropy_of_skewed_distribution(self):
        expected = -(0.75 * math.log2(0.75) + 0.25 * math.log2(0.25))
        self.assertAlmostEqual(shannon_entropy("aaab"), expected)

    def test_low_entropy_flags(self):
        for password, expected in (("aaaaaaaa", 0.0), ("aabbccdd", 2.0), ("abcabcabc", 1.58)):
            with self.subTest(password=password):
                result = findings_for(password)
                item = finding(result, "PA-015")
                self.assertIsNotNone(item)
                self.assertAlmostEqual(item.evidence["entropy"], expected, places=2)
                self.assertEqual(item.evidence["threshold"], 2.5)

    def test_high_entropy_does_not_flag(self):
        for password in ("abcdefgh", "Xk9#mQ2$zL", "Quiet-Harbor-83-Pebble$"):
            with self.subTest(password=password):
                self.assertFalse(has(findings_for(password), "PA-015"))

    def test_length_below_four_skips_entropy_rule(self):
        self.assertFalse(has(findings_for("aaa"), "PA-015"))
        self.assertFalse(has(findings_for("ab"), "PA-015"))

    def test_length_four_applies_entropy_rule(self):
        self.assertTrue(has(findings_for("aaaa"), "PA-015"))
        item = finding(findings_for("aaaa"), "PA-015")
        self.assertEqual(item.evidence["length"], 4)

    def test_zero_entropy_prints_as_zero_in_detail(self):
        item = finding(findings_for("aaaaaaaa"), "PA-015")
        self.assertIn("0.00 bits", item.detail)
        self.assertNotIn("-0.00", item.detail)


class VeryLongRuleTests(unittest.TestCase):
    def test_128_characters_is_not_flagged(self):
        password = ("Vault-Leaf-92#k" * 9)[:128]
        self.assertEqual(len(password), 128)
        self.assertFalse(has(findings_for(password), "PA-016"))

    def test_129_characters_is_flagged(self):
        password = ("Vault-Leaf-92#k" * 9)[:129]
        self.assertEqual(len(password), 129)
        item = finding(findings_for(password), "PA-016")
        self.assertIsNotNone(item)
        self.assertEqual(item.evidence, {"length": 129, "limit": 128})

    def test_300_characters_is_flagged(self):
        password = "A1#b2$C3%" * 30
        self.assertEqual(len(password), 270)
        self.assertTrue(has(findings_for(password), "PA-016"))


class PasswordLeakTests(unittest.TestCase):
    def test_findings_never_contain_the_raw_password(self):
        secrets_used = (
            "S3cr3tP@ssw0rd!Vine",
            "XabcabcY9!k",
            "VaultLeaf!",
            "Xqwerty9!",
            "Vault\x07Leaf-92#",
            " VaultLeaf-92# ",
        )
        for password in secrets_used:
            with self.subTest(password=password):
                serialized = json.dumps([item.to_dict() for item in findings_for(password)])
                self.assertNotIn(password, serialized)

    def test_full_password_not_in_detail_or_evidence(self):
        password = "VaultLeaf1"
        item = finding(findings_for(password), "PA-010")
        self.assertNotIn(password, item.detail)
        self.assertNotIn(password, json.dumps(item.evidence))


if __name__ == "__main__":
    unittest.main()
