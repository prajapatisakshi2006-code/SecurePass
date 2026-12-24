import unittest

from app.core.dictionary_checker import check_dictionary
from app.core.entropy_analyzer import analyze_entropy
from app.core.password_analyzer import analyze_password
from app.core.password_generator import generate_password, generate_passphrase
from app.core.pattern_detector import detect_patterns


class CoreTests(unittest.TestCase):
    def test_empty_and_oversized_input_rejected(self):
        for value in ("", "x" * 1025):
            with self.assertRaises(ValueError): analyze_password(value)

    def test_common_password_detected(self):
        result = analyze_password("password123")
        self.assertTrue(result["dictionary_match"])
        self.assertGreaterEqual(result["strength_score"], 0)

    def test_patterns_detected(self):
        ids = {item["id"] for item in detect_patterns("Qwerty123!!!")}
        self.assertIn("sequence_or_keyboard", ids)
        self.assertIn("repeated_characters", ids)

    def test_substitution_detected(self):
        self.assertTrue(any(x["id"] == "common_substitution" for x in detect_patterns("P@ssword")))

    def test_predictable_prefix_detected(self):
        self.assertTrue(any(x["id"] == "predictable_prefix" for x in detect_patterns("WelcomeToMyHome")))

    def test_repeated_structure_detected(self):
        self.assertTrue(any(x["id"] == "repeated_structure" for x in detect_patterns("AbcAbcAbc")))

    def test_unicode_is_analyzed(self):
        self.assertGreaterEqual(analyze_password("café🔐LongerPhrase")["length"], 1)

    def test_entropy_monotonic_for_random_pool_assumption(self):
        self.assertGreater(analyze_entropy("A1!longer")["theoretical_entropy_bits"], analyze_entropy("A1!")["theoretical_entropy_bits"])

    def test_generation_requirements_and_bounds(self):
        value = generate_password(20, True, True, True, True, True)
        self.assertEqual(len(value), 20)
        self.assertTrue(any(c.isupper() for c in value))
        self.assertTrue(any(c.islower() for c in value))
        self.assertTrue(any(c.isdigit() for c in value))
        self.assertTrue(any(not c.isalnum() for c in value))
        self.assertFalse(set(value) & set("O0Il1|`"))
        with self.assertRaises(ValueError): generate_password(7)

    def test_passphrase(self):
        value = generate_passphrase(4)
        self.assertEqual(len(value.split("-")), 4)


if __name__ == "__main__": unittest.main()
