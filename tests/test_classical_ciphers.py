import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.classical_ciphers import caesar_encrypt, caesar_decrypt, caesar_brute_force, explain_transformation


class TestCaesarEncryption(unittest.TestCase):
    def test_basic_shift(self):
        self.assertEqual(caesar_encrypt("abc", 1), "bcd")

    def test_wraps_around_alphabet(self):
        self.assertEqual(caesar_encrypt("xyz", 3), "abc")

    def test_preserves_case(self):
        self.assertEqual(caesar_encrypt("AbC", 1), "BcD")

    def test_non_alphabetic_characters_unchanged(self):
        self.assertEqual(caesar_encrypt("Hello, World! 123", 5), "Mjqqt, Btwqi! 123")

    def test_zero_shift_returns_same_text(self):
        self.assertEqual(caesar_encrypt("unchanged", 0), "unchanged")


class TestCaesarDecryption(unittest.TestCase):
    def test_decrypt_reverses_encrypt(self):
        original = "Attack at dawn"
        for shift in range(1, 26):
            with self.subTest(shift=shift):
                encrypted = caesar_encrypt(original, shift)
                self.assertEqual(caesar_decrypt(encrypted, shift), original)

    def test_different_shifts_produce_different_ciphertext(self):
        original = "Meet me at midnight"
        results = {caesar_encrypt(original, shift) for shift in range(1, 26)}
        self.assertEqual(len(results), 25)


class TestBruteForce(unittest.TestCase):
    def test_returns_all_25_shifts(self):
        ciphertext = caesar_encrypt("test message", 7)
        attempts = caesar_brute_force(ciphertext)
        self.assertEqual(len(attempts), 25)
        self.assertEqual([a.shift for a in attempts], list(range(1, 26)))

    def test_correct_plaintext_appears_among_attempts(self):
        original = "The secret is hidden"
        ciphertext = caesar_encrypt(original, 13)
        attempts = caesar_brute_force(ciphertext)
        candidates = [a.candidate_plaintext for a in attempts]
        self.assertIn(original, candidates)

    def test_each_shift_maps_to_correct_candidate(self):
        ciphertext = caesar_encrypt("verify", 9)
        attempts = caesar_brute_force(ciphertext)
        for attempt in attempts:
            self.assertEqual(attempt.candidate_plaintext, caesar_decrypt(ciphertext, attempt.shift))


class TestExplainTransformation(unittest.TestCase):
    def test_produces_one_entry_per_character(self):
        steps = explain_transformation("abc", 1)
        self.assertEqual(len(steps), 3)
        self.assertEqual(steps[0].original, "a")
        self.assertEqual(steps[0].shifted, "b")
        self.assertTrue(steps[0].is_alphabetic)

    def test_non_alphabetic_marked_correctly(self):
        steps = explain_transformation("a1", 1)
        self.assertFalse(steps[1].is_alphabetic)
        self.assertEqual(steps[1].shifted, "1")

    def test_truncates_long_input(self):
        steps = explain_transformation("a" * 100, 1, max_chars=40)
        self.assertEqual(len(steps), 40)


if __name__ == "__main__":
    unittest.main()
