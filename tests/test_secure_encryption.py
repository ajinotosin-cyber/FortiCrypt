import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.secure_encryption import generate_key, encrypt, decrypt, EncryptionError, DecryptionError


class TestKeyGeneration(unittest.TestCase):
    def test_generate_key_returns_string(self):
        key = generate_key()
        self.assertIsInstance(key, str)
        self.assertTrue(len(key) > 0)

    def test_generated_keys_are_unique(self):
        keys = {generate_key() for _ in range(20)}
        self.assertEqual(len(keys), 20)


class TestEncryption(unittest.TestCase):
    def setUp(self):
        self.key = generate_key()

    def test_encryption_produces_ciphertext(self):
        ciphertext = encrypt("Hello, world!", self.key)
        self.assertIsInstance(ciphertext, str)
        self.assertTrue(len(ciphertext) > 0)

    def test_ciphertext_differs_from_plaintext(self):
        plaintext = "Attack at dawn"
        ciphertext = encrypt(plaintext, self.key)
        self.assertNotEqual(ciphertext, plaintext)
        self.assertNotIn(plaintext, ciphertext)

    def test_encrypting_same_plaintext_twice_produces_different_ciphertext(self):
        """Fernet includes a random IV and timestamp, so re-encrypting the
        same plaintext must not produce identical ciphertext each time."""
        plaintext = "same message"
        c1 = encrypt(plaintext, self.key)
        c2 = encrypt(plaintext, self.key)
        self.assertNotEqual(c1, c2)

    def test_invalid_key_raises_encryption_error(self):
        with self.assertRaises(EncryptionError):
            encrypt("hello", "not-a-valid-key")


class TestDecryption(unittest.TestCase):
    def setUp(self):
        self.key = generate_key()

    def test_correct_key_decrypts_successfully(self):
        plaintext = "The quick brown fox jumps over the lazy dog."
        ciphertext = encrypt(plaintext, self.key)
        self.assertEqual(decrypt(ciphertext, self.key), plaintext)

    def test_wrong_key_fails_to_decrypt(self):
        ciphertext = encrypt("secret message", self.key)
        wrong_key = generate_key()
        with self.assertRaises(DecryptionError):
            decrypt(ciphertext, wrong_key)

    def test_tampered_ciphertext_fails_to_decrypt(self):
        """Authenticated encryption must reject a ciphertext that has
        been modified, not silently decrypt to garbage."""
        ciphertext = encrypt("secret message", self.key)
        tampered = ciphertext[:-4] + ("A" if ciphertext[-4] != "A" else "B") + ciphertext[-3:]
        with self.assertRaises(DecryptionError):
            decrypt(tampered, self.key)

    def test_malformed_ciphertext_handled_safely(self):
        with self.assertRaises(DecryptionError):
            decrypt("not a real ciphertext token", self.key)

    def test_invalid_key_raises_decryption_error(self):
        ciphertext = encrypt("hello", self.key)
        with self.assertRaises(DecryptionError):
            decrypt(ciphertext, "not-a-valid-key")

    def test_empty_ciphertext_handled_safely(self):
        with self.assertRaises(DecryptionError):
            decrypt("", self.key)

    def test_error_messages_do_not_distinguish_failure_reason(self):
        """Regression test for the spec's error-handling requirement:
        wrong-key and tampered-ciphertext failures should not be
        distinguishable from the error message alone."""
        ciphertext = encrypt("secret", self.key)
        wrong_key = generate_key()
        try:
            decrypt(ciphertext, wrong_key)
        except DecryptionError as e:
            wrong_key_msg = str(e)

        tampered = ciphertext[:-4] + ("A" if ciphertext[-4] != "A" else "B") + ciphertext[-3:]
        try:
            decrypt(tampered, self.key)
        except DecryptionError as e:
            tampered_msg = str(e)

        self.assertEqual(wrong_key_msg, tampered_msg)


class TestRoundTrip(unittest.TestCase):
    def test_unicode_and_special_characters(self):
        key = generate_key()
        for plaintext in ("héllo wörld", "日本語のテスト", "emoji 🔐🚀", "line1\nline2\ttab"):
            with self.subTest(plaintext=plaintext):
                ciphertext = encrypt(plaintext, key)
                self.assertEqual(decrypt(ciphertext, key), plaintext)

    def test_empty_plaintext_round_trip(self):
        key = generate_key()
        ciphertext = encrypt("", key)
        self.assertEqual(decrypt(ciphertext, key), "")


if __name__ == "__main__":
    unittest.main()
