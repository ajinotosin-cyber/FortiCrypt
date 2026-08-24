import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.hashing import compute_hash, verify_integrity, SHA256, SHA512


class TestHashing(unittest.TestCase):
    def test_same_input_produces_same_hash(self):
        self.assertEqual(compute_hash("hello", SHA256), compute_hash("hello", SHA256))

    def test_different_input_produces_different_hash(self):
        self.assertNotEqual(compute_hash("hello", SHA256), compute_hash("hellp", SHA256))

    def test_sha256_output_length(self):
        # SHA-256 produces a 256-bit digest = 64 hex characters
        self.assertEqual(len(compute_hash("test", SHA256)), 64)

    def test_sha512_output_length(self):
        # SHA-512 produces a 512-bit digest = 128 hex characters
        self.assertEqual(len(compute_hash("test", SHA512)), 128)

    def test_known_sha256_vector(self):
        # Well-known test vector: SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        self.assertEqual(
            compute_hash("", SHA256),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )

    def test_unsupported_algorithm_raises(self):
        with self.assertRaises(ValueError):
            compute_hash("test", "MD5")

    def test_hash_is_hex_encoded(self):
        digest = compute_hash("test", SHA256)
        int(digest, 16)  # raises ValueError if not valid hex


class TestIntegrityVerification(unittest.TestCase):
    def test_identical_messages_match(self):
        result = verify_integrity("hello world", "hello world")
        self.assertTrue(result.matches)
        self.assertEqual(result.original_hash, result.modified_hash)

    def test_modified_message_does_not_match(self):
        result = verify_integrity("hello world", "hello World")
        self.assertFalse(result.matches)
        self.assertNotEqual(result.original_hash, result.modified_hash)

    def test_uses_requested_algorithm(self):
        result = verify_integrity("a", "a", algorithm=SHA512)
        self.assertEqual(len(result.original_hash), 128)
        self.assertEqual(result.algorithm, SHA512)


if __name__ == "__main__":
    unittest.main()
