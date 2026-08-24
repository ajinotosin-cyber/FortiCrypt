import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.encoding import base64_encode, base64_decode, DecodingError


class TestBase64Encoding(unittest.TestCase):
    def test_encoding_produces_output(self):
        self.assertTrue(len(base64_encode("hello")) > 0)

    def test_encoding_is_deterministic(self):
        self.assertEqual(base64_encode("hello"), base64_encode("hello"))

    def test_known_vector(self):
        self.assertEqual(base64_encode("hello"), "aGVsbG8=")


class TestBase64Decoding(unittest.TestCase):
    def test_decoding_returns_original(self):
        original = "The quick brown fox jumps over the lazy dog."
        self.assertEqual(base64_decode(base64_encode(original)), original)

    def test_round_trip_unicode(self):
        original = "héllo wörld 🔤"
        self.assertEqual(base64_decode(base64_encode(original)), original)

    def test_invalid_base64_handled_safely(self):
        with self.assertRaises(DecodingError):
            base64_decode("not valid base64 input!!!")

    def test_empty_string_round_trip(self):
        self.assertEqual(base64_decode(base64_encode("")), "")

    def test_malformed_padding_handled_safely(self):
        with self.assertRaises(DecodingError):
            base64_decode("abc")  # invalid length/padding for strict validation


if __name__ == "__main__":
    unittest.main()
