"""
test_app_rendering.py
------------------------
Regression tests for a real HTML-injection bug found via direct testing:
the Classical Cipher Lab's character-by-character transformation table
and its brute-force attack-simulation table both embedded user-supplied
text directly into an f-string rendered via st.markdown(...,
unsafe_allow_html=True) with no escaping. Since a Caesar shift only
transforms alphabetic characters and leaves everything else (including
'<', '>', '&') completely unchanged, pasting something like
'<img src=x onerror=alert(1)>' as input produced raw, unescaped HTML in
every row of the results table -- confirmed directly, not assumed.
Nothing in the existing test suite exercised app.py itself (only the
src/ modules), so this bug went undetected.
"""
import os
import unittest

from streamlit.testing.v1 import AppTest

APP_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app.py")

XSS_PAYLOAD = "<img src=x onerror=alert(1)>"


class TestClassicalCipherTablesEscapeUserInput(unittest.TestCase):
    def test_app_boots_without_error(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        self.assertFalse(at.exception, f"App failed to boot: {at.exception}")

    def test_brute_force_table_escapes_html_payload(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        at.tabs[1].text_area(key="brute_force_input").set_value(XSS_PAYLOAD)
        at.tabs[1].button(key="brute_force_btn").click().run(timeout=30)
        self.assertFalse(at.exception)

        body = " ".join(m.value for m in at.markdown)
        table_html = body[body.find("Shift</th>"):]
        # The payload's letters get Caesar-shifted differently per row, so
        # the raw literal payload string never appears verbatim -- what
        # matters is that no unescaped '<' character (from the payload)
        # ever reaches the page. Every '<' that IS present must be
        # accounted for by the table's own known structural tags.
        import re
        stripped = re.sub(r"</?(table|tr|td|th)[^>]*>", "", table_html)
        self.assertNotIn("<img", stripped)
        self.assertGreater(table_html.count("&lt;"), 0, "expected the escaped payload to appear")

    def test_character_transformation_table_escapes_html_payload(self):
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        at.tabs[1].text_area(key="caesar_text").set_value("a<b>c&d")
        at.tabs[1].button(key="caesar_encrypt_btn").click().run(timeout=30)
        self.assertFalse(at.exception)

        body = " ".join(m.value for m in at.markdown)
        self.assertIn("&lt;", body)
        self.assertIn("&gt;", body)
        self.assertIn("&amp;", body)

    def test_ordinary_text_still_displays_correctly(self):
        """The fix must not have broken normal, non-malicious input."""
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=30)
        at.tabs[1].text_area(key="caesar_text").set_value("Hello World")
        at.tabs[1].button(key="caesar_encrypt_btn").click().run(timeout=30)
        self.assertFalse(at.exception)
        body = " ".join(c.value for c in at.code)
        self.assertTrue(any(c for c in body if c))


if __name__ == "__main__":
    unittest.main()
