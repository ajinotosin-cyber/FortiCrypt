"""
encoding.py
------------
Base64 encoding/decoding. IMPORTANT: Base64 is encoding, not encryption.
It is fully reversible by anyone, requires no secret key, and provides
no confidentiality whatsoever -- it exists to represent arbitrary binary
data using a safe, printable character set (e.g. for embedding in text
protocols, JSON, or URLs), not to protect it. This module is deliberately
NOT presented anywhere in FortiCrypt as a security or confidentiality
feature -- see app.py's Encoding Lab, which states this explicitly.
"""

from __future__ import annotations

import base64
import binascii


class DecodingError(Exception):
    """Raised when input is not valid Base64."""


def base64_encode(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("utf-8")


def base64_decode(encoded_text: str) -> str:
    """Decodes Base64 back to the original text. Raises DecodingError
    (not a bare/silent failure) if the input isn't valid Base64 or
    doesn't decode to valid UTF-8 text."""
    try:
        raw = base64.b64decode(encoded_text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise DecodingError("Input is not valid Base64.") from exc

    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DecodingError("Decoded data is not valid UTF-8 text.") from exc
