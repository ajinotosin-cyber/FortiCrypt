"""
secure_encryption.py
----------------------
Real, modern symmetric encryption using the `cryptography` library's
Fernet recipe -- not a custom algorithm. Fernet provides authenticated
encryption: AES-128 in CBC mode for confidentiality, combined with
HMAC-SHA256 for integrity/authenticity, plus a timestamp. Decrypting
with the wrong key, or decrypting data that has been tampered with in
any way, fails loudly (InvalidToken) rather than silently returning
corrupted plaintext.

Keys are generated with Fernet.generate_key(), which draws from the
operating system's cryptographically secure random source -- the same
class of randomness used by Python's `secrets` module. No custom
randomness, no hardcoded key, ever.

This module does not persist keys or plaintext anywhere -- it only
transforms data the caller passes in and returns the result. Whether
that result is kept only for the current session (as app.py does, via
Streamlit session state) or discarded immediately is entirely up to the
caller.
"""

from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken


class EncryptionError(Exception):
    """Raised when encryption cannot proceed (e.g. malformed key)."""


class DecryptionError(Exception):
    """
    Raised when decryption fails, for any reason: wrong key, corrupted
    or truncated ciphertext, or a tampered/forged token. The message is
    intentionally generic and does not distinguish these cases -- doing
    so would leak information useful to an attacker (e.g. "which part
    of your guess was wrong"), and none of the underlying reasons are
    actionable for a legitimate user beyond "check your key and
    ciphertext."
    """


def generate_key() -> str:
    """Returns a new random encryption key as a string, suitable for
    display, copying, and later re-entry by the user."""
    return Fernet.generate_key().decode("utf-8")


def encrypt(plaintext: str, key: str) -> str:
    """Encrypts `plaintext` with `key` and returns the resulting
    authenticated ciphertext token as a string. Raises EncryptionError
    if the key is not a valid Fernet key."""
    try:
        fernet = Fernet(key.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise EncryptionError("Invalid encryption key.") from exc

    try:
        token = fernet.encrypt(plaintext.encode("utf-8"))
    except Exception as exc:  # pragma: no cover - defensive
        raise EncryptionError("Encryption failed.") from exc

    return token.decode("utf-8")


def decrypt(token: str, key: str) -> str:
    """Decrypts `token` with `key` and returns the recovered plaintext.
    Raises DecryptionError (never a fernet/library-specific exception)
    on any failure -- wrong key, corrupted ciphertext, or a tampered
    token that fails authentication."""
    try:
        fernet = Fernet(key.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise DecryptionError("Invalid encryption key.") from exc

    try:
        plaintext = fernet.decrypt(token.encode("utf-8"))
    except InvalidToken as exc:
        raise DecryptionError(
            "Decryption failed: the key is incorrect, or the ciphertext is "
            "corrupted or has been tampered with."
        ) from exc
    except Exception as exc:
        raise DecryptionError("Decryption failed: invalid or malformed ciphertext.") from exc

    return plaintext.decode("utf-8")
