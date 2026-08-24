"""
security_utils.py
--------------------
Shared, non-cryptographic reference data used across app.py: the status
labels shown on each lab tab, and the technique-comparison table used in
the Security Concepts tab. Kept here (rather than duplicated inline in
app.py) so the comparison table has one authoritative source, matching
the same terminology app.py uses elsewhere.
"""

from __future__ import annotations

from dataclasses import dataclass

STATUS_MODERN_CRYPTO = ("🟢", "Modern Cryptography")
STATUS_LEGACY_CRYPTO = ("🟡", "Educational / Legacy Cryptography")
STATUS_ENCODING = ("🔵", "Encoding — No Confidentiality")
STATUS_HASHING = ("🟣", "One-Way Integrity Function")


@dataclass(frozen=True)
class TechniqueComparison:
    technique: str
    reversible: str
    requires_secret_key: str
    provides_confidentiality: str


COMPARISON_TABLE: tuple[TechniqueComparison, ...] = (
    TechniqueComparison(
        technique="Encryption (AES via Fernet)",
        reversible="Yes, with the correct key",
        requires_secret_key="Yes",
        provides_confidentiality="Yes",
    ),
    TechniqueComparison(
        technique="Hashing (SHA-256 / SHA-512)",
        reversible="No",
        requires_secret_key="No",
        provides_confidentiality="No",
    ),
    TechniqueComparison(
        technique="Encoding (Base64)",
        reversible="Yes",
        requires_secret_key="No",
        provides_confidentiality="No",
    ),
    TechniqueComparison(
        technique="Caesar Cipher",
        reversible="Yes",
        requires_secret_key="Simple shift value (not a real key)",
        provides_confidentiality="No — trivially broken by brute force",
    ),
)


def safe_error_message(prefix: str, exc: Exception) -> str:
    """Returns a short, user-facing error message that names the failure
    without echoing raw exception internals/tracebacks into the UI --
    used consistently across app.py's error-handling paths."""
    return f"{prefix}: {str(exc)}" if str(exc) else prefix
