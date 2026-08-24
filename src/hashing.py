"""
hashing.py
-----------
Cryptographic hashing using Python's standard library `hashlib` (SHA-256
and SHA-512). Hashing is a ONE-WAY function: there is no `unhash()` in
this module, and none is possible in principle -- hashes cannot be
reversed back into the original input. This is fundamentally different
from encryption (which is reversible with the correct key) and from
encoding (which is reversible with no key at all). See app.py's Security
Concepts tab for the full comparison.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

SHA256 = "SHA-256"
SHA512 = "SHA-512"

_ALGORITHMS = {
    SHA256: hashlib.sha256,
    SHA512: hashlib.sha512,
}


def compute_hash(text: str, algorithm: str = SHA256) -> str:
    """Returns the hex-digest hash of `text` using the given algorithm
    (SHA256 or SHA512, from the module constants above)."""
    if algorithm not in _ALGORITHMS:
        raise ValueError(f"Unsupported algorithm: {algorithm!r}. Use {SHA256!r} or {SHA512!r}.")
    return _ALGORITHMS[algorithm](text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class IntegrityResult:
    original_text: str
    modified_text: str
    original_hash: str
    modified_hash: str
    algorithm: str
    matches: bool


def verify_integrity(original_text: str, modified_text: str, algorithm: str = SHA256) -> IntegrityResult:
    """Computes the hash of both `original_text` and `modified_text` and
    reports whether they match -- the core demonstration of how hashing
    is used to detect whether data has changed, without needing to
    compare the full original data directly."""
    original_hash = compute_hash(original_text, algorithm)
    modified_hash = compute_hash(modified_text, algorithm)
    return IntegrityResult(
        original_text=original_text,
        modified_text=modified_text,
        original_hash=original_hash,
        modified_hash=modified_hash,
        algorithm=algorithm,
        matches=original_hash == modified_hash,
    )
