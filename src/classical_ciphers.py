"""
classical_ciphers.py
-----------------------
Caesar cipher implementation, kept for its genuine educational value:
demonstrating classical cryptography and exactly why it fails against
even a trivial brute-force attack. This is NOT used anywhere in
FortiCrypt to imply real-world confidentiality -- see app.py's Classical
Cryptography Lab, which labels it explicitly as educational/legacy and
insecure for modern use.
"""

from __future__ import annotations

from dataclasses import dataclass


def caesar_encrypt(text: str, shift: int) -> str:
    """Shifts each alphabetic character by `shift` positions, wrapping
    within the alphabet. Non-alphabetic characters (spaces, punctuation,
    digits) are left unchanged."""
    result = []
    for char in text:
        if char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            result.append(chr((ord(char) - base + shift) % 26 + base))
        else:
            result.append(char)
    return "".join(result)


def caesar_decrypt(text: str, shift: int) -> str:
    return caesar_encrypt(text, -shift)


@dataclass(frozen=True)
class CharTransformation:
    original: str
    shifted: str
    is_alphabetic: bool


def explain_transformation(text: str, shift: int, max_chars: int = 40) -> list[CharTransformation]:
    """Returns a character-by-character breakdown of the Caesar shift,
    for the educational "how it works" display. Truncated to
    `max_chars` so a long message doesn't produce an unreadably long
    table."""
    steps = []
    for char in text[:max_chars]:
        shifted = caesar_encrypt(char, shift) if char.isalpha() else char
        steps.append(CharTransformation(original=char, shifted=shifted, is_alphabetic=char.isalpha()))
    return steps


@dataclass(frozen=True)
class BruteForceAttempt:
    shift: int
    candidate_plaintext: str


def caesar_brute_force(ciphertext: str) -> list[BruteForceAttempt]:
    """Educational cryptanalysis demonstration: tries every possible
    shift (1-25) and returns the resulting candidate plaintext for each.
    Because the Caesar cipher's keyspace is only 25 possible shifts, an
    attacker can simply try all of them and visually identify the
    correct one -- this function makes that weakness directly visible
    rather than just asserting it."""
    return [
        BruteForceAttempt(shift=shift, candidate_plaintext=caesar_decrypt(ciphertext, shift))
        for shift in range(1, 26)
    ]
