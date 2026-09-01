# FortiCrypt 🔐

**Confidentiality, Cryptography & Data Protection Lab**

## Project Overview

FortiCrypt is an hands-on cryptography platform built with Streamlit. It
demonstrates modern authenticated encryption, classical cryptography and
why it's insecure today, cryptographic hashing, and data encoding — with
clear, accurate distinctions between each. Previously a Caesar-cipher
demo that mislabeled Base64-wrapped output as "transport secured," the
application now uses real symmetric encryption for its primary feature
and is explicit throughout about what each technique actually does and
doesn't provide.

**Live application:** https://forticrypt-4i4c3xnvupcnd3xlrq9dum.streamlit.app/

## Key Features

- **Secure Encryption** — real authenticated symmetric encryption (not a
  demo/toy cipher), with key generation, encryption, decryption, and
  tamper detection.
- **Classical Cryptography Lab** — Caesar cipher with configurable shift,
  a character-by-character transformation breakdown, and an explicit
  explanation of why it offers no real security today.
- **Caesar Cipher Attack Simulation** — an educational cryptanalysis
  demonstration that tries all 25 possible shifts against user-supplied
  ciphertext, visually showing how small the cipher's keyspace is.
- **Hashing Lab** — SHA-256 and SHA-512 hash generation, plus an
  integrity-verification demo comparing an original and modified message.
- **Encoding Lab** — Base64 encode/decode, explicitly and repeatedly
  labeled as encoding, not encryption.
- **Security Concepts** — a comparison table contrasting encryption,
  hashing, encoding, and the Caesar cipher across reversibility, key
  requirements, and confidentiality.
- Consistent status labels (🟢 Modern Cryptography, 🟡 Educational/Legacy
  Cryptography, 🔵 Encoding — No Confidentiality, 🟣 One-Way Integrity
  Function) used throughout so the security posture of each feature is
  clear at a glance.

## Secure Encryption

Encryption uses [Fernet](https://cryptography.io/en/latest/fernet/) from
the Python `cryptography` library — not a custom algorithm. Fernet
provides **authenticated** symmetric encryption: AES-128 in CBC mode for
confidentiality, combined with HMAC-SHA256 for integrity, plus a
timestamp. Decrypting with the wrong key, or decrypting ciphertext that
has been altered in any way, fails with a clear error rather than
silently returning corrupted data.

Keys are generated with `Fernet.generate_key()`, which draws from the
operating system's cryptographically secure random source. No key is
ever hardcoded, logged, or written to disk — keys exist only in the
current Streamlit session.

**This is a demonstration environment, not a production key-management
system.** There is no key rotation, no secure key exchange, and no
persistent key storage — losing a generated key means any data encrypted
with it cannot be recovered, by design.

## Classical Cryptography Lab

The Caesar cipher is kept for its genuine educational value: it shifts
each letter by a fixed number of positions and wraps around the
alphabet. It is explicitly labeled 🟡 **Educational / Legacy
Cryptography** everywhere it appears, and the interface states plainly
why it isn't secure:

- Its entire keyspace is 25 possible shifts — trivial to search
  exhaustively.
- The "key" is a single small number, not a cryptographic key.
- The built-in **Attack Simulation** demonstrates this directly: it
  tries all 25 shifts against any ciphertext and displays every
  candidate plaintext, so the weakness is visible rather than just
  asserted.

## Hashing Lab

SHA-256 and SHA-512 (from Python's standard `hashlib`) are one-way
functions: there is no operation in this application, or in principle,
that reverses a hash back into its original input. This is fundamentally
different from encryption, which is deliberately reversible with the
correct key. The integrity-verification demo hashes an original and a
modified message and reports whether the hashes match, illustrating how
hashing is used to detect changes to data without needing to compare the
full data directly.

## Encoding Lab

Base64 is encoding, not encryption, and the interface says so explicitly
with a warning banner. Base64 is fully reversible by anyone, requires no
secret key, and provides no confidentiality — it exists to represent
arbitrary data using a safe, printable character set, commonly for
embedding data in text-based formats or transport protocols.

## Security Concepts

| Technique | Reversible | Requires Secret Key | Provides Confidentiality |
|---|---|---|---|
| Encryption (AES via Fernet) | Yes, with the correct key | Yes | Yes |
| Hashing (SHA-256 / SHA-512) | No | No | No |
| Encoding (Base64) | Yes | No | No |
| Caesar Cipher | Yes | Simple shift value (not a real key) | No — trivially broken by brute force |

## Privacy

FortiCrypt processes data locally within the application session.
User-entered messages and generated keys are not intentionally stored,
logged, or transmitted by the application. No plaintext, ciphertext, or
key is written to disk, and nothing is sent to an external API — every
cryptographic operation runs locally using Python's standard library and
the `cryptography` package.

## Technology Stack

- Python 3
- [Streamlit](https://streamlit.io/)
- [`cryptography`](https://cryptography.io/) — Fernet authenticated encryption
- Standard library: `hashlib` (SHA-256/SHA-512), `base64`, `secrets` (via Fernet)

## Project Structure

```
FortiCrypt/
├── app.py                       Streamlit interface (presentation only)
├── requirements.txt
├── README.md
├── .gitignore
│
├── src/
│   ├── __init__.py
│   ├── secure_encryption.py     Fernet-based authenticated encryption
│   ├── classical_ciphers.py      Caesar cipher + brute-force demonstration
│   ├── hashing.py                SHA-256 / SHA-512 + integrity verification
│   ├── encoding.py               Base64 encode/decode
│   └── security_utils.py         Status labels, comparison table, error helpers
│
└── tests/
    ├── __init__.py
    ├── test_secure_encryption.py
    ├── test_classical_ciphers.py
    ├── test_hashing.py
    └── test_encoding.py
```

## Installation

```bash
git clone https://github.com/ajinotosin-cyber/FortiCrypt.git
cd FortiCrypt
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Running the Application

```bash
streamlit run app.py
```

## Testing

```bash
python -m unittest discover -s tests -v
```

**50 tests, all passing.** The suite covers: encryption produces
ciphertext that differs from and never equals the plaintext;
re-encrypting the same plaintext produces different ciphertext each
time (proper IV usage); the correct key decrypts successfully; a wrong
key, tampered ciphertext, and malformed input all fail safely with
indistinguishable error messages; Unicode round-trips correctly; Caesar
encryption/decryption across all 25 shifts; the brute-force
demonstration returns all 25 candidates including the correct one;
SHA-256/SHA-512 produce correct-length, deterministic, hex-encoded
output including a known test vector; identical vs. modified messages
are correctly distinguished; Base64 round-trips correctly including
Unicode; invalid Base64 input is rejected safely rather than crashing;
and (new in this pass) `tests/test_app_rendering.py`, which drives
`app.py` itself via Streamlit's `AppTest` rather than only the `src/`
modules in isolation.

### A real HTML-injection bug found and fixed during audit

Direct testing found that the Classical Cipher Lab's
character-by-character transformation table and its brute-force
attack-simulation table both embedded user-supplied text directly into
HTML via `st.markdown(..., unsafe_allow_html=True)`, with no escaping.
Because a Caesar shift only transforms alphabetic characters and
leaves everything else — including `<`, `>`, and `&` — completely
unchanged, pasting something like `<img src=x onerror=alert(1)>` into
either field produced raw, unescaped HTML in every resulting row.
Confirmed directly (not assumed): every one of the 25 brute-force rows
contained an intact, unescaped tag, since only the *letters* inside the
payload get shifted per row, not the surrounding symbols. Fixed by
HTML-escaping both tables' user-derived content before embedding it —
verified via a live browser screenshot that the payload now renders as
inert, readable text with the table structure intact, and that
ordinary input is unaffected.

## Security Disclaimer

FortiCrypt is an educational cybersecurity portfolio project. It is not
a replacement for a production cryptographic infrastructure or a
professional key-management system. It has no key rotation, no secure
key distribution, no audit logging, and no protection against
compromise of the machine it runs on. Do not use it to protect real
sensitive data.

## Author

Engineered by **Oluwatosin Deborah Ajinomisan**
