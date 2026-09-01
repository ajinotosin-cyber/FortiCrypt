import html

import streamlit as st

from src import secure_encryption as se
from src import classical_ciphers as cc
from src import hashing as hs
from src import encoding as enc
from src.security_utils import (
    STATUS_MODERN_CRYPTO, STATUS_LEGACY_CRYPTO, STATUS_ENCODING, STATUS_HASHING,
    COMPARISON_TABLE, safe_error_message,
)

st.set_page_config(page_title="FortiCrypt", page_icon="🔐", layout="centered")

# ---------------------------------------------------------------------------
# THEME — dark enterprise cybersecurity interface: navy/charcoal background,
# cyan/blue primary accent, emerald success, amber warning, muted red danger.
#
# Card containers use st.container(border=True, key=...) rather than raw
# HTML <div> tags opened in one st.markdown() call and closed in a later,
# separate one. HTML opened that way never actually wraps widgets from
# later Streamlit calls (each st.markdown/st.button/etc. is rendered as
# an independent DOM node), so the "open div, add widgets, close div"
# pattern silently produces disconnected fragments instead of a real
# bordered card. st.container(key=...) applies a stable `st-key-<name>`
# class we can target in CSS, which is what actually groups the widgets
# inside it visually.
# ---------------------------------------------------------------------------

st.markdown("""
<style>
#MainMenu{ visibility:hidden; }
footer{ visibility:hidden; }

:root{
    --bg1:#070C14; --bg2:#0B121D; --card:#0F1826; --card-border:rgba(56,189,248,.16);
    --cyan:#38BDF8; --blue:#2563EB; --text:#E5E9F0; --muted:#8B98AC;
    --emerald:#10B981; --amber:#F59E0B; --danger:#E06666; --purple:#A78BFA;
}
.stApp{ background:linear-gradient(180deg, var(--bg1), var(--bg2)); color:var(--text); }

/* Streamlit's native header bar defaults to a solid white background
   regardless of the app's own CSS, which -- without a matching
   .streamlit/config.toml dark theme -- left a jarring white strip
   sitting above this dark app content. Made transparent so the app's
   own dark gradient shows through underneath it instead. */
[data-testid="stHeader"]{ background:transparent !important; }
.block-container{ max-width:900px; padding-top:2rem; }

.fc-header{ text-align:center; margin-bottom:6px; }
.fc-title{ font-size:34px; font-weight:700; color:var(--text); margin:0; }
.fc-title span{ color:var(--cyan); }
.fc-subtitle{ font-size:14.5px; color:var(--cyan); font-weight:600; margin-top:2px; }
.fc-desc{ font-size:13px; color:var(--muted); margin-top:6px; max-width:560px; margin-left:auto; margin-right:auto; }

.fc-privacy{
    background:rgba(56,189,248,.06); border:1px solid rgba(56,189,248,.22);
    border-radius:8px; padding:10px 14px; font-size:12px; color:#B7E4FB; margin:16px 0;
}

/* Card containers: every st.container(border=True, key="fc_card_*") gets
   this styling via the stable st-key-<name> class Streamlit assigns. */
div[class*="st-key-fc_card"]{
    background:var(--card) !important; border:1px solid var(--card-border) !important;
    border-radius:10px !important; padding:16px 18px !important; margin-bottom:14px;
}

.fc-section-title{ font-size:11.5px; font-weight:700; letter-spacing:.06em; text-transform:uppercase;
    color:var(--muted); margin-bottom:10px; }

.fc-badge{ display:inline-block; padding:3px 12px; border-radius:999px; font-size:12px; font-weight:700;
    background:rgba(255,255,255,.05); border:1px solid rgba(255,255,255,.12); margin-bottom:10px; }

.fc-warning{ background:rgba(245,158,11,.08); border:1px solid rgba(245,158,11,.35); border-radius:8px;
    padding:10px 14px; font-size:13px; color:#FBD98A; margin:10px 0; }
.fc-danger-note{ background:rgba(224,102,102,.08); border:1px solid rgba(224,102,102,.35); border-radius:8px;
    padding:10px 14px; font-size:13px; color:#F3B6B6; margin:10px 0; }

.fc-output-label{ font-size:11px; font-weight:700; letter-spacing:.05em; text-transform:uppercase;
    color:var(--muted); margin-bottom:6px; }

.fc-flow{ display:flex; align-items:center; justify-content:center; flex-wrap:wrap; gap:6px; margin:14px 0; }
.fc-flow-step{ background:#0B1424; border:1px solid var(--card-border); border-radius:8px;
    padding:8px 14px; font-size:12.5px; color:var(--text); text-align:center; }
.fc-flow-arrow{ color:var(--muted); font-size:14px; }

.fc-table{ width:100%; border-collapse:collapse; font-size:13px; }
.fc-table th{ text-align:left; color:var(--muted); font-size:11px; text-transform:uppercase;
    letter-spacing:.04em; padding:8px 10px; border-bottom:1px solid var(--card-border); }
.fc-table td{ padding:9px 10px; border-bottom:1px solid rgba(255,255,255,.06); color:var(--text); }

.fc-footer{ text-align:center; color:var(--muted); font-size:12px; margin-top:32px;
    border-top:1px solid var(--card-border); padding-top:14px; }

.stTextArea textarea, .stTextInput input{
    background:#0B1220 !important; border:1px solid rgba(56,189,248,.22) !important;
    border-radius:8px !important; color:var(--text) !important;
}
.stButton button{
    background:linear-gradient(90deg, var(--blue), var(--cyan)) !important; border:none !important;
    border-radius:8px !important; font-weight:700 !important; color:white !important;
}
</style>
""", unsafe_allow_html=True)

st.markdown("""
<div class="fc-header">
    <div class="fc-title">🔐 <span>FortiCrypt</span></div>
    <div class="fc-subtitle">Confidentiality, Cryptography &amp; Data Protection Lab</div>
    <div class="fc-desc">A hands-on platform covering modern authenticated encryption, classical
    cryptography and its weaknesses, cryptographic hashing, and data encoding — with clear,
    accurate distinctions between each.</div>
</div>
""", unsafe_allow_html=True)

st.markdown(
    '<div class="fc-privacy">FortiCrypt processes data locally within the application session. '
    'User-entered messages and generated keys are not intentionally stored, logged, or transmitted '
    'by the application.</div>',
    unsafe_allow_html=True,
)


def status_badge(icon_label: tuple[str, str]) -> str:
    icon, label = icon_label
    return f'<span class="fc-badge">{icon} {label}</span>'


def flow_diagram(*steps: str) -> str:
    parts = []
    for i, step in enumerate(steps):
        if i > 0:
            parts.append('<span class="fc-flow-arrow">&#8594;</span>')
        parts.append(f'<div class="fc-flow-step">{step}</div>')
    return f'<div class="fc-flow">{"".join(parts)}</div>'


tab_encrypt, tab_classical, tab_hash, tab_encode, tab_concepts = st.tabs([
    "🔒 Secure Encryption", "🏺 Classical Cipher Lab", "🧬 Hashing Lab",
    "🔤 Encoding Lab", "📊 Security Concepts",
])

# ---------------------------------------------------------------------------
# TAB 1 — SECURE ENCRYPTION
# ---------------------------------------------------------------------------

with tab_encrypt:
    st.markdown(status_badge(STATUS_MODERN_CRYPTO), unsafe_allow_html=True)
    st.caption("Authenticated symmetric encryption (AES-128-CBC + HMAC-SHA256) via the "
               "`cryptography` library's Fernet implementation — not a custom algorithm.")

    st.markdown(flow_diagram("Plaintext", "Encryption", "Ciphertext", "Secure Transmission",
                              "Decryption", "Recovered Plaintext"), unsafe_allow_html=True)

    # ---- Key management ----
    with st.container(border=True, key="fc_card_keymgmt"):
        st.markdown('<div class="fc-section-title">Key Management</div>', unsafe_allow_html=True)

        if "key_field" not in st.session_state:
            st.session_state.key_field = ""

        if st.button("Generate Secure Key", key="gen_key_btn"):
            # Written directly to the widget's own session-state key,
            # BEFORE the widget below is instantiated in this run. A
            # `value=` param on an already-keyed widget is only honored
            # on its very first render, not on later reruns -- this is
            # the correct way to update a keyed widget's displayed value
            # programmatically.
            st.session_state.key_field = se.generate_key()

        key_input = st.text_input(
            "Encryption key",
            placeholder="Generate a key above, or paste an existing one",
            key="key_field",
        )

        if key_input:
            st.code(key_input, language=None)

        st.markdown(
            '<div class="fc-warning">⚠️ Never share encryption keys with unauthorized parties. '
            'Anyone with this key can decrypt any message encrypted with it. If a key is lost, data '
            'encrypted with it cannot be recovered.</div>',
            unsafe_allow_html=True,
        )
        st.caption("This is a demonstration environment, not a production key-management system. "
                   "Keys exist only for the current session and are never written to disk.")

    # ---- Encrypt ----
    with st.container(border=True, key="fc_card_encrypt"):
        st.markdown('<div class="fc-section-title">Encrypt</div>', unsafe_allow_html=True)
        plaintext = st.text_area("Plaintext", placeholder="Enter the message to encrypt...",
                                  key="encrypt_plaintext", label_visibility="collapsed")
        if st.button("Encrypt Message", key="encrypt_btn"):
            if not plaintext:
                st.warning("Enter a message to encrypt.")
            elif not key_input:
                st.warning("Generate or enter an encryption key first.")
            else:
                try:
                    ciphertext = se.encrypt(plaintext, key_input)
                    st.session_state.decrypt_ciphertext = ciphertext
                    st.markdown('<div class="fc-output-label">Ciphertext (authenticated)</div>',
                                unsafe_allow_html=True)
                    st.code(ciphertext, language=None)
                except se.EncryptionError as exc:
                    st.error(safe_error_message("Encryption failed", exc))

    # ---- Decrypt ----
    with st.container(border=True, key="fc_card_decrypt"):
        st.markdown('<div class="fc-section-title">Decrypt</div>', unsafe_allow_html=True)
        if "decrypt_ciphertext" not in st.session_state:
            st.session_state.decrypt_ciphertext = ""
        ciphertext_input = st.text_area(
            "Ciphertext", placeholder="Paste ciphertext to decrypt...",
            key="decrypt_ciphertext", label_visibility="collapsed",
        )
        if st.button("Decrypt Message", key="decrypt_btn"):
            if not ciphertext_input:
                st.warning("Enter ciphertext to decrypt.")
            elif not key_input:
                st.warning("Enter the encryption key used to encrypt this message.")
            else:
                try:
                    recovered = se.decrypt(ciphertext_input, key_input)
                    st.markdown('<div class="fc-output-label">Recovered Plaintext</div>', unsafe_allow_html=True)
                    st.success(recovered)
                    st.caption("Integrity verified — this ciphertext was not tampered with, "
                               "and the key is correct.")
                except se.DecryptionError as exc:
                    st.error(safe_error_message("Decryption failed", exc))

# ---------------------------------------------------------------------------
# TAB 2 — CLASSICAL CIPHER LAB
# ---------------------------------------------------------------------------

with tab_classical:
    st.markdown(status_badge(STATUS_LEGACY_CRYPTO), unsafe_allow_html=True)
    st.caption("The Caesar cipher, kept here purely for its educational value — not for real "
               "confidentiality. See the notes below for why.")

    st.markdown(flow_diagram("Plaintext", "Caesar Shift", "Ciphertext"), unsafe_allow_html=True)

    with st.container(border=True, key="fc_card_caesar"):
        st.markdown('<div class="fc-section-title">Caesar Cipher</div>', unsafe_allow_html=True)
        shift = st.slider("Shift key", 1, 25, 3, key="caesar_shift")
        caesar_text = st.text_area("Text", placeholder="Enter text to encrypt or decrypt...",
                                    key="caesar_text", label_visibility="collapsed")

        col1, col2 = st.columns(2)
        with col1:
            caesar_encrypt_clicked = st.button("Encrypt", key="caesar_encrypt_btn", width="stretch")
        with col2:
            caesar_decrypt_clicked = st.button("Decrypt", key="caesar_decrypt_btn", width="stretch")

        caesar_result = None
        if caesar_encrypt_clicked and caesar_text:
            caesar_result = cc.caesar_encrypt(caesar_text, shift)
        elif caesar_decrypt_clicked and caesar_text:
            caesar_result = cc.caesar_decrypt(caesar_text, shift)

        if caesar_result is not None:
            st.markdown('<div class="fc-output-label">Result</div>', unsafe_allow_html=True)
            st.code(caesar_result, language=None)

            with st.expander("Character-by-character transformation"):
                steps = cc.explain_transformation(caesar_text, shift if caesar_encrypt_clicked else -shift)
                # Escaped before embedding: a raw '<', '>', or '&' typed
                # into the message (confirmed directly, e.g. from input
                # containing '<b>' or similar) would otherwise be
                # interpreted as real HTML by the browser and visibly
                # break this table's structure, since Python's repr()
                # quoting alone does not escape HTML-significant
                # characters.
                rows = "".join(
                    f"<tr><td>{html.escape(repr(s.original))}</td><td>{html.escape(repr(s.shifted))}</td>"
                    f'<td>{"Shifted" if s.is_alphabetic else "Unchanged"}</td></tr>'
                    for s in steps
                )
                st.markdown(
                    f'<table class="fc-table"><tr><th>Original</th><th>Result</th><th>Note</th></tr>{rows}</table>',
                    unsafe_allow_html=True,
                )
                if len(caesar_text) > 40:
                    st.caption(f"Showing the first 40 of {len(caesar_text)} characters.")

    with st.expander("Why Caesar Cipher is not secure today"):
        st.markdown("""
- **Historically useful** for a time when adversaries couldn't quickly test many possibilities by hand.
- **Extremely small keyspace**: only 25 possible shifts exist in total. Every one can be tried in milliseconds.
- **No real key** — the "shift" is a single small number, not a cryptographically secure key.
- **Broken by simple brute force**, as the demonstration below shows directly.
- Modern cryptography (see the Secure Encryption tab) uses keys with an astronomically larger keyspace,
  combined with algorithms designed to resist far more than simple guessing.
""")

    with st.container(border=True, key="fc_card_bruteforce"):
        st.markdown('<div class="fc-section-title">Caesar Cipher Attack Simulation</div>', unsafe_allow_html=True)
        st.caption("Educational cryptanalysis demonstration — this tries every possible shift against text "
                   "you provide below. It is not an attack tool against real systems.")
        brute_force_input = st.text_area("Ciphertext to analyze", placeholder="Paste Caesar-ciphered text...",
                                          key="brute_force_input", label_visibility="collapsed")
        if st.button("Try All Shifts", key="brute_force_btn"):
            if not brute_force_input:
                st.warning("Enter ciphertext to analyze.")
            else:
                attempts = cc.caesar_brute_force(brute_force_input)
                # Escaped before embedding -- confirmed directly that
                # pasting something like '<img src=x onerror=...>' as
                # the ciphertext produced raw, unescaped HTML across
                # every one of the 25 shift rows, since a Caesar shift
                # leaves non-alphabetic characters (including '<', '>',
                # '=') completely unchanged.
                rows = "".join(
                    f"<tr><td>{a.shift}</td><td>{html.escape(a.candidate_plaintext)}</td></tr>"
                    for a in attempts
                )
                st.markdown(
                    f'<table class="fc-table"><tr><th>Shift</th><th>Candidate Plaintext</th></tr>{rows}</table>',
                    unsafe_allow_html=True,
                )
                st.caption("All 25 possible shifts are shown — the correct one is usually obvious to a human "
                           "reader at a glance, which is exactly why this cipher offers no real protection.")

# ---------------------------------------------------------------------------
# TAB 3 — HASHING LAB
# ---------------------------------------------------------------------------

with tab_hash:
    st.markdown(status_badge(STATUS_HASHING), unsafe_allow_html=True)
    st.caption("Hashing is one-way: a hash cannot be decrypted or reversed back into the original "
               "input. This is fundamentally different from encryption.")

    st.markdown(flow_diagram("Message", "SHA-256", "Fixed-Length Hash"), unsafe_allow_html=True)

    with st.container(border=True, key="fc_card_hash"):
        st.markdown('<div class="fc-section-title">Generate a Hash</div>', unsafe_allow_html=True)
        hash_text = st.text_area("Text to hash", placeholder="Enter text...", key="hash_text",
                                  label_visibility="collapsed")
        if hash_text:
            st.markdown('<div class="fc-output-label">SHA-256</div>', unsafe_allow_html=True)
            st.code(hs.compute_hash(hash_text, hs.SHA256), language=None)
            st.markdown('<div class="fc-output-label">SHA-512</div>', unsafe_allow_html=True)
            st.code(hs.compute_hash(hash_text, hs.SHA512), language=None)

    with st.container(border=True, key="fc_card_integrity"):
        st.markdown('<div class="fc-section-title">Integrity Verification</div>', unsafe_allow_html=True)
        st.caption("Demonstrates how hashing detects whether data has changed: hash an original message "
                   "and a modified version, then compare.")
        col1, col2 = st.columns(2)
        with col1:
            original_msg = st.text_area("Original message", key="integrity_original")
        with col2:
            modified_msg = st.text_area("Modified message", key="integrity_modified")

        if original_msg and modified_msg:
            result = hs.verify_integrity(original_msg, modified_msg, hs.SHA256)
            st.markdown('<div class="fc-output-label">Original Hash (SHA-256)</div>', unsafe_allow_html=True)
            st.code(result.original_hash, language=None)
            st.markdown('<div class="fc-output-label">Modified Hash (SHA-256)</div>', unsafe_allow_html=True)
            st.code(result.modified_hash, language=None)
            if result.matches:
                st.success("✅ Hashes match — the message is unchanged.")
            else:
                st.error("❌ Hashes do not match — the message has changed.")

# ---------------------------------------------------------------------------
# TAB 4 — ENCODING LAB
# ---------------------------------------------------------------------------

with tab_encode:
    st.markdown(status_badge(STATUS_ENCODING), unsafe_allow_html=True)
    st.markdown(
        '<div class="fc-danger-note">⚠️ Base64 is encoding, not encryption. It is fully reversible '
        'by anyone, requires no secret key, and provides no confidentiality.</div>',
        unsafe_allow_html=True,
    )
    st.caption("Base64 represents arbitrary data using a safe, printable character set — commonly "
               "used for embedding data in text-based formats and transport protocols, not for security.")

    st.markdown(flow_diagram("Data", "Base64 Encoding", "Encoded Representation"), unsafe_allow_html=True)

    with st.container(border=True, key="fc_card_encoding"):
        st.markdown('<div class="fc-section-title">Base64 Encode / Decode</div>', unsafe_allow_html=True)
        encode_text = st.text_area("Text", placeholder="Enter text...", key="encode_text",
                                    label_visibility="collapsed")
        col1, col2 = st.columns(2)
        with col1:
            encode_clicked = st.button("Encode", key="encode_btn", width="stretch")
        with col2:
            decode_clicked = st.button("Decode", key="decode_btn", width="stretch")

        if encode_clicked and encode_text:
            st.markdown('<div class="fc-output-label">Base64 Encoded</div>', unsafe_allow_html=True)
            st.code(enc.base64_encode(encode_text), language=None)
        elif decode_clicked and encode_text:
            try:
                st.markdown('<div class="fc-output-label">Decoded</div>', unsafe_allow_html=True)
                st.code(enc.base64_decode(encode_text), language=None)
            except enc.DecodingError as exc:
                st.error(safe_error_message("Decoding failed", exc))

# ---------------------------------------------------------------------------
# TAB 5 — SECURITY CONCEPTS
# ---------------------------------------------------------------------------

with tab_concepts:
    with st.container(border=True, key="fc_card_comparison"):
        st.markdown('<div class="fc-section-title">Technique Comparison</div>', unsafe_allow_html=True)
        rows = "".join(
            f"<tr><td>{t.technique}</td><td>{t.reversible}</td>"
            f"<td>{t.requires_secret_key}</td><td>{t.provides_confidentiality}</td></tr>"
            for t in COMPARISON_TABLE
        )
        st.markdown(
            '<table class="fc-table"><tr><th>Technique</th><th>Reversible</th>'
            f'<th>Requires Secret Key</th><th>Provides Confidentiality</th></tr>{rows}</table>',
            unsafe_allow_html=True,
        )
        st.caption(
            "Not all of these techniques serve the same purpose, and none of them are interchangeable. "
            "Encryption protects confidentiality and can be reversed only with the correct key. Hashing "
            "verifies integrity and cannot be reversed at all. Encoding represents data in a different "
            "format and protects nothing. Classical ciphers like Caesar are reversible with a trivial "
            "\"key\" that offers no real protection against a modern attacker."
        )

    with st.container(border=True, key="fc_card_labels"):
        st.markdown('<div class="fc-section-title">Status Labels Used in This App</div>', unsafe_allow_html=True)
        for label in (STATUS_MODERN_CRYPTO, STATUS_LEGACY_CRYPTO, STATUS_ENCODING, STATUS_HASHING):
            st.markdown(status_badge(label), unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# FOOTER
# ---------------------------------------------------------------------------

st.markdown(
    '<div class="fc-footer">FortiCrypt is an educational cybersecurity project and is not a '
    'replacement for a production cryptographic infrastructure or professional key-management '
    'system.<br>Engineered by Oluwatosin Deborah Ajinomisan</div>',
    unsafe_allow_html=True,
)
