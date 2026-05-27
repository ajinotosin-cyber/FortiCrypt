import streamlit as st
import base64

st.set_page_config(
    page_title="FortiCrypt",
    page_icon="🔐",
    layout="centered"
)

# ================= SESSION =================

if "decrypt_mode" not in st.session_state:
    st.session_state.decrypt_mode = False

# ================= CSS =================

st.markdown("""
<style>

#MainMenu{visibility:hidden;}
footer{visibility:hidden;}
header{visibility:hidden;}

:root{
--bg1:#07111F;
--bg2:#0C1427;
--cyan:#38BDF8;
--line:rgba(59,130,246,.22);
}

.stApp{
background:
linear-gradient(
180deg,
var(--bg1),
var(--bg2)
);
}

.block-container{
max-width:980px;
padding-top:1.5rem;
}

.header{
text-align:center;
margin-bottom:28px;
}

.logo{
font-size:58px;
color:var(--cyan);
margin-bottom:8px;

text-shadow:
0 0 18px rgba(
56,
189,
248,
.45
);
}

.title{
font-size:52px;
font-weight:700;
}

.subtitle{
margin-top:4px;
font-size:18px;
color:var(--cyan);
}

.section-title{
font-size:16px;
font-weight:700;
letter-spacing:1px;
color:var(--cyan);
margin-bottom:10px;
}

textarea{
background:#0B1220!important;

border:
1px solid var(--line)!important;

border-radius:16px!important;

color:white!important;
}

.stButton button{

height:52px;

background:
linear-gradient(
90deg,
#2563EB,
#38BDF8
);

border:none;

border-radius:14px;

font-weight:700;

color:white;
}

.output-card{

background:#0A1220;

border:
1px solid rgba(
56,
189,
248,
.18
);

border-radius:18px;

padding:24px;

margin-top:20px;
}

.output-title{
color:var(--cyan);
margin-bottom:10px;
}

.output-value{

font-size:24px;

font-weight:700;

word-wrap:break-word;
}

.footer{

text-align:center;

margin-top:30px;

color:#CBD5E1;
}

</style>
""", unsafe_allow_html=True)

# ================= HEADER =================

st.markdown("""

<div class="header">

<div class="logo">
🔷
</div>

<div class="title">
FortiCrypt
</div>

<div class="subtitle">
Securing Confidential Messages
</div>

</div>

""", unsafe_allow_html=True)

# ================= FUNCTIONS =================

def encrypt_text(text, shift):

    result=""

    for char in text:

        if char.isalpha():

            base = 65 if char.isupper() else 97

            result += chr(
                (ord(char)-base+shift)%26+base
            )

        else:

            result += char

    return result


def decrypt_text(text, shift):

    return encrypt_text(
        text,
        -shift
    )

# ================= INPUT =================

message = st.text_area(
    "Plaintext",
    placeholder="Enter plaintext...",
    height=150,
    label_visibility="collapsed"
)

st.markdown(
'<div class="section-title">SHIFT KEY</div>',
unsafe_allow_html=True
)

shift = st.slider(
    "",
    1,
    25,
    3
)

col1,col2 = st.columns(2)

with col1:

    encrypt_btn = st.button(
        "ENCRYPT",
        use_container_width=True
    )

with col2:

    decrypt_btn = st.button(
        "DECRYPT",
        use_container_width=True
    )

    if decrypt_btn:
        st.session_state.decrypt_mode = True

# ================= ENCRYPT =================

if encrypt_btn and message:

    encrypted = encrypt_text(
        message,
        shift
    )

    transport = base64.b64encode(
        encrypted.encode()
    ).decode()

    st.markdown(f"""

<div class="output-card">

<div class="output-title">

TRANSPORT SECURED MESSAGE

</div>

<div class="output-value">

{transport}

</div>

</div>

""",
unsafe_allow_html=True)

# ================= DECRYPT =================

if st.session_state.decrypt_mode:

    transport_text = st.text_area(

        "Transport",

        placeholder=
        "Paste encrypted transport text here...",

        label_visibility="collapsed"

    )

    if st.button(
        "Decrypt Message"
    ):

        try:

            decoded = base64.b64decode(
                transport_text
            ).decode()

            plaintext = decrypt_text(
                decoded,
                shift
            )

            st.markdown(f"""

<div class="output-card">

<div class="output-title">

RECOVERED PLAINTEXT

</div>

<div class="output-value">

{plaintext}

</div>

</div>

""",
unsafe_allow_html=True
)

            st.session_state.decrypt_mode = False

        except:

            st.error(
                "Invalid encrypted text."
            )

# ================= FOOTER =================

st.markdown("""

<div class="footer">

Engineered by Oluwatosin Deborah Ajinomisan

</div>

""", unsafe_allow_html=True)