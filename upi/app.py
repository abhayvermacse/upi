"""Local Streamlit interface for the keyword-based UPI Shield scanner."""

import re
from urllib.parse import parse_qs, urlsplit

import streamlit as st

from utils.helpers import risk_level
from utils.rule_engine import rule_engine_score


def parse_upi_intent(text: str) -> dict[str, str]:
    """Return useful fields from the first UPI payment URI in text."""
    match = re.search(r"upi://pay\?[^\s<>]+", text, re.IGNORECASE)
    if not match:
        return {}

    try:
        uri = match.group(0).rstrip("),.")
        params = parse_qs(urlsplit(uri).query)
    except ValueError:
        return {}

    fields = {
        "Payee": params.get("pa", [""])[0],
        "Name": params.get("pn", [""])[0],
        "Amount": params.get("am", [""])[0],
        "Note": params.get("tn", [""])[0],
    }
    return {label: value for label, value in fields.items() if value}


st.set_page_config(page_title="UPI Shield", page_icon="🛡️", layout="centered")

st.markdown(
    """
    <style>
      .stApp { background: #080d18; }
      .block-container { max-width: 760px; padding-top: 2.5rem; }
      h1 { letter-spacing: -0.04em; }
      [data-testid="stTextArea"] textarea {
        border-radius: 14px;
        border-color: #2a3a59;
        min-height: 174px;
      }
      [data-testid="stMetric"] {
        border: 1px solid #253450;
        border-radius: 16px;
        padding: 0.8rem 1rem;
        background: #111a2d;
      }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("UPI Shield")
st.caption("Keyword scan")

message = st.text_area(
    "Message or UPI link",
    placeholder="Paste a message or UPI link",
    label_visibility="visible",
)

upi_details = parse_upi_intent(message)
if upi_details:
    columns = st.columns(len(upi_details))
    for column, (label, value) in zip(columns, upi_details.items()):
        column.caption(label)
        # st.text() renders plain text: payee name / note come from the link
        # itself, and st.write() would render them as Markdown -- a crafted
        # link could inject a clickable link or formatting (e.g. pn=[x](https://evil)).
        column.text(f"₹{value}" if label == "Amount" else value)

if st.button("Check message", type="primary", use_container_width=True):
    if not message.strip():
        st.error("Paste a message first.")
    else:
        score, matched_categories, _, _, _ = rule_engine_score(message)
        level, label, action = risk_level(score)

        if level == "high":
            st.error(label)
        elif level == "medium":
            st.warning(label)
        else:
            st.success(label)

        score_column, action_column = st.columns([1, 2])
        score_column.metric("Risk score", f"{score}%")
        action_column.write(action)

        if matched_categories:
            st.caption("Matched words")
            for category, words in matched_categories.items():
                st.write(f"**{category.replace('_', ' ').title()}** — {' · '.join(words)}")
