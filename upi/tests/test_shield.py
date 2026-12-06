"""Checks for the offline keyword scanner."""

import html as html_lib
import os
import sys
import types

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from utils.helpers import risk_level
from utils.rule_engine import rule_engine_score


def test_high_risk_message():
    message = "Aapka account aaj raat band ho jayega. Turant OTP bank officer ko bataye warna FIR hogi."
    score, categories, keywords, _, highlighted = rule_engine_score(message)

    assert score >= 70
    assert {"urgency", "threat", "credentials_trap"}.issubset(categories)
    assert "otp" in keywords
    assert "<span" in highlighted


def test_normal_message():
    score, categories, _, _, _ = rule_engine_score(
        "Rs 45,000 salary has been credited to your account."
    )

    assert score < 35
    assert categories == {}


def test_risk_boundaries():
    assert risk_level(70)[0] == "high"
    assert risk_level(35)[0] == "medium"
    assert risk_level(34)[0] == "low"


def test_word_boundaries_no_false_hits():
    # Regression: short keywords must not match inside other words.
    # "hotpot" contains "otp"; "herbicide" contains "rbi".
    score, categories, keywords, _, highlighted = rule_engine_score(
        "I love hotpot. The herbicide bottle is in the shed."
    )
    assert score == 0
    assert categories == {}
    assert keywords == []
    assert "<span" not in highlighted
    # ... and the highlighter itself must not flag the substring either:
    # one real OTP hit means exactly one highlighted span, not two.
    _, _, _, _, highlighted2 = rule_engine_score("Your OTP is 1234, I love hotpot")
    assert highlighted2.count("<span") == 1


def test_highlight_escapes_html():
    # Regression: highlighted output must escape user HTML (was: raw
    # injection -- a pasted <img onerror=...> could execute when rendered).
    message = 'Your OTP is 1234 <script>alert("xss")</script>'
    _, _, _, _, highlighted = rule_engine_score(message)
    assert "<script>" not in highlighted
    assert "&lt;script&gt;" in highlighted
    assert "<span" in highlighted  # the real OTP hit is still highlighted


def test_empty_message():
    score, categories, keywords, dominant, highlighted = rule_engine_score("   ")
    assert score == 0
    assert categories == {}
    assert keywords == []
    assert dominant == "No Message Provided"
    assert highlighted == ""


def test_dominant_type_is_by_score_not_hit_count():
    # Two urgency hits (25 + 4 bonus = 29) vs one credentials hit (35):
    # the dominant scam type must be the credential trap, not urgency.
    _, _, _, dominant, _ = rule_engine_score("Turant jaldi karo, OTP batao.")
    assert dominant == "Credential Harvesting / OTP Trap"


def test_keyword_results_are_deterministic():
    # Regression: matched keywords were list(set(...)), whose order varied
    # between processes (PYTHONHASHSEED). The order must be stable and
    # follow rule-category order, not hash order.
    message = "Turant OTP batao, account freeze ho jayega, lottery jeeta!"
    first = rule_engine_score(message)
    second = rule_engine_score(message)
    assert first == second
    assert first[2] == ["turant", "account freeze", "lottery", "otp"]


def test_parity_keywords_score():
    # Keywords that previously existed only in the web UI must also score
    # in the Python engine (JS/Python rule parity, 115 keywords each).
    for phrase, category in [
        ("digital arrest warrant", "threat"),
        ("update kyc immediately", "credentials_trap"),
        ("enter pin to receive money", "credentials_trap"),
        ("kbc lottery winner", "greed"),
        ("download anydesk apk", "credentials_trap"),
    ]:
        score, categories, _, _, _ = rule_engine_score(phrase)
        assert score > 0, phrase
        assert category in categories, phrase


def _load_app_with_streamlit_stub():
    """Import app.py without Streamlit installed (stub the st calls it
    makes at import time)."""
    calls = {"text": [], "write": []}

    class _Column:
        def caption(self, *a, **k):
            pass

        def text(self, value):
            calls["text"].append(value)

        def write(self, value):
            calls["write"].append(value)

    stub = types.ModuleType("streamlit")
    stub.set_page_config = lambda *a, **k: None
    stub.markdown = lambda *a, **k: None
    stub.title = lambda *a, **k: None
    stub.caption = lambda *a, **k: None
    stub.text_area = lambda *a, **k: ""
    stub.button = lambda *a, **k: False
    stub.error = lambda *a, **k: None
    stub.warning = lambda *a, **k: None
    stub.success = lambda *a, **k: None
    stub.metric = lambda *a, **k: None
    stub.write = lambda *a, **k: None
    stub.columns = lambda n: [_Column() for _ in range(n)]
    sys.modules["streamlit"] = stub

    import app

    return app, calls


def test_parse_upi_intent():
    app, _ = _load_app_with_streamlit_stub()
    fields = app.parse_upi_intent(
        "Pay here: upi://pay?pa=shop@okaxis&pn=Sharma%20Store&am=3499&tn=Bill%20payment"
    )
    assert fields == {
        "Payee": "shop@okaxis",
        "Name": "Sharma Store",
        "Amount": "3499",
        "Note": "Bill payment",
    }
    assert app.parse_upi_intent("no link here") == {}


def test_parse_upi_intent_bare_percent_and_markdown():
    # A display name with a bare "%" must not break parsing, and Markdown
    # in a payee-controlled value must reach the UI as plain text.
    # (Spaces inside a pasted link must be %20-encoded, as in a real UPI
    # intent URI -- the matcher stops at whitespace, as before.)
    app, calls = _load_app_with_streamlit_stub()
    fields = app.parse_upi_intent(
        "upi://pay?pa=x@okaxis&pn=100%25%20Genuine%20%5Bclick%5D(https%3A%2F%2Fevil.example)&am=10"
    )
    assert fields["Name"] == "100% Genuine [click](https://evil.example)"
    # Bare "%" alone must not raise or blank the fields.
    assert app.parse_upi_intent("upi://pay?pa=x@okaxis&pn=100%&am=10")["Name"] == "100%"
    # Regression guard for the app.py fix: payee values are rendered with
    # st.text() (plain text), never st.write() (Markdown rendering).
    source = open(os.path.join(os.path.dirname(__file__), "..", "app.py")).read()
    assert "column.text(" in source
    assert 'column.write(f"' not in source  # the old payee-value line
    assert calls["write"] == []


if __name__ == "__main__":
    test_high_risk_message()
    test_normal_message()
    test_risk_boundaries()
    test_word_boundaries_no_false_hits()
    test_highlight_escapes_html()
    test_empty_message()
    test_dominant_type_is_by_score_not_hit_count()
    test_keyword_results_are_deterministic()
    test_parity_keywords_score()
    test_parse_upi_intent()
    test_parse_upi_intent_bare_percent_and_markdown()
    print("Offline keyword checks passed.")
