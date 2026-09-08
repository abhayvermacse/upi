"""Checks for the offline keyword scanner."""

import os
import sys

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


if __name__ == "__main__":
    test_high_risk_message()
    test_normal_message()
    test_risk_boundaries()
    print("Offline keyword checks passed.")
