"""Small local helpers shared by the keyword scanner."""


def risk_level(score: int) -> tuple[str, str, str]:
    """Return a stable local risk state, label, and next action."""
    if score >= 70:
        return "high", "High risk", "Don't pay. Never share OTP or UPI PIN. Call 1930."
    if score >= 35:
        return "medium", "Suspicious", "Verify the sender through an official number before paying."
    return "low", "No clear risk words", "No high-risk keywords found. Verify the payee before paying."
