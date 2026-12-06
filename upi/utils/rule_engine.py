"""
UPI-Shield Rule Engine (Layer 1)
Instant, zero-latency, zero-cost keyword and regex scam pattern detector.
"""

import re
import html

RULE_CATEGORIES = {
    "urgency": {
        "label": "Time-Pressure & Urgency",
        "weight": 25,
        "keywords": [
            "aaj raat", "turant", "abhi", "jaldi", "immediately",
            "right now", "band ho jayega", "expire ho jayega", "last chance",
            "final notice", "within 10 minutes", "10 minute", "5 minute",
            "urgent", "asap", "today only", "sirf aaj",
            "24 ghante", "24 hours", "hurry"
        ],
    },
    "fake_authority": {
        "label": "Authority Impersonation",
        "weight": 25,
        "keywords": [
            "bank officer", "bank manager", "bank employee",
            "rbi", "reserve bank", "income tax department", "cyber cell",
            "police officer", "customs department", "cbi",
            "trai", "kyc officer", "bank se bol raha", "sarkari",
            "sbi officer", "hdfc bank", "icici bank", "electricity board"
        ,
            "bses",
            "tneb",
            "uppcl",
            "mspdcl"],
    },
    "threat": {
        "label": "Threat & Intimidation",
        "weight": 30,
        "keywords": [
            "fir hogi", "fir darj", "arrest", "giraftar", "jail",
            "connection katega", "sim band", "account block", "account freeze",
            "legal action", "police complaint", "case darj", "warrant",
            "court action", "legal notice", "electricity cut", "line cut",
            "heavy penalty"
        ,
            "digital arrest",
            "skype call",
            "narcotics parcel",
            "fedex parcel",
            "illegal goods",
            "money laundering",
            "customs arrest"],
    },
    "greed": {
        "label": "Lottery & Cashback Trap",
        "weight": 20,
        "keywords": [
            "refund", "lucky winner", "prize", "lottery", "cashback offer",
            "aapne jeeta", "you have won", "claim now", "free gift",
            "bonus amount", "reward points", "double your money",
            "guaranteed return", "jackpot", "scratch card",
            "congratulations won"
        ,
            "kbc lottery",
            "part time job",
            "daily 5000",
            "telegram task",
            "rating task",
            "youtube like",
            "advance payment"],
    },
    "credentials_trap": {
        "label": "Credentials & Remote Access Trap",
        "weight": 35,
        "keywords": [
            "otp", "upi pin", "pin bataye", "share otp", "pin daalo",
            "enter pin to receive", "password", "cvv",
            "screen share", "anydesk", "teamviewer", "quicksupport",
            "rustdesk", "download apk", "click link", "bit.ly", "tinyurl"
        ,
            "install apk",
            "update kyc",
            "pan link",
            "aadhaar update",
            "is.gd",
            "t.ly",
            "pin to receive",
            "click this link"],
    }
}

SCAM_TYPE_MAPPING = {
    "urgency": "Time-Pressure Coercion",
    "fake_authority": "Authority Impersonation Scam",
    "threat": "Threat & Intimidation Scam",
    "greed": "Lottery & Cashback / Refund Scam",
    "credentials_trap": "Credential Harvesting / OTP Trap"
}


def _has_word(text: str, word: str) -> bool:
    """Word-boundary match so short keywords (otp, rbi, cbi) don't hit inside other words."""
    candidate = word.lower()
    if re.fullmatch(r"[a-z0-9][a-z0-9 .:/-]*", candidate):
        return re.search(r"(?<![a-z0-9])" + re.escape(candidate) + r"(?![a-z0-9])", text) is not None
    return candidate in text


def rule_engine_score(message: str):
    """
    Scans message for scam-indicator keywords across 5 categories.
    Returns:
      - score (int 0-100)
      - matched_categories (dict category_name -> list of keywords)
      - matched_keywords (list of string)
      - dominant_scam_type (string)
      - highlighted_html (string HTML representation with highlighted keywords)
    """
    if not message or not message.strip():
        return 0, {}, [], "No Message Provided", ""

    text = message.lower()
    total_score = 0
    matched_categories = {}
    matched_keywords = []

    for category, info in RULE_CATEGORIES.items():
        hits = [kw for kw in info["keywords"] if _has_word(text, kw)]
        if hits:
            # Base weight + small bonus for multiple keywords in same category
            category_score = info["weight"] + min(len(hits) - 1, 3) * 4
            category_score = min(category_score, info["weight"] + 12)
            total_score += category_score
            matched_categories[category] = hits
            matched_keywords.extend(hits)

    total_score = min(total_score, 100)

    # Determine dominant scam type by category score (weight + multi-hit
    # bonus), not by raw hit count -- one credential-trap hit (weight 35)
    # outweighs two urgency hits (weight 25 + 4 bonus).
    if matched_categories:
        category_scores = {
            cat: RULE_CATEGORIES[cat]["weight"]
            + min(len(hits) - 1, 3) * 4
            for cat, hits in matched_categories.items()
        }
        dominant_cat = max(category_scores, key=lambda k: category_scores[k])
        dominant_scam_type = SCAM_TYPE_MAPPING.get(dominant_cat, "Suspicious Pattern")
    else:
        dominant_scam_type = "No clear scam pattern"

    # Generate Highlighted HTML text
    highlighted_html = generate_highlighted_text(message, matched_keywords)

    return total_score, matched_categories, list(dict.fromkeys(matched_keywords)), dominant_scam_type, highlighted_html


def generate_highlighted_text(original_text: str, matched_keywords: list):
    """
    Highlights matched scam keywords in red/orange span tags.
    """
    if not matched_keywords:
        return html.escape(original_text)

    # Sort keywords by length descending to match longer phrases first.
    # Word-boundary lookarounds mirror _has_word(): without them "otp"
    # would be highlighted inside "hotpot". All current keywords start
    # and end with an alphanumeric character, so the lookarounds are safe.
    sorted_keywords = sorted(matched_keywords, key=len, reverse=True)
    pattern = re.compile(
        r'(?<![a-z0-9])(' + '|'.join(map(re.escape, sorted_keywords)) + r')(?![a-z0-9])',
        re.IGNORECASE,
    )

    parts = []
    last_idx = 0

    for match in pattern.finditer(original_text):
        start, end = match.span()
        parts.append(html.escape(original_text[last_idx:start]))
        matched_str = html.escape(match.group(0))
        parts.append(f'<span style="background-color: #ffebee; color: #c62828; font-weight: bold; padding: 2px 6px; border-radius: 4px; border: 1px solid #ef9a9a;">{matched_str}</span>')
        last_idx = end

    parts.append(html.escape(original_text[last_idx:]))
    return "".join(parts)
