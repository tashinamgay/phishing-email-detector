# backend/src/pattern_engine/risk_scorer.py
# Calculates RED / YELLOW / GREEN risk score from analysis results
# Member: Masaba
#
# HOW SCORING WORKS:
# Each suspicious finding adds points to the score (0-100)
# Score >= 70 → RED   (likely phishing)
# Score 40-69 → YELLOW (suspicious)
# Score < 40  → GREEN  (probably safe)
#
# SCORING WEIGHTS:
# Spoofed header        → +30 (very strong indicator)
# Dangerous attachment  → +25 HIGH / +10 MEDIUM
# Suspicious URL        → +10 each (max 30 total)
# Urgency keywords      → +8 each  (max 24 total)
# Financial keywords    → +5 each  (max 15 total)
# Credential keywords   → +8 each  (max 16 total)
# Job scam keywords     → +10 each (max 30 total)
# Regex patterns        → +5 each  (max 10 total)

import re
from src.pattern_engine.keywords import ALL_CATEGORIES


def score_email(analysis):
    """
    Calculate risk score from the email analysis dict (from Giovanni's module).
    Returns dict: {'risk_level': 'RED'/'YELLOW'/'GREEN', 'risk_score': 0-100, 'reasons': [...]}
    """
    score   = 0   # running total score
    reasons = []  # list of all findings for display
    body    = (analysis.get('body_text') or '').lower()  # email body in lowercase

    # ── 1. Header Spoofing ────────────────────────────────
    # Very strong phishing signal — adds 30 points per finding
    for finding in analysis.get('header_findings', []):
        score += 30
        reasons.append(f'[HEADER] {finding}')

    # ── 2. Dangerous Attachments ─────────────────────────
    for af in analysis.get('attachment_findings', []):
        score += 25 if af['severity'] == 'HIGH' else 10
        reasons.append(f'[ATTACHMENT] {af["filename"]}: {af["reason"]}')

    # ── 3. Suspicious URLs ────────────────────────────────
    # Cap at 30 points total to prevent URL spam from dominating score
    sus_urls = analysis.get('suspicious_urls', [])
    score += min(len(sus_urls) * 10, 30)
    for u in sus_urls:
        for r in u['reasons']:
            reasons.append(f'[URL] {u["url"][:70]}: {r}')

    # ── 4. Keyword Matching ───────────────────────────────
    # Check email body for phishing keywords across all categories
    caps    = {'urgency': 24, 'financial': 15, 'credentials': 16, 'job_scam': 30}
    weights = {'urgency':  8, 'financial':  5, 'credentials':  8, 'job_scam': 10}

    for category, keywords in ALL_CATEGORIES.items():
        category_score = 0
        cap    = caps.get(category, 20)
        weight = weights.get(category, 5)
        for kw in keywords:
            if kw in body and category_score < cap:
                category_score += weight
                reasons.append(f'[KEYWORD:{category.upper()}] "{kw}" found in email body')
        score += min(category_score, cap)

    # ── 5. Regex Pattern Matching ─────────────────────────
    # Detect specific patterns that regex finds better than keywords

    # Credit card number pattern (13-16 digits with optional spaces/dashes)
    if re.search(r'\b(?:\d[ -]?){13,16}\b', body):
        score += 5
        reasons.append('[PATTERN] Possible credit card number detected in body')

    # Suspicious login/verify links in body text
    if re.search(r'https?://[^\s]*(?:login|verify|confirm|secure|update)[^\s]*', body, re.I):
        score += 5
        reasons.append('[PATTERN] Suspicious verify/login link detected in body')

    # ── Final Score Calculation ───────────────────────────
    score = min(score, 100)  # cap at 100

    # Determine risk level based on thresholds
    if score >= 70:
        level = 'RED'     # high risk — likely phishing
    elif score >= 40:
        level = 'YELLOW'  # suspicious — needs review
    else:
        level = 'GREEN'   # probably safe

    return {'risk_level': level, 'risk_score': score, 'reasons': reasons}
