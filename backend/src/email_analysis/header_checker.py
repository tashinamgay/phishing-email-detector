# backend/src/email_analysis/header_checker.py
# Detects email header spoofing and sender impersonation
# Member: Giovanni
#
# Email headers contain metadata about where an email came from.
# Phishing emails often:
# - Show a legitimate From address but use a different Reply-To
# - Display a brand name (e.g. "PayPal") but send from a fake domain
# - Fail SPF authentication (meaning the server isn't authorised to send)

import re

# Brands commonly spoofed in display names
BRANDS = ['paypal','apple','microsoft','amazon','google',
          'bank','irs','netflix','nab','anz','westpac']


def check_headers(parsed):
    """
    Analyse email headers for spoofing indicators.
    Takes the parsed email dict from parser.py.
    Returns list of finding strings.
    """
    findings  = []
    from_addr = parsed.get('from', '')      # e.g. "PayPal <evil@hack.xyz>"
    reply_to  = parsed.get('reply_to', '')  # where replies actually go
    headers   = parsed.get('headers', {})

    # Check 1: Reply-To differs from From domain
    # Phisher wants you to think it's from PayPal but replies go to attacker
    if reply_to and _extract_domain(reply_to) != _extract_domain(from_addr):
        findings.append(
            f'Reply-To ({_extract_domain(reply_to)}) differs from '
            f'From domain ({_extract_domain(from_addr)})'
        )

    # Check 2: Display name impersonates a known brand
    # e.g. From: "PayPal Support" <attacker@evil.xyz>
    # Display name says PayPal but email domain is not paypal.com
    display = _extract_display_name(from_addr)
    domain  = _extract_domain(from_addr)
    if display:
        for brand in BRANDS:
            if brand in display.lower() and brand not in domain.lower():
                findings.append(
                    f'Display name "{display}" impersonates {brand} '
                    f'but sends from {domain}'
                )

    # Check 3: SPF authentication failed
    # SPF = Sender Policy Framework — verifies server is allowed to send
    spf = headers.get('Received-SPF', '')
    if spf and 'fail' in spf.lower():
        findings.append('SPF authentication failed — sender cannot be verified')

    # Check 4: Return-Path domain differs from From domain
    # Return-Path is where bounced emails go — should match From
    return_path = headers.get('Return-Path', '')
    if return_path and _extract_domain(return_path) != _extract_domain(from_addr):
        findings.append('Return-Path domain does not match From domain')

    return findings


def _extract_domain(email_str):
    """
    Extract domain from email string.
    e.g. '"PayPal" <support@paypal.evil.xyz>' → 'paypal.evil.xyz'
    """
    match = re.search(r'@([\w.\-]+)', email_str)
    return match.group(1).lower() if match else ''


def _extract_display_name(email_str):
    """
    Extract display name from email string.
    e.g. '"PayPal Support" <evil@hack.com>' → 'PayPal Support'
    """
    match = re.match(r'^"?([^"<]+)"?\s*<', email_str)
    return match.group(1).strip() if match else ''
