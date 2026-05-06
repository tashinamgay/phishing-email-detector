# backend/src/email_analysis/url_checker.py
# Checks URLs found in emails for suspicious patterns
# Member: Giovanni
#
# Phishing emails commonly use:
# - Suspicious domain extensions (.xyz, .tk, .ru etc.)
# - URL shorteners (bit.ly) to hide the real destination
# - Raw IP addresses instead of domain names
# - Brand names in fake domains (e.g. paypal.evil.xyz)

from urllib.parse import urlparse
import re

# Domain extensions commonly used in phishing — legitimate companies rarely use these
SUSPICIOUS_TLDS = ['.xyz','.tk','.ml','.ga','.cf','.ru','.pw',
                   '.top','.click','.gq','.loan','.work']

# URL shortener services — hide the real destination URL
URL_SHORTENERS = ['bit.ly','tinyurl.com','goo.gl','t.co',
                  'ow.ly','shorte.st','adf.ly','is.gd']

# Brands commonly impersonated in phishing emails
IMPERSONATED = ['paypal','apple','microsoft','google','amazon',
                'netflix','facebook','irs','bank','nab','anz','westpac']


def check_urls(urls):
    """
    Check a list of URLs for phishing indicators.
    Returns list of dicts: [{'url': ..., 'reasons': [...]}, ...]
    Only returns URLs that have at least one suspicious indicator.
    """
    suspicious = []
    for url in urls:
        reasons = []
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()  # e.g. 'paypal.evil.xyz'

            # Check 1: Suspicious top-level domain
            for tld in SUSPICIOUS_TLDS:
                if domain.endswith(tld):
                    reasons.append(f'Suspicious TLD: {tld}')

            # Check 2: URL shortener hides real destination
            for shortener in URL_SHORTENERS:
                if shortener in domain:
                    reasons.append(f'URL shortener detected: {shortener}')

            # Check 3: Raw IP address instead of domain name
            # e.g. http://192.168.1.1/login — legitimate sites use domain names
            if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', domain.split(':')[0]):
                reasons.append('IP address used instead of domain name')

            # Check 4: Brand name in domain but not official site
            # e.g. paypal.secure-login.xyz contains 'paypal' but is not paypal.com
            for brand in IMPERSONATED:
                if brand in domain and not domain.endswith(f'{brand}.com'):
                    reasons.append(f'Possible brand impersonation: {brand}')

            # Check 5: Too many subdomains = suspicious
            # e.g. paypal.verify.login.evil.com has 4 dots
            if domain.count('.') > 3:
                reasons.append('Excessive subdomains — possible spoofed domain')

            # Check 6: Plain HTTP (not encrypted HTTPS)
            if parsed.scheme == 'http':
                reasons.append('Insecure HTTP link (not HTTPS)')

        except Exception:
            reasons.append('Malformed URL detected')

        # Only add to results if at least one suspicious indicator found
        if reasons:
            suspicious.append({'url': url, 'reasons': reasons})

    return suspicious
