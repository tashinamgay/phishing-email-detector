# backend/src/email_analysis/parser.py
# Parses raw .eml email files into structured Python dict
# Member: Giovanni
#
# Python's built-in 'email' library handles the complex .eml format
# BeautifulSoup extracts links from HTML email bodies

import email   # Python built-in email parser
import re      # regular expressions for URL extraction
from email import policy
from bs4 import BeautifulSoup  # HTML parser for finding links in HTML emails


def parse_email(raw_text):
    """
    Parse raw email text into a structured dictionary.
    Handles both plain text and HTML emails (multi-part).
    """
    # Parse using Python's email library with modern policy
    msg = email.message_from_string(raw_text, policy=policy.default)

    # Extract all standard email headers
    result = {
        'subject':   msg.get('Subject', ''),
        'from':      msg.get('From', ''),       # sender display name + email
        'reply_to':  msg.get('Reply-To', ''),   # where replies actually go
        'to':        msg.get('To', ''),
        'date':      msg.get('Date', ''),
        'headers':   dict(msg.items()),          # all headers as dict for analysis
        'body_text': '',    # plain text content
        'body_html': '',    # HTML content
        'urls':      [],    # all URLs found in email
        'attachments': [],  # list of attachment filenames
    }

    # Walk through all email parts (emails can have multiple sections)
    for part in msg.walk():
        ctype = part.get_content_type()        # e.g. 'text/plain', 'text/html'
        disp  = str(part.get('Content-Disposition', ''))  # 'attachment' or 'inline'

        if ctype == 'text/plain' and 'attachment' not in disp:
            # Plain text body
            result['body_text'] += part.get_content()

        elif ctype == 'text/html' and 'attachment' not in disp:
            # HTML body — extract it and pull out all links
            html = part.get_content()
            result['body_html'] = html
            result['urls'] += _extract_urls_from_html(html)

        elif 'attachment' in disp:
            # File attachment — save the filename for safety checking
            fn = part.get_filename()
            if fn:
                result['attachments'].append(fn)

    # Also extract any URLs from plain text body
    result['urls'] += _extract_urls_from_text(result['body_text'])

    # Remove duplicate URLs
    result['urls'] = list(set(result['urls']))
    return result


def _extract_urls_from_html(html):
    """Extract all href links from HTML email body using BeautifulSoup."""
    urls = []
    try:
        soup = BeautifulSoup(html, 'html.parser')
        for a in soup.find_all('a', href=True):  # find all <a href="..."> tags
            if a['href'].startswith('http'):
                urls.append(a['href'].strip())
    except Exception:
        pass  # silently skip if HTML is malformed
    return urls


def _extract_urls_from_text(text):
    """Extract URLs from plain text using regex pattern matching."""
    # Matches http:// or https:// followed by non-whitespace characters
    return re.findall(r'https?://[^\s<>"\'()]+', text)
