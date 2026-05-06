# backend/src/email_analysis/__init__.py
# Main email analysis entry point — ties all analysis steps together
# Member: Giovanni
#
# ANALYSIS PIPELINE:
# Raw email text → parse → check URLs → check headers → check attachments
# Returns one combined dict that the risk scorer (Masaba) uses to calculate score

from src.email_analysis.parser import parse_email
from src.email_analysis.url_checker import check_urls
from src.email_analysis.header_checker import check_headers
from src.email_analysis.attachment import check_attachments


def analyse_email(raw_text):
    """
    Run full email analysis pipeline on raw email text.

    Steps:
    1. parse_email()      → extract subject, sender, body, URLs, attachments
    2. check_urls()       → find suspicious links
    3. check_headers()    → detect spoofed senders
    4. check_attachments()→ flag dangerous file types

    Returns a dict that Masaba's risk_scorer.py uses to calculate RED/YELLOW/GREEN
    """
    # Step 1: Parse the raw email into structured parts
    parsed = parse_email(raw_text)

    # Step 2-4: Run all security checks
    return {
        'subject':             parsed['subject'],
        'sender':              parsed['from'],
        'reply_to':            parsed['reply_to'],
        'body_text':           parsed['body_text'],
        'all_urls':            parsed['urls'],
        'suspicious_urls':     check_urls(parsed['urls']),           # Giovanni
        'header_findings':     check_headers(parsed),                # Giovanni
        'attachment_findings': check_attachments(parsed['attachments']),  # Giovanni
        'attachments':         parsed['attachments'],
    }
