# backend/src/database/collections.py
# MongoDB collection names and document templates
# Member: Tashi
#
# MongoDB is schema-less — documents are Python dicts (like JSON)
# No need to create tables — just insert a dict and MongoDB stores it

from datetime import datetime
from bson import ObjectId

# Collection names (like table names in SQL)
USERS      = 'users'       # stores all user accounts
ANALYSES   = 'analyses'    # stores all email analysis results
QUARANTINE = 'quarantine'  # stores RED emails flagged for review
LOGIN_LOGS = 'login_logs'  # stores every login attempt


def new_user(username, email, password_hash, role='analyst', status='pending'):
    """
    Template for a new user document.
    - First user: role=admin, status=active (set in routes.py)
    - All other users: role=analyst, status=pending (wait for approval)
    """
    return {
        'username':      username,
        'email':         email,
        'password_hash': password_hash,  # bcrypt hashed — never plain text
        'role':          role,           # 'admin' or 'analyst'
        'status':        status,         # 'active', 'pending', or 'suspended'
        'twofa_secret':  None,           # set when user enables 2FA
        'twofa_enabled': False,          # True after user confirms 2FA setup
        'created_at':    datetime.utcnow(),
    }


def new_analysis(user_id, subject, sender, body,
                 risk_level, risk_score, reasons,
                 url_count, sus_url_count, attach_count,
                 ai_explanation=None):
    """Template for a new email analysis result document."""
    return {
        'user_id':              ObjectId(user_id),  # links to the user who ran the analysis
        'email_subject':        subject,
        'email_sender':         sender,
        'email_body':           body[:2000] if body else '',  # store first 2000 chars only
        'risk_level':           risk_level,           # RED, YELLOW, or GREEN
        'risk_score':           risk_score,           # 0 to 100
        'reasons':              reasons,              # list of detection findings
        'ai_explanation':       ai_explanation,       # plain-English AI summary
        'url_count':            url_count,            # total URLs found
        'suspicious_url_count': sus_url_count,        # URLs flagged as suspicious
        'attachment_count':     attach_count,         # number of attachments
        'is_quarantined':       False,                # True if auto-quarantined (RED emails)
        'analysed_at':          datetime.utcnow(),
    }


def new_quarantine(analysis_id, raw_content):
    """Template for a quarantined email record."""
    return {
        'analysis_id':    ObjectId(analysis_id),  # links to the analysis record
        'raw_content':    raw_content,             # full raw email text stored safely
        'quarantined_at': datetime.utcnow(),
        'released_by':    None,                    # set to admin user id when released
        'released_at':    None,                    # set to timestamp when released
    }


def new_login_log(username, ip, success):
    """Template for a login attempt log entry."""
    return {
        'username':  username,
        'ip':        ip,         # IP address of the login attempt
        'success':   success,    # True = logged in, False = failed
        'timestamp': datetime.utcnow(),
    }
