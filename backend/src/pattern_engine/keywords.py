# backend/src/pattern_engine/keywords.py
# Phishing keyword lists for pattern matching
# Member: Masaba
#
# These keywords are commonly found in phishing emails.
# The risk_scorer.py searches for these in the email body
# and adds points to the risk score for each match.

# Words that create urgency — phishers pressure victims to act quickly
# without thinking to avoid detection
URGENCY_KEYWORDS = [
    'urgent', 'immediate action', 'act now', 'account suspended',
    'account will be closed', 'verify now', 'limited time',
    'expires soon', 'last chance', 'final notice', 'within 24 hours',
    'within 48 hours', 'unauthorized access', 'click here immediately',
    'your account has been compromised', 'failure to respond',
    'no interview required', 'act immediately', 'respond now',
    'time sensitive',
]

# Financial terms used to lure victims into revealing banking details
# or sending money to attackers
FINANCIAL_KEYWORDS = [
    'bank account', 'credit card', 'wire transfer', 'payment required',
    'invoice attached', 'tax refund', 'claim your prize', 'you have won',
    'lottery', 'unclaimed funds', 'bitcoin', 'cryptocurrency',
    'gift card', 'western union', 'money transfer', 'billing information',
    'salary processing', 'salary of', 'per month', 'send your bank',
    'bank details', 'account details', 'processing fee', 'send money',
]

# Words requesting personal/login credentials
# Legitimate companies never ask for passwords via email
CREDENTIAL_KEYWORDS = [
    'enter your password', 'confirm your password', 'reset your password',
    'verify your identity', 'confirm your account', 'update your information',
    'social security', 'security question', 'pin number', 'otp',
    'one time password', 'mother maiden name', 'passport copy',
    'send your passport', 'passport details', 'id copy',
    'driving licence', 'personal details', 'date of birth',
]

# Job scam keywords — fake job offers are a common phishing vector
# that trick victims into sending personal documents
JOB_SCAM_KEYWORDS = [
    'job offer', 'job position', 'work from home', 'earn from home',
    'no interview', 'no experience', 'guaranteed salary', 'weekly payment',
    'part time job', 'online job', 'home based job', 'immediate hiring',
    'we are pleased to offer', 'job opportunity', 'employment offer',
    'kindly send', 'please send your', 'send your details',
]

# All categories combined — risk_scorer.py iterates over this dict
ALL_CATEGORIES = {
    'urgency':     URGENCY_KEYWORDS,
    'financial':   FINANCIAL_KEYWORDS,
    'credentials': CREDENTIAL_KEYWORDS,
    'job_scam':    JOB_SCAM_KEYWORDS,
}
