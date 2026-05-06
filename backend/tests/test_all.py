# backend/tests/test_auth.py — Member 1
import pytest
from app import create_app

@pytest.fixture
def client():
    app = create_app()
    app.config.update(TESTING=True, WTF_CSRF_ENABLED=False,
                      MONGO_URI='mongodb://localhost:27017/phishguard_test')
    with app.test_client() as c:
        yield c

def test_register_page_loads(client):
    r = client.get('/auth/register')
    assert r.status_code == 200

def test_login_page_loads(client):
    r = client.get('/auth/login')
    assert r.status_code == 200


# backend/tests/test_email_analysis.py — Member 2
from src.email_analysis.url_checker import check_urls
from src.email_analysis.attachment import check_attachments
from src.email_analysis.parser import parse_email

def test_suspicious_tld():
    assert len(check_urls(['http://fakebank.xyz/login'])) > 0

def test_url_shortener():
    assert len(check_urls(['https://bit.ly/abc123'])) > 0

def test_safe_url():
    assert len(check_urls(['https://www.google.com'])) == 0

def test_dangerous_exe():
    r = check_attachments(['virus.exe'])
    assert r[0]['severity'] == 'HIGH'

def test_double_extension():
    r = check_attachments(['invoice.pdf.exe'])
    assert len(r) > 0

def test_safe_pdf():
    assert len(check_attachments(['report.pdf'])) == 0

def test_parse_headers():
    raw = 'Subject: Test Email\nFrom: a@b.com\n\nBody text'
    p   = parse_email(raw)
    assert p['subject'] == 'Test Email'
    assert 'a@b.com' in p['from']


# backend/tests/test_pattern_engine.py — Member 3
from src.pattern_engine.risk_scorer import score_email

def test_red_result():
    r = score_email({
        'body_text': 'urgent verify now bank account wire transfer suspended',
        'header_findings': ['SPF failed — sender not verified'],
        'suspicious_urls': [{'url': 'http://evil.xyz', 'reasons': ['Bad TLD']}],
        'attachment_findings': [{'filename':'virus.exe','severity':'HIGH','reason':'Executable'}],
    })
    assert r['risk_level'] == 'RED'
    assert r['risk_score'] >= 70

def test_green_result():
    r = score_email({
        'body_text': 'Hi team, the meeting is at 3pm today.',
        'header_findings': [], 'suspicious_urls': [], 'attachment_findings': [],
    })
    assert r['risk_level'] == 'GREEN'

def test_reasons_populated():
    r = score_email({
        'body_text': 'click here immediately account suspended urgent',
        'header_findings': ['Reply-To mismatch'],
        'suspicious_urls': [], 'attachment_findings': [],
    })
    assert len(r['reasons']) > 0
