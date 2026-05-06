# backend/src/auth/twofa.py
# Two-Factor Authentication (2FA) using Time-based One-Time Passwords (TOTP)
# Member: Tashi
#
# HOW 2FA WORKS:
# 1. Generate a random secret key for the user
# 2. Show QR code → user scans with Google Authenticator app
# 3. App generates a new 6-digit code every 30 seconds
# 4. On login, user enters the current 6-digit code
# 5. Server verifies the code matches the expected TOTP value

import pyotp    # generates TOTP secrets and verifies tokens
import qrcode   # generates QR code images
import io       # in-memory file handling
import base64   # encode image as text for HTML embedding


def generate_secret():
    """Generate a random 32-character base32 secret key for a user."""
    return pyotp.random_base32()


def generate_qr_code(secret, username):
    """
    Generate a QR code image as base64 string.
    The user scans this with Google Authenticator.
    Returns base64 string that can be embedded directly in HTML img tag.
    """
    # Build the TOTP URI (standard format for authenticator apps)
    uri = pyotp.TOTP(secret).provisioning_uri(
        name=username,
        issuer_name='PhishGuard'  # app name shown in authenticator
    )
    # Create QR code image
    img = qrcode.make(uri)

    # Convert image to base64 so it can be shown in browser without saving to disk
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    buf.seek(0)
    return base64.b64encode(buf.read()).decode('utf-8')


def verify_token(secret, token):
    """
    Verify the 6-digit code entered by the user.
    PyOTP checks if the token matches the current 30-second window.
    Returns True if valid, False if wrong or expired.
    """
    return pyotp.TOTP(secret).verify(str(token).strip())
