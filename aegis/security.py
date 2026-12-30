import os, secrets, hashlib, hmac, base64
from pathlib import Path
import pyotp
from passlib.hash import argon2

STATE = Path(os.getenv('AEGIS_STATE_DIR', '/var/lib/aegis-skyshield'))

def hash_password(password: str) -> str:
    if len(password) < 12: raise ValueError('Password must be at least 12 characters')
    return argon2.hash(password)

def verify_password(password: str, encoded: str) -> bool:
    try: return argon2.verify(password, encoded)
    except Exception: return False

def create_totp_secret() -> str:
    return pyotp.random_base32()

def verify_totp(secret: str, code: str) -> bool:
    return pyotp.TOTP(secret).verify(code, valid_window=1)

def new_enrollment_token() -> str:
    return secrets.token_urlsafe(32)

def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
