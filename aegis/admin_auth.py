"""Server-side administrator sessions and persistent login throttling."""
import hashlib, hmac, os, secrets, sqlite3, time
from contextlib import contextmanager
from pathlib import Path
from passlib.hash import argon2
import pyotp

SESSION_TTL = 1800
WINDOW = 900
MAX_FAILURES = 5

def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()

class AdminAuth:
    def __init__(self, state_dir=None):
        self.state_dir = Path(state_dir or os.getenv('AEGIS_STATE_DIR', '/var/lib/aegis-skyshield'))
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db = self.state_dir / 'admin_sessions.sqlite3'
        self._init_db()

    def _connect(self):
        db = sqlite3.connect(self.db, timeout=5)
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('PRAGMA busy_timeout=5000')
        return db

    @contextmanager
    def _session_db(self):
        db = self._connect()
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _init_db(self):
        with self._session_db() as db:
            db.execute('CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, csrf_hash TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)')
            db.execute('CREATE TABLE IF NOT EXISTS login_attempts (identity TEXT PRIMARY KEY, failures INTEGER NOT NULL, window_start INTEGER NOT NULL, blocked_until INTEGER NOT NULL DEFAULT 0)')
        os.chmod(self.db, 0o600)

    def _identity(self, username, remote):
        return _digest((username[:128] + '|' + remote[:128]).lower())

    def login(self, username, password, totp_code, remote='unknown', now=None):
        now = int(time.time() if now is None else now)
        identity = self._identity(str(username), str(remote))
        configured_user = os.getenv('AEGIS_ADMIN_USERNAME', '')
        password_hash = os.getenv('AEGIS_ADMIN_PASSWORD_HASH', '')
        totp_secret = os.getenv('AEGIS_ADMIN_TOTP_SECRET', '')
        with self._session_db() as db:
            row = db.execute('SELECT failures, window_start, blocked_until FROM login_attempts WHERE identity=?', (identity,)).fetchone()
            if row and row[2] > now:
                return None
            failures, window_start = (row[0], row[1]) if row else (0, now)
            if now - window_start > WINDOW:
                failures, window_start = 0, now
            valid_user = bool(configured_user) and hmac.compare_digest(str(username), configured_user)
            try:
                valid_password = bool(password_hash) and argon2.verify(str(password), password_hash)
            except Exception:
                valid_password = False
            try:
                valid_totp = bool(totp_secret) and pyotp.TOTP(totp_secret).verify(str(totp_code), valid_window=1)
            except Exception:
                valid_totp = False
            if not (valid_user and valid_password and valid_totp):
                failures += 1
                blocked = now + WINDOW if failures >= MAX_FAILURES else 0
                db.execute('INSERT OR REPLACE INTO login_attempts(identity,failures,window_start,blocked_until) VALUES(?,?,?,?)', (identity, failures, window_start, blocked))
                return None
            db.execute('DELETE FROM login_attempts WHERE identity=?', (identity,))
            token, csrf = secrets.token_urlsafe(48), secrets.token_urlsafe(32)
            db.execute('INSERT INTO sessions(token_hash,csrf_hash,created,expires,revoked) VALUES(?,?,?,?,0)', (_digest(token), _digest(csrf), now, now + SESSION_TTL))
            db.execute('DELETE FROM sessions WHERE expires < ? OR revoked=1', (now,))
            return {'token': token, 'csrf': csrf, 'expires_at': now + SESSION_TTL}

    def authenticate(self, token, csrf=None, require_csrf=False, now=None):
        if not token:
            return False
        now = int(time.time() if now is None else now)
        with self._session_db() as db:
            row = db.execute('SELECT csrf_hash,expires,revoked FROM sessions WHERE token_hash=?', (_digest(token),)).fetchone()
            if not row or row[2] or row[1] < now:
                return False
            if require_csrf and (not csrf or not hmac.compare_digest(row[0], _digest(csrf))):
                return False
            return True

    def revoke(self, token):
        if not token:
            return False
        with self._session_db() as db:
            cur = db.execute('UPDATE sessions SET revoked=1 WHERE token_hash=? AND revoked=0', (_digest(token),))
            return cur.rowcount == 1