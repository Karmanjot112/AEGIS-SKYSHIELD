# Administrator password login

AEGIS SKYSHIELD™ uses a single-administrator password login with Argon2 password hashing, persistent server-side sessions, HttpOnly cookies, CSRF checks on cookie-authenticated POST routes, and persistent login throttling. Authenticator-app/TOTP enrollment and verification are not included.

## Initial setup

The installer offers administrator setup after installing the services. To run it later:

    sudo /usr/local/bin/aegis admin-bootstrap

Choose a username and a unique password of at least 12 characters. The password is stored as an Argon2 hash in `/var/lib/aegis-skyshield/.env`; that file must remain `root:aegis` and mode `0640`.

After setup, restart the API:

    sudo systemctl restart aegis-api

Use the dashboard over HTTPS. `AEGIS_COOKIE_SECURE` defaults to `true`; do not disable it on a public deployment.

## Session behavior

- Login requires the administrator username and password.
- Passwords are verified using Argon2.
- Session token is delivered as a Secure (unless explicitly disabled for local development), HttpOnly, SameSite=Strict cookie.
- Session lifetime is 30 minutes.
- Cookie-authenticated POST routes require the CSRF token returned by login in `X-Aegis-CSRF`.
- Five failed login attempts for a username/IP identity trigger a 15-minute block.
- Logout revokes the server-side session.
- Session database: `/var/lib/aegis-skyshield/admin_sessions.sqlite3`, mode 0600.

## API

- `POST /api/auth/login` — JSON `{ "username": "...", "password": "..." }`.
- `GET /api/auth/me` — checks the current session.
- `POST /api/auth/logout` — requires `X-Aegis-CSRF`.

Existing high-entropy admin API token authentication remains for compatibility and automation. Keep the API on localhost behind a trusted HTTPS reverse proxy or private VPN. Do not expose port 8787 directly.

## Security note

Removing TOTP reduces the login factors to a password alone. Use a unique, long password, keep HTTPS enabled, protect the environment file, and retain the login throttling and CSRF protections. This is a single-admin baseline, not a complete enterprise identity system. Multiple admin roles, recovery codes, password reset/rotation tooling, session-management UI, and independent security review remain outstanding.

**AEGIS SKYSHIELD™ — MADE BY SKYKING™**
