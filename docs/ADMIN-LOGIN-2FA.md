# Administrator login and TOTP 2FA

AEGIS SKYSHIELD™ now includes a single-administrator login flow with Argon2 password verification, mandatory TOTP, persistent server-side sessions, HttpOnly cookies, CSRF checks on cookie-authenticated POST routes, and persistent login throttling.

## Initial setup

The installer offers administrator setup after installing the services. To run it later:

    sudo /usr/local/bin/aegis admin-bootstrap

Choose a username and a unique password of at least 12 characters. Add the displayed provisioning URI to an authenticator app and enter the current six-digit code to confirm setup. The password is stored as an Argon2 hash. The TOTP secret and hash are written to `/var/lib/aegis-skyshield/.env`; that file must remain `root:aegis` and mode `0640`.

After setup, restart the API:

    sudo systemctl restart aegis-api

Use the dashboard over HTTPS. `AEGIS_COOKIE_SECURE` defaults to `true`; do not disable it on a public deployment.

## Session behavior

- Login requires username, password, and a valid TOTP code.
- Session token is delivered as a Secure (unless explicitly disabled for local development), HttpOnly, SameSite=Strict cookie.
- Session lifetime is 30 minutes.
- Cookie-authenticated POST routes require the CSRF token returned by login in `X-Aegis-CSRF`.
- Five failed login attempts for a username/IP identity trigger a 15-minute block.
- Logout revokes the server-side session.
- Session database: `/var/lib/aegis-skyshield/admin_sessions.sqlite3`, mode 0600.

## API

- `POST /api/auth/login` — JSON `{ "username": "...", "password": "...", "totp_code": "123456" }`.
- `GET /api/auth/me` — checks the current session.
- `POST /api/auth/logout` — requires `X-Aegis-CSRF`.

Existing admin API token authentication remains for compatibility and automation. Keep the API on localhost behind a trusted HTTPS reverse proxy or private VPN. Do not expose port 8787 directly.

## Important remaining work

This is a single-admin baseline, not a complete enterprise identity system. Multiple admin roles, recovery codes, password reset/rotation tooling, session-management UI, independent security review, and dashboard account recovery remain outstanding. Protect the authenticator device and keep encrypted offline backups of the protected environment file. If the TOTP device is lost, do not delete session or credential files blindly; use a planned recovery procedure.

**AEGIS SKYSHIELD™ — MADE BY SKYKING™**