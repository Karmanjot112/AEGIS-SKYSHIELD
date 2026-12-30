# AEGIS SKYSHIELD™ — administrator dashboard deployment

**MADE BY SKYKING™**

The dashboard at `dashboard/index.html` is a read-only browser client for the authenticated API. It uses the administrator username and password login flow, then sends the session cookie and CSRF token to the API. It displays host metrics, upstream readiness, registered nodes, and incidents. It does not apply firewall rules or enable provider scrubbing.

## Requirements
- AEGIS API running on `127.0.0.1:8787`.
- Initial administrator created with `sudo /usr/local/bin/aegis admin-bootstrap`.
- Nginx with TLS configured for the intended hostname.
- Dashboard files readable by Nginx.

## Example Nginx locations

Merge these locations into the existing TLS server block. Keep your existing certificates, hostname, logging, and other locations.

```nginx
location = /aegis { return 301 /aegis/; }
location /aegis/ {
    alias /opt/aegis-skyshield/dashboard/;
    index index.html;
    try_files $uri $uri/ =404;
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy no-referrer always;
    add_header X-Frame-Options DENY always;
}
location /api/ {
    proxy_pass http://127.0.0.1:8787;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 15s;
    proxy_send_timeout 15s;
}
```

Keep port 8787 bound to localhost; do not open it in the firewall. Validate with `sudo nginx -t` before reloading Nginx.

Open `https://YOUR-HOSTNAME/aegis/`, then sign in with the administrator username and password. The browser receives a Secure/HttpOnly/SameSite=Strict cookie and keeps the CSRF token in page memory. Sign out to revoke the session.

## Security boundaries
- Cookie-authenticated POST endpoints require the CSRF header.
- Sessions expire after 30 minutes; login throttling is applied after repeated failures. Password-only login is used; TOTP is not enabled.
- Keep `AEGIS_COOKIE_SECURE=true` behind HTTPS.
- The legacy high-entropy admin API header token remains available for compatibility; do not put it in the dashboard or expose it.
- The dashboard remains read-only. No firewall enforcement or provider-routing actions are exposed.
- The API does not trust arbitrary forwarded client IP headers for login throttling.
- This is a single-admin baseline. Multi-user roles, recovery codes, password reset/rotation UI, and independent security review remain outstanding.

© 2026 SKYKING™ · ALL RIGHTS RESERVED