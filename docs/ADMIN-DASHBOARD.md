# AEGIS SKYSHIELD™ — authenticated dashboard deployment

**MADE BY SKYKING™**

The dashboard at `dashboard/index.html` is now a read-only browser client for the authenticated API. It displays host CPU, memory, disk, uptime, upstream readiness and registered nodes. It does not apply firewall rules or enable provider scrubbing.

## Requirements

- AEGIS API service running on `127.0.0.1:8787`.
- Nginx with TLS configured for the intended hostname.
- Dashboard files readable by the Nginx worker.
- Admin API token from `/var/lib/aegis-skyshield/.env`.

## Example Nginx locations

Merge these locations into the existing TLS server block. Keep your existing certificates, hostname, logging and other locations.

```nginx
location = /aegis {
    return 301 /aegis/;
}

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

The dashboard calls same-origin `/api/status`, `/api/nodes`, and `/api/upstream/status`. Keep the API bound to localhost; do not open port 8787 in the firewall. The example does not configure trusted client IP forwarding because that depends on whether a CDN/load balancer is in front.

Validate before reload:

```bash
sudo nginx -t
sudo systemctl reload nginx
sudo systemctl status aegis-api
```

Open `https://YOUR-HOSTNAME/aegis/`. Paste the admin token into the password field and select Connect. The page keeps the token only in JavaScript memory for that page session; it is not written to localStorage or cookies. Disconnect clears it. Use a trusted device and HTTPS only.

## Security and feature boundaries

- The dashboard is read-only. No firewall, mitigation or provider-routing actions are exposed.
- API access remains protected by the high-entropy `X-Aegis-Admin` header token.
- This is not a full administrator account/session system and does not provide 2FA, user roles or CSRF/session lifecycle management.
- The dashboard is a same-origin static page. Do not place it behind a public proxy that bypasses the API token check.
- Do not put the token in URLs, browser bookmarks, source files, screenshots, chat messages or shell history.
- Rotate the token by securely editing the protected environment file and restarting `aegis-api`.
- The upstream panel explicitly reports scrubbing as unconfirmed until a provider integration and provider-side verification exist.

© 2026 SKYKING™ · ALL RIGHTS RESERVED
