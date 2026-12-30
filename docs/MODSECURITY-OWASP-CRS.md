# AEGIS SKYSHIELD™ — ModSecurity + OWASP CRS edge WAF

**MADE BY SKYKING™**

This adds full request inspection at an Nginx HTTP/HTTPS edge when the ModSecurity v3 Nginx connector and OWASP Core Rule Set (CRS) are installed. It is separate from AEGIS's small built-in URL-metadata screening. It does not protect Minecraft, SSH, Wings, UDP services, or traffic already saturating the provider uplink.

## Files in this repository

- `deploy/nginx/modsecurity-aegis.conf` — include inside the relevant HTTPS `server { }` block.
- `deploy/modsecurity/aegis-main.conf` — baseline ModSecurity policy and CRS include paths.

The config starts in **DetectionOnly**. This records rule matches without denying requests. It is not enforcement mode.

## Deployment checklist

1. Back up the active Nginx vhost and ModSecurity configuration.
2. Install a trusted, distribution-supported ModSecurity v3 Nginx connector and a compatible OWASP CRS release. Package names and paths vary by OS and Nginx build; do not blindly install a module built for a different Nginx ABI.
3. Confirm the module is loaded by Nginx and that the CRS setup and rule files exist at the paths referenced by `deploy/modsecurity/aegis-main.conf`. Adjust the include paths to match the installed package.
4. Create the audit log and cache directories with ownership/permissions appropriate to the Nginx worker account. Keep logs outside public web roots and restrict access; audit logs can contain sensitive request metadata.
5. Copy the main policy to `/etc/nginx/modsec/aegis-main.conf` and include `deploy/nginx/modsecurity-aegis.conf` inside only the intended HTTPS server block.
6. Validate configuration using `sudo nginx -t`. If validation fails, do not reload. Restore the backup if needed.
7. Reload Nginx only after a successful syntax test: `sudo systemctl reload nginx`.
8. Review ModSecurity audit events and CRS false positives against normal application traffic. Add narrow, documented exclusions for known application behavior; do not disable broad rule groups to silence alerts.
9. Test login, checkout, uploads, APIs, game-panel routes, webhooks and other application flows before considering blocking mode.

## Blocking-mode gate

Do not change `SecRuleEngine DetectionOnly` to `On` until the owner has reviewed representative traffic, tuned false positives, confirmed log rotation and disk capacity, verified an out-of-band recovery path, and tested rollback. A WAF can block legitimate users when rules are poorly tuned.

## Operational cautions

- Keep Nginx rate limits and trusted real-IP configuration correct when behind a CDN or load balancer. Never trust arbitrary client-supplied forwarding headers.
- Protect audit logs: they may contain URLs, headers, and fragments of request bodies depending on rule/log settings. Restrict permissions and configure rotation/retention.
- Keep CRS and the connector updated through trusted package/release channels.
- ModSecurity is one HTTP defense layer, not upstream DDoS scrubbing. A volumetric attack that saturates the VPS/provider link must be handled upstream by the hosting provider or an edge scrubbing service.
- AEGIS does not automatically install this module, modify a live Nginx configuration, or switch the WAF to blocking mode.

**Status:** deployment integration files and guidance added; live Nginx/module/CRS installation and traffic validation are still required.

© 2026 SKYKING™ · ALL RIGHTS RESERVED
