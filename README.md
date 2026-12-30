# AEGIS SKYSHIELD™
**Advanced Server Defense System**  
**MADE BY SKYKING™**

AEGIS SKYSHIELD™ is a defensive DDoS and server-protection foundation for Ubuntu/Debian. It focuses on continuous network/host anomaly monitoring, traffic detection, administrator security, authenticated Master–Slave nodes, WAF integration, upstream-provider readiness, and Discord alerts.

## Install

**One-line installer (Ubuntu/Debian):**

```bash
curl -fsSL https://raw.githubusercontent.com/Karmanjot112/AEGIS-SKYSHIELD/main/install.sh | sudo bash
```

This downloads and runs the repository installer. It still asks for confirmation and administrator setup; it does not silently open ports or change firewall rules. For maximum trust, inspect [install.sh](install.sh) before running it.

**Manual install:**

```bash
git clone https://github.com/Karmanjot112/AEGIS-SKYSHIELD.git
cd AEGIS-SKYSHIELD
sudo bash install.sh
```

Review the installer first, then:
    git clone https://github.com/Karmanjot112/AEGIS-SKYSHIELD.git
    cd AEGIS-SKYSHIELD
    sudo bash install.sh

The installer creates an unprivileged `aegis` account, protected state, and systemd monitor/API services. It offers interactive administrator setup with an authenticator app. To run the setup later:
    sudo /usr/local/bin/aegis admin-bootstrap

API binds to `127.0.0.1:8787`. No public port is opened and no firewall rules are changed. Put the dashboard behind a trusted HTTPS reverse proxy; never expose the API directly.

## Administrator dashboard
Open the configured HTTPS dashboard and sign in with the administrator username, password, and TOTP code. Sessions are server-side, expire after 30 minutes, use HttpOnly cookies, and require CSRF tokens for cookie-authenticated POST requests. Login attempts are throttled. See [Admin login and 2FA](docs/ADMIN-LOGIN-2FA.md) and [Dashboard deployment](docs/ADMIN-DASHBOARD.md).

## Operations
    sudo systemctl status aegis-monitor aegis-api
    sudo journalctl -u aegis-monitor -f
    sudo journalctl -u aegis-api -f
    curl http://127.0.0.1:8787/health

## Master/Slave per-node enrollment
The Master API supports authenticated per-node credential enrollment and revocation. See [Per-node enrollment and revocation](docs/PER-NODE-ENROLLMENT.md). Enroll each node using `POST /api/nodes/enroll`; store its one-time secret in the Slave's protected `.env` as `AEGIS_NODE_SHARED_TOKEN` and set `AEGIS_NODE_ID`. The variable name is retained for compatibility, but the secret is unique per enrolled node. Enrolled role mismatches are rejected.

The Slave client requires verified HTTPS. Optional client-certificate TLS transport is documented in [Master/Slave mTLS setup](docs/MASTER-SLAVE-MTLS.md). HMAC does not encrypt traffic, and the API does not yet bind client certificate identities to node IDs or support multi-process-safe nonce storage.

## Protection scope
The API includes host-side Layer 3/4 anomaly signals, conservative Layer 7 URL-metadata screening, an upstream-provider readiness endpoint, and a validated nftables mitigation-plan generator that does not execute commands. The upstream status endpoint reports provider selection and integration blockers without falsely claiming scrubbing. See [Upstream provider integration](docs/UPSTREAM-PROVIDER-INTEGRATION.md). It also provides DDoS/traffic-specific incident records, basic CPU and memory telemetry for host-exhaustion context, and Discord alert support. The read-only Cloudflare integration discovers zones and reports proxied versus DNS-only web DNS records; it does not change DNS, reroute traffic, or confirm live attack mitigation. See [Cloudflare upstream integration](docs/UPSTREAM-PROVIDER-INTEGRATION.md).

The starter WAF does not inspect request bodies or replace OWASP CRS. ModSecurity v3/OWASP CRS templates require separate compatible installation and validation. HTTP WAF controls do not protect Minecraft or arbitrary TCP/UDP protocols.

## Local smoke test
    python -m aegis.loadtest --requests 100 --concurrency 5

This bounded tool only tests local `/health`; it is not a DDoS benchmark.

## Production readiness
**NOT PRODUCTION READY.** Real upstream scrubbing is not connected; firewall enforcement and timed rollback are not implemented; the WAF is not a fully deployed and validated edge system; provider-specific integration, authorized load testing, clean-host installation, backup/restore, and recovery validation remain outstanding. The admin login is a single-admin baseline, not enterprise identity management. Read the [production deployment checklist](docs/PRODUCTION-DEPLOYMENT-CHECKLIST.md) and [implementation status](docs/IMPLEMENTATION-STATUS.md).

Never commit credentials, tokens, license keys, or private keys.

© 2026 SKYKING™ · ALL RIGHTS RESERVED
