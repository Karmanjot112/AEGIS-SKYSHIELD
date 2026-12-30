# AEGIS SKYSHIELD™
**Advanced Server Defense System**  
**MADE BY SKYKING™**

AEGIS SKYSHIELD™ is a defensive host-monitoring and security-integration project for Ubuntu/Debian. It includes continuous passive monitoring, a localhost-only authenticated API, signed Master/Slave heartbeats, per-node credential enrollment/revocation, audit utilities, and Ghost Files™ integrity monitoring.

## Install
Review the installer first, then:
    git clone https://github.com/Karmanjot112/AEGIS-SKYSHIELD.git
    cd AEGIS-SKYSHIELD
    sudo bash install.sh

The installer creates an unprivileged `aegis` account, a protected environment file, and two systemd services:
- `aegis-monitor` — continuous passive host monitoring.
- `aegis-api` — authenticated API bound to `127.0.0.1:8787` only.

No public port is opened and no firewall rules are changed. The dashboard is read-only and uses the current API-token mechanism; it is not a completed administrator account/session console. Do not expose the API directly to the internet.

## Operations
    sudo systemctl status aegis-monitor aegis-api
    sudo journalctl -u aegis-monitor -f
    sudo journalctl -u aegis-api -f
    curl http://127.0.0.1:8787/health

Configure optional Discord and Cloudflare credentials in `/var/lib/aegis-skyshield/.env`. Keep that file private and restart the relevant service after changes.

## Master/Slave per-node enrollment

The Master API supports authenticated per-node credential enrollment and revocation. See [Per-node enrollment and revocation](docs/PER-NODE-ENROLLMENT.md). Enroll each node on the Master using `POST /api/nodes/enroll`, then place the returned one-time secret in that Slave's protected `.env` as `AEGIS_NODE_SHARED_TOKEN` and set `AEGIS_NODE_ID`. The environment variable name is retained for compatibility; the secret itself is unique to that node after enrollment.

The Slave client requires a verified HTTPS Master endpoint:
    AEGIS_NODE_ROLE=slave
    AEGIS_NODE_ID=slave-01
    AEGIS_MASTER_URL=https://master.example.com
    AEGIS_NODE_SHARED_TOKEN=<unique-secret-issued-for-this-node>

Enable the installed unit after configuration:
    sudo systemctl enable --now aegis-slave
    sudo systemctl status aegis-slave
    sudo journalctl -u aegis-slave -f

The Slave client also supports optional mTLS transport; see [Master/Slave mTLS setup](docs/MASTER-SLAVE-MTLS.md). Per-node HMAC authentication does not encrypt traffic. The API does not yet bind client certificate identities to node IDs, enforce role binding, or provide multi-process-safe nonce storage.

## Ghost Files™
Ghost Files™ hashes configured files and supports baseline comparison:
    sudo -u aegis /usr/local/bin/aegis ghost-baseline --path /var/lib/aegis-skyshield/decoys
    sudo -u aegis /usr/local/bin/aegis ghost-verify --path /var/lib/aegis-skyshield/decoys

Use a separate, trusted backup for baseline files. A baseline stored on the same host is not tamper-proof against a privileged attacker. Ghost Files™ detects changes; it does not corrupt files or damage the VPS.

## Defense status
The API includes host-side Layer 3/4 anomaly signals, conservative Layer 7 URL metadata screening, an upstream-provider readiness endpoint, and a validated nftables mitigation-plan generator that never executes commands.

Authenticated endpoints:
- `GET /api/incidents` — recent bounded incident history.
- `GET /api/upstream/status` — provider readiness only; not proof of active scrubbing.
- `POST /api/defense/sample` — local host network counters and advisory signals.
- `POST /api/traffic/observe` — aggregate traffic counters supplied by a trusted caller.
- `GET /api/cloudflare/zones` — read-only Cloudflare zone listing.
- `POST /api/nodes/enroll` — issue a unique node secret (shown once).
- `POST /api/nodes/{node_id}/revoke` — revoke a node credential.

The starter WAF checks URL metadata for a small set of patterns. It does not inspect request bodies, replace OWASP CRS, protect non-HTTP protocols, or replace a managed edge WAF. ModSecurity v3 + OWASP CRS deployment templates are in `deploy/`; see [the WAF deployment guide](docs/MODSECURITY-OWASP-CRS.md). They are not automatically installed or enabled.

## Local smoke test
After the API is running locally:
    python -m aegis.loadtest --requests 100 --concurrency 5

The tool only permits the local `/health` endpoint and is a bounded availability smoke test, not a DDoS benchmark. Do not run traffic tests against third-party or production systems without written authorization.

## Production readiness
**NOT PRODUCTION READY.** Upstream scrubbing is not connected; admin login/2FA is not integrated; firewall enforcement and timed rollback are not implemented; production WAF installation and false-positive validation remain operator tasks; provider-specific integration, load, backup/restore, and recovery tests remain outstanding. Read the [production deployment and recovery checklist](docs/PRODUCTION-DEPLOYMENT-CHECKLIST.md) and [implementation status](docs/IMPLEMENTATION-STATUS.md).

Never commit credentials, tokens, license keys, or private keys.

© 2026 SKYKING™ · ALL RIGHTS RESERVED
