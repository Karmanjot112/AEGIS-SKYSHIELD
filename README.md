# AEGIS SKYSHIELD™
**Advanced Server Defense System**  
**MADE BY SKYKING™**

AEGIS SKYSHIELD™ is a defensive host-monitoring and security-integration project for Ubuntu/Debian. It includes continuous passive monitoring, a localhost-only authenticated API, Master/Slave heartbeat authentication groundwork, audit utilities, and Ghost Files™ integrity monitoring.

## Install
Review the installer first, then:
```bash
git clone https://github.com/Karmanjot112/AEGIS-SKYSHIELD.git
cd AEGIS-SKYSHIELD
sudo bash install.sh
```

The installer creates an unprivileged `aegis` account, a protected environment file, and two systemd services:
- `aegis-monitor` — continuous passive host monitoring.
- `aegis-api` — authenticated API bound to `127.0.0.1:8787` only.

No public port is opened and no firewall rules are changed. The dashboard remains a static preview; it is not yet a fully connected administration console. Do not expose the API directly to the internet.

## Operations
```bash
sudo systemctl status aegis-monitor aegis-api
sudo journalctl -u aegis-monitor -f
sudo journalctl -u aegis-api -f
curl http://127.0.0.1:8787/health
```

Configure optional Discord and Cloudflare credentials in `/var/lib/aegis-skyshield/.env`. Keep that file private and restart the relevant service after changes.

## Ghost Files™
Ghost Files™ hashes configured files and supports baseline comparison:
```bash
sudo -u aegis /usr/local/bin/aegis ghost-baseline --path /var/lib/aegis-skyshield/decoys
sudo -u aegis /usr/local/bin/aegis ghost-verify --path /var/lib/aegis-skyshield/decoys
```
Use a separate, trusted backup for baseline files. A baseline stored on the same host is not tamper-proof against a privileged attacker. Ghost Files™ detects changes; it does not corrupt files or damage the VPS.


## Optional Master/Slave mutual TLS

The Slave heartbeat client supports optional verified client-certificate TLS in addition to HMAC request signing. See [Master/Slave mTLS setup](docs/MASTER-SLAVE-MTLS.md). This is transport support only; the API does not yet authorize node identities from certificates or provide automated enrollment/revocation.

## Master/Slave heartbeat

The Slave client requires a verified HTTPS Master endpoint. Configure these values in the Slave's protected `.env` file:
```dotenv
AEGIS_NODE_ROLE=slave
AEGIS_NODE_ID=slave-01
AEGIS_MASTER_URL=https://master.example.com
AEGIS_NODE_SHARED_TOKEN=<same-secret-as-master>
```
The Master API remains bound to localhost by default; expose it only through a correctly configured TLS reverse proxy or private VPN tunnel. Then enable the installed unit:
```bash
sudo systemctl enable --now aegis-slave
sudo systemctl status aegis-slave
sudo journalctl -u aegis-slave -f
```
This is signed heartbeat transport only—not a remote command channel or traffic scrubbing gateway. The current implementation still uses a shared cluster secret rather than unique per-node credentials.

## DDoS defense foundation (in progress)

The API now includes a conservative Layer-7 URL screening middleware, host-side Layer 3/4 anomaly signals already exposed through the defense sampler, an upstream-provider readiness status endpoint, and a validated nftables mitigation-plan generator that never executes commands.

Authenticated endpoints:
- `GET /api/incidents` — returns recent bounded local security incident history (admin token required).\n- `GET /api/upstream/status` — reports whether an upstream provider is configured; it does not prove scrubbing is active.
- `POST /api/defense/sample` — samples local host TCP/network counters and returns advisory signals.
- `POST /api/traffic/observe` — observes application request counters supplied by a trusted caller.
- `GET /api/cloudflare/zones` — read-only Cloudflare zone listing.

The starter WAF checks request URL metadata for a small set of high-confidence patterns. It does not inspect request bodies, replace OWASP CRS, protect non-HTTP protocols, or replace a managed edge WAF. False positives and bypasses are possible; test it against your application before public exposure. The mitigation planner validates interface, management port and allowlist inputs but always returns a non-executing plan.

## Authenticated status dashboard

The read-only dashboard is available at `dashboard/index.html`. See [dashboard deployment instructions](docs/ADMIN-DASHBOARD.md) for a same-origin Nginx setup. It uses the admin API token in page memory and displays host metrics, registered nodes and upstream readiness. It does not expose mitigation controls or replace a full admin account/session system.

## ModSecurity + OWASP CRS edge WAF

Deployment templates are provided in `deploy/modsecurity/aegis-main.conf` and `deploy/nginx/modsecurity-aegis.conf`. See [the deployment guide](docs/MODSECURITY-OWASP-CRS.md). This integration requires a compatible ModSecurity v3 Nginx connector and separately installed OWASP CRS. It is not automatically installed or enabled by AEGIS. The default policy is DetectionOnly; blocking must wait for application-specific false-positive review and rollback testing.

## Production limitations
This release is **not full production DDoS protection**. Host-side counters cannot absorb or block a volumetric attack that saturates the provider's upstream network. Production service requires provider/edge scrubbing, validated Layer 3/4 telemetry, an HTTP-specific WAF/reverse proxy for web traffic, safe and tested mitigation, per-node identity with mutual TLS, complete administrator login/2FA, and independent load/security testing.

Current mitigation recommendations are advisory only. Cloudflare integration is read-only. The Master/Slave heartbeat uses a shared HMAC secret and is not mutual TLS. The API uses a high-entropy admin header token, not a completed user login/session system.

Never commit credentials, tokens, license keys, or private keys.

© 2026 SKYKING™ · ALL RIGHTS RESERVED
