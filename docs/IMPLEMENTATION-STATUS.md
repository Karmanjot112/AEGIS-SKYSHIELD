# AEGIS SKYSHIELD™ — implementation and production readiness

**Current release status: NOT PRODUCTION READY.** This repository is a defensive monitoring and integration foundation, not a full DDoS mitigation service. Do not advertise it as production DDoS protection or expose its API directly to the public internet.

## Implemented in the repository
- Continuous passive host monitoring with systemd restart behavior, JSONL telemetry, signal handling, and Discord alert cooldown.
- Host TCP-state indicators and inbound/outbound bit-rate estimates from interface byte counters, with configurable advisory thresholds.
- Local API bound to `127.0.0.1:8787`; current admin endpoints require a high-entropy API token and use constant-time comparison.
- Hardened systemd units for the monitor and API, running as the unprivileged `aegis` account.
- HMAC-SHA256 heartbeat signing, a 60-second timestamp window, persistent nonce replay protection, and an HTTPS-required Slave client with optional mTLS transport.
- **Per-node HMAC enrollment and revocation API**: `POST /api/nodes/enroll` issues a unique secret once; `POST /api/nodes/{node_id}/revoke` revokes it. Credentials are stored in `node_credentials.json` with restrictive permissions.
- Transitional shared-secret fallback remains for legacy nodes that have not yet been enrolled individually.
- Ghost Files™ integrity hashing and baseline verification; bounded incident history; read-only Cloudflare zone listing; Discord alerts.
- Starter URL-metadata WAF and ModSecurity v3/OWASP CRS configuration templates.
- Non-executing nftables mitigation plan generator; bounded localhost-only health smoke-test utility.
- Unit tests and GitHub Actions CI.

## Remaining production blockers
1. **Upstream capacity and scrubbing:** integrate and validate a real provider/edge DDoS scrubbing service or protected transit. Host-side code cannot stop an attack that saturates the provider's uplink before packets reach the host.
2. **Administrator login and 2FA:** implement named administrator accounts, password lifecycle, mandatory TOTP enrollment/recovery, secure sessions/cookies, CSRF protection, rate limiting, audit logging, dashboard integration, and credential rotation. The API token is not a completed login/2FA system.
3. **Node trust:** migrate every node off the transitional shared secret; bind roles and client-certificate identities to enrolled node IDs; add credential rotation, signed policy distribution, and multi-process-safe nonce storage.
4. **Automatic firewall protection:** implement explicit opt-in, allowlists, management-port preservation, nftables syntax validation, atomic apply, independent timed rollback, audit trail, emergency disable, and disposable-host tests. Current mitigation remains advisory.
5. **Production WAF:** install a maintained reverse-proxy WAF with request-body inspection and OWASP CRS or managed equivalent; validate connector/CRS versions, exclusions, false positives, blocking mode, origin isolation, and rollback. Existing templates are not an installed WAF.
6. **Integration and load testing:** complete staging integration tests and authorized isolated lab simulations; measure detection/mitigation latency, false positives, packet loss, CPU/RAM, throughput, alert delivery, provider outage, and failure modes. The localhost smoke test is not a DDoS benchmark.
7. **Installation and recovery:** validate clean-host installation, supported OS matrix, encrypted off-host backup, clean-host restore, upgrade/downgrade, rollback, reboot, disk corruption, and provider failover. Complete independent security review.

## Known limitations
- Host counters are not packet capture, flow telemetry, or upstream filtering. TCP connection enumeration can be denied or incomplete under an unprivileged service account.
- Traffic endpoint counters are application-provided aggregates, not proof of wire-level request rates.
- Mitigation remains advisory; no firewall mutation or timed rollback is active.
- Cloudflare integration is read-only; no emergency action or traffic rerouting is issued.
- Per-node HMAC authenticates nodes but does not encrypt traffic. Verified HTTPS/private VPN is required. Optional mTLS is supported by the Slave client, but the API does not bind certificate identity to enrolled node IDs.
- Legacy nodes absent from `node_credentials.json` temporarily use `AEGIS_NODE_SHARED_TOKEN`; migrate and verify all nodes before removing the fallback.
- The dashboard is read-only and does not provide administrator login/2FA or policy controls.
- API binds to localhost only. Public reverse-proxy/TLS setup is not installed automatically.

## Safe validation commands
    sudo systemctl status aegis-monitor aegis-api
    sudo journalctl -u aegis-monitor -f
    sudo journalctl -u aegis-api -f
    curl http://127.0.0.1:8787/health
    python -m aegis.loadtest --requests 100 --concurrency 5

**Release gate:** keep the product status as NOT PRODUCTION READY until all blockers are implemented, tested, and supported by integration evidence.

**AEGIS SKYSHIELD™ — MADE BY SKYKING™**
