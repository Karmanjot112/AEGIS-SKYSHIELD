# AEGIS SKYSHIELD™ — implementation and production readiness

**Current release status: NOT PRODUCTION READY.** This is a defensive monitoring and integration foundation, not a full DDoS mitigation service.

## Implemented
- Continuous passive host monitoring with systemd restart behavior, JSONL telemetry, signal handling, and Discord alert cooldown.
- Host TCP-state indicators and inbound/outbound bit-rate estimates with configurable advisory thresholds; basic CPU and memory metrics remain for host-exhaustion context.
- Authenticated `/api/detection/live` endpoint and dashboard live panel polling every 10 seconds for SYN_RECV, established TCP, UDP sockets, inbound bit/s and packet/s, with Discord alert cooldown and no automatic firewall action.
- Rolling per-signal median/MAD baseline learning, fixed minimum thresholds, consecutive-sample anomaly confirmation, and dashboard visibility into baseline warm-up and pending signals. Only clean samples update the in-memory baseline; isolated spikes do not train it.
- Local API bound to `127.0.0.1:8787`; legacy high-entropy admin header token remains supported.
- Single-administrator login with Argon2 password verification, mandatory TOTP, persistent SQLite sessions, HttpOnly/SameSite cookies, CSRF checks on cookie-authenticated POST endpoints, 30-minute expiry, logout revocation, and persistent login throttling.
- Interactive `aegis admin-bootstrap` setup and installer prompt to configure the administrator and authenticator app.
- Read-only dashboard updated to use administrator login and TOTP session authentication.
- Per-node HMAC enrollment/revocation, unique one-time secrets, enrolled-role enforcement, timestamp window, and persistent nonce replay protection.
- Slave heartbeat client requires verified HTTPS and supports optional mTLS transport.
- DDoS/traffic-specific incident records, optional read-only Cloudflare zone listing, Discord alerts, and systemd service hardening.
- Starter URL-metadata WAF and ModSecurity v3/OWASP CRS templates.
- Non-executing nftables mitigation planner and bounded localhost-only health smoke test.

## Removed from the protection-focused product
- Ghost Files™ scanner and file-integrity baselines.
- Generic CLI host-status command; administrator bootstrap remains.
- Unrelated host identity/disk/uptime dashboard details; CPU and memory remain as basic exhaustion indicators.
- Decorative dashboard motion and profile-customization features (none were required by the current dashboard).

## Remaining production blockers
1. **Upstream DDoS scrubbing:** connect and verify an actual provider/edge scrubbing service or protected transit. Host-side code cannot stop traffic that saturates the VPS provider's uplink.
2. **Administrator security completion:** current login is a single-admin baseline. Add multiple roles, recovery codes, password reset/rotation, session management UI, and independent security review.
3. **Node trust:** migrate every node off the transitional shared secret; bind mTLS client identities to node IDs; add certificate rotation and multi-process-safe nonce storage.
4. **Automatic firewall protection:** add explicit opt-in, management-port preservation, trusted allowlists, nftables syntax validation, atomic apply, independent timed rollback, audit, and emergency disable. Current mitigation is advisory only.
5. **Production WAF:** install and validate a maintained reverse-proxy WAF with request-body inspection and OWASP CRS or managed equivalent. Templates are not an installed WAF.
6. **Integration/load testing:** complete provider-specific and staging integration tests, authorized isolated lab simulations, performance/false-positive measurements, and failure-mode tests. Local health smoke test is not a DDoS benchmark.
7. **Production installation/recovery:** validate clean-host installation, supported OS matrix, encrypted off-host security-configuration backup, clean-host restore, upgrades/downgrades, rollback, reboot, disk corruption, and provider failover.

## Known limitations
- Host counters are not packet capture, flow telemetry, or upstream filtering. TCP connection enumeration may be incomplete under an unprivileged account. Live samples are heuristic indicators, not proof of a DDoS attack; rate values warm up after the first counter sample. Learned baselines are in-memory and restart with the API process; the first clean samples use fixed thresholds. Adaptive limits only raise the threshold above its configured floor, and alerts require consecutive breaches.
- Application traffic counters are caller-supplied aggregates, not wire-level request rates.
- Cloudflare integration is optional and read-only; no traffic rerouting or scrubbing is confirmed.
- Per-node HMAC authenticates but does not encrypt. Verified HTTPS/private VPN is required. mTLS is optional client transport only; API certificate identity binding is not implemented.
- Legacy nodes absent from `node_credentials.json` temporarily use `AEGIS_NODE_SHARED_TOKEN`; migrate all nodes before removing the fallback.
- Firewall enforcement and rollback are not active.
- Dashboard is read-only; no policy/firewall controls are exposed.

## Safe validation
    sudo systemctl status aegis-monitor aegis-api
    sudo journalctl -u aegis-monitor -f
    sudo journalctl -u aegis-api -f
    curl http://127.0.0.1:8787/health
    python -m aegis.loadtest --requests 100 --concurrency 5

**Release gate:** keep the product NOT PRODUCTION READY until all blockers are implemented, tested, and supported by integration evidence.

**AEGIS SKYSHIELD™ — MADE BY SKYKING™**
