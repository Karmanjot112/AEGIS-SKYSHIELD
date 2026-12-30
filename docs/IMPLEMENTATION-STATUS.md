# AEGIS SKYSHIELD™ — implementation and production readiness

**Current release status: NOT PRODUCTION READY.** This repository is a defensive monitoring and integration foundation, not a full DDoS mitigation service. Do not advertise it as production DDoS protection or expose its prototype API directly to the public internet.

## Implemented in the repository
- Continuous passive host monitoring service with systemd restart behavior, JSONL telemetry, signal handling, and Discord alert cooldown.
- Host TCP-state indicators and inbound/outbound bit-rate estimates from interface byte counters. Rates require two samples; counter resets and invalid intervals do not create fabricated spikes.
- Configurable advisory thresholds for SYN_RECV, established connections, inbound bit-rate, outbound bit-rate, and application-supplied aggregate traffic.
- Local API service bound to `127.0.0.1:8787`; admin routes require a high-entropy API token. The API disables interactive docs, validates node identifiers and roles, bounds heartbeat bodies, and compares admin tokens with a constant-time comparison.
- systemd units for monitor and API, both running as the unprivileged `aegis` account with filesystem hardening.
- HMAC-SHA256 heartbeat signing, a 60-second timestamp window, persistent nonce replay protection across API restarts, a persistent node registry, and a Slave client that refuses non-HTTPS Master URLs. The Slave unit is installed but deliberately not enabled until node configuration is supplied.
- Ghost Files™ hashing, baseline creation, added/removed/modified detection, verification CLI commands, and audit records.
- Read-only Cloudflare zone listing and Discord webhook alert support with mention suppression.
- Automated unit tests and GitHub Actions test workflow.

## Remaining production blockers
1. **Upstream capacity and scrubbing:** integrate and validate a real provider/edge DDoS scrubbing service or protected transit. Host-side code cannot stop an attack that saturates the VPS provider's uplink before packets reach the host.
2. **Layer 3/4 telemetry:** deploy a validated kernel/eBPF or provider telemetry collector with interface-aware sampling, packet/flow rates, UDP/TCP/ICMP visibility, sampling-loss reporting, and tested overhead.
3. **Layer 7 protection:** deploy a maintained reverse proxy/WAF in front of HTTP services, with per-route limits, connection/time limits, bot controls, and origin isolation. Do not apply HTTP rules to Minecraft or arbitrary TCP services.
4. **Safe enforcement:** implement nftables policy generation with explicit allowlists, management-port preservation, syntax validation, atomic apply, timed rollback, audit trail, and dry-run by default. Test on disposable hosts before enabling enforcement.
5. **Master–Slave trust:** replace the shared node secret with per-node credentials, bind client certificate identities to registered nodes, add authenticated enrollment/revocation and certificate rotation, and implement a constrained signed policy channel. The Slave heartbeat client supports optional mTLS transport, but the API has not yet implemented node-identity authorization from client certificates.
6. **Admin security:** implement actual administrator accounts, password lifecycle, mandatory TOTP enrollment and recovery, secure sessions/cookies, CSRF protection, rate limiting, audit logging, and credential rotation. The current API token is not a replacement for login/2FA.
7. **Dashboard:** connect the dashboard to authenticated API sessions and implement node, event, policy, settings, and audit views. The current HTML is a static preview.
8. **Operational reliability:** implement alert delivery retries, metrics, backup/restore, upgrade/rollback procedures, multi-node health, and failure-mode tests.
9. **Validation:** run authorized load and attack simulations in an isolated lab; measure false positives, detection latency, mitigation latency, packet loss, CPU/RAM, and rollback behavior. Complete provider-specific integration tests and independent security review.

## Known limitations
- Host counters are not packet capture, flow telemetry, or upstream filtering. TCP connection enumeration can be denied or incomplete under an unprivileged service account.
- Traffic endpoint counters are application-provided aggregates, not proof of wire-level request rates.
- Mitigation remains advisory; no firewall mutation is performed.
- Cloudflare integration is read-only; no emergency action is issued.
- Master/Slave heartbeat currently uses one shared HMAC secret. HMAC does not encrypt traffic and is not mutual TLS. Replay markers are persisted across API restarts, but the cluster still uses one shared secret and does not provide per-node enrollment/revocation or mutual TLS. The Slave client uses HTTPS certificate verification but there is no mutual TLS, per-node enrollment/revocation, or signed policy channel.
- API binds to localhost only. Public reverse-proxy/TLS configuration is intentionally not installed by the current installer.
- The installer deploys the monitor and local API. Dashboard files are included in the application directory but require the separately documented same-origin Nginx setup. Production edge protection is not installed automatically.

## Safe validation commands
```bash
sudo systemctl status aegis-monitor aegis-api
sudo journalctl -u aegis-monitor -f
sudo journalctl -u aegis-api -f
curl http://127.0.0.1:8787/health
```

**Release gate:** keep the product status as NOT PRODUCTION READY until all production blockers are implemented, tested, and supported by integration evidence.

**AEGIS SKYSHIELD™ — MADE BY SKYKING™**
