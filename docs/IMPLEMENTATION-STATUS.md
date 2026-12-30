# AEGIS SKYSHIELD™ — production readiness

**Current release status: NOT PRODUCTION READY.** Do not advertise this build as full DDoS protection or expose its prototype API directly to the public internet.

## Work completed in this pass
- Added inbound and outbound network bit-rate estimation from host interface byte counters. Rates become available after a baseline sample; counter resets and non-positive sample intervals are handled without inventing a spike.
- Added configurable advisory thresholds: `AEGIS_RX_BPS_THRESHOLD` and `AEGIS_TX_BPS_THRESHOLD` (bits/second), alongside the TCP-state thresholds.
- Detection reports its signals and estimated rates. It does not change firewall rules or claim to stop an attack.
- Retained SYN_RECV and established-connection indicators, alert cooldown, and safe operator-review behavior.

## Production blockers — required before this row can be marked complete
1. **Upstream capacity and scrubbing:** integrate a real provider/edge DDoS scrubbing service or protected transit. Host-side code cannot stop an attack that saturates the VPS provider's uplink before packets reach the host.
2. **Layer 3/4 telemetry:** deploy a validated kernel/eBPF or provider telemetry collector with interface-aware sampling, packet/flow rates, UDP/TCP/ICMP visibility, sampling-loss reporting, and tested overhead.
3. **Layer 7 protection:** put a maintained reverse proxy/WAF in front of HTTP services, with per-route limits, connection/time limits, bot controls, and origin isolation. Do not apply HTTP rules to Minecraft or arbitrary TCP services.
4. **Safe enforcement:** implement nftables policy generation with explicit allowlists, management-port preservation, syntax validation, atomic apply, timed rollback, audit trail, and dry-run by default. Test on disposable hosts before enabling enforcement.
5. **Master–Slave trust:** replace the shared node secret with per-node credentials, authenticated enrollment/revocation, mutually authenticated TLS, rotation, replay-resistant durable state, and a constrained signed policy channel.
6. **Admin security:** complete login/session lifecycle, mandatory TOTP enrollment and recovery, CSRF protection, secure cookies, rate limiting, audit logging, and secret rotation. Remove shared-header-token administration.
7. **Operational reliability:** authenticated dashboard/API deployment, health checks, metrics, structured logs, alert delivery retries, backup/restore, upgrades, and failure-mode tests.
8. **Validation:** load-test and attack-simulate in an authorized isolated lab; measure false positives, detection latency, mitigation latency, packet loss, CPU/RAM, and rollback behavior. Complete provider-specific integration tests and independent security review.

## Known limitations
- Current host counters are not packet capture, flow telemetry, or upstream filtering. TCP connection enumeration can be denied or incomplete under an unprivileged service account.
- Traffic endpoint counters are application-provided aggregates, not proof of wire-level request rates.
- Mitigation remains advisory; no firewall mutation is performed.
- Cloudflare integration remains read-only, and the dashboard is a static preview.
- The current Master–Slave heartbeat uses a shared HMAC secret and is not mutual TLS.
- The installer currently installs the monitor service, not a complete production API/dashboard stack.

## Safe validation commands
```bash
sudo systemctl status aegis-monitor
sudo journalctl -u aegis-monitor -f
```

**Release gate:** keep the product status as NOT PRODUCTION READY until every blocker above has an implemented feature, automated tests, and documented integration evidence.

**AEGIS SKYSHIELD™ — MADE BY SKYKING™**
