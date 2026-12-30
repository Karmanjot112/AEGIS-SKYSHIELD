# Implementation status

## Added in this development pass
- FastAPI health/status endpoints and authenticated admin-header access.
- Master/Slave heartbeat registry with a shared enrollment credential placeholder.
- Aggregate traffic-rate detector and advisory mitigation recommendations.
- Discord webhook notifications and read-only Cloudflare zone listing.
- TOTP and Argon2 helper primitives.
- Responsive dashboard preview and GitHub Actions unit-test workflow.

## Not production complete
- Master/Slave transport is not yet mutual TLS; the current shared-token heartbeat is a prototype and must not be exposed to untrusted networks.
- TOTP helpers are not yet wired into a complete admin login/session flow.
- Traffic detection currently accepts aggregate counters; it is not a packet capture or kernel-level DDoS sensor.
- Mitigation is advisory only. No automatic nftables rules are applied.
- Cloudflare integration is read-only; no DNS, WAF, or emergency changes are performed.
- Dashboard is a static preview, not an authenticated operational frontend.
- CI must pass and integration testing on disposable Ubuntu/Debian hosts must be completed before production use.
