# Production deployment, integration and recovery gates

**Release status: NOT PRODUCTION READY.** This checklist is a release gate, not a claim that these checks have already passed.

## 1. Upstream DDoS scrubbing
- [ ] Select a provider/product that protects the required protocols and ports (HTTP(S), Minecraft TCP/UDP, or other services).
- [ ] Confirm plan limits, protected prefixes/hostnames, origin authentication, routing/BGP or proxy mode, and emergency support with the provider.
- [ ] Configure provider credentials in the server secret store; never commit them or paste them into chat.
- [ ] Verify traffic actually traverses the provider and obtain provider-side mitigation telemetry. A configured API token alone is not proof of scrubbing.
- [ ] Test origin bypass prevention, fail-open/fail-closed behavior, DNS/BGP rollback, and provider outage handling.

## 2. Administrator authentication and 2FA
- [ ] Replace the shared admin API token as the dashboard login mechanism with named administrator accounts.
- [ ] Enforce Argon2id password hashes, mandatory TOTP, one-time recovery codes, and secure initial bootstrap.
- [ ] Use short-lived server-side sessions, Secure/HttpOnly/SameSite cookies, CSRF checks, login throttling, lockout/backoff, session revocation, and audit events.
- [ ] Test password reset, lost 2FA recovery, session expiry, cookie flags, CSRF rejection, brute-force throttling, and privilege boundaries.

## 3. Per-node identity
- [x] Unique per-node HMAC credential enrollment and revocation API.
- [ ] Migrate every node off the transitional shared secret and verify individual heartbeats.
- [ ] Bind roles and client-certificate identities to enrolled node IDs; add credential rotation and offline revocation propagation.
- [ ] Replace process-local nonce coordination with SQLite or another transactional store before running multiple API workers.

## 4. Automatic firewall protection
- [ ] Keep dry-run as default and require an explicit operator enable action.
- [ ] Preserve SSH/management ports and trusted allowlists; reject invalid or ambiguous interfaces.
- [ ] Validate nftables syntax in a disposable network namespace, then apply an atomic transaction.
- [ ] Arm an independent timed rollback before applying; confirm rollback survives service crash/reboot.
- [ ] Add emergency disable, audit trail, policy versioning, and tests proving a failed apply cannot lock out management.
- [ ] Never test enforcement on the only production access path.

## 5. Production WAF
- [ ] Install a maintained reverse-proxy WAF (ModSecurity v3 plus OWASP CRS or a managed equivalent) on the HTTP edge.
- [ ] Confirm connector and CRS versions, request-body inspection, upload limits, JSON parsing, exclusions, and per-route policies.
- [ ] Begin in DetectionOnly, review false positives, then enable blocking incrementally.
- [ ] Keep game and arbitrary TCP/UDP traffic out of HTTP WAF rules; protect them at L3/L4/provider edge.
- [ ] Prevent direct origin access and test rate limiting, bot controls, request timeouts, and body-size limits.

## 6. Integration and load testing
- [ ] Run unit and API integration tests on a staging host.
- [ ] Run bounded local health smoke tests with `python -m aegis.loadtest --requests 100 --concurrency 5`.
- [ ] Run authorized, provider-approved load simulations in an isolated lab; do not run traffic generators against third-party or production targets.
- [ ] Measure detection/mitigation latency, false positives, packet loss, CPU/RAM, connection tracking, throughput, and alert delivery.
- [ ] Test dependency failure, provider outage, DNS failure, API restart, disk-full behavior, and clock skew.

## 7. Installation and recovery
- [ ] Install on clean supported Ubuntu/Debian staging hosts and confirm systemd hardening and least privilege.
- [ ] Confirm API binds only to loopback and reverse proxy uses TLS and authenticated access.
- [ ] Back up configuration, credentials, node registry, incident history, and firewall policy using encrypted off-host storage.
- [ ] Restore onto a clean host and verify credentials, node enrollment, service startup, dashboard, and monitoring.
- [ ] Test upgrade, downgrade, rollback, disk corruption, host reboot, and provider failover.
- [ ] Complete independent security review and publish supported OS/provider matrix before production release.

## Current truthful status
- Local host monitoring, API token protection, incident history, HMAC heartbeat replay protection, and optional Slave mTLS client transport exist.
- Per-node HMAC enrollment/revocation has been added; legacy shared-secret fallback remains until migration is complete.
- Upstream integration exposes provider selection and explicit readiness blockers, but no provider is configured and no traffic is being scrubbed.
- Admin login/2FA is integrated into the API/dashboard; recovery codes and enterprise identity workflows remain outstanding.
- Firewall mitigation remains non-executing; no rollback-controlled enforcement is active.
- WAF templates are not a fully installed or validated production edge WAF.
- The local smoke-test tool is not a DDoS benchmark and cannot establish provider capacity.

**AEGIS SKYSHIELD™ — MADE BY SKYKING™**