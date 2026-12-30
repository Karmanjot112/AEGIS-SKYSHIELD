# Continuous monitoring and Master/Slave heartbeat security

**AEGIS SKYSHIELD™ — MADE BY SKYKING™**

## Continuous monitor
The installer installs and enables `aegis-monitor.service`. It runs `python -m aegis.daemon` as the unprivileged `aegis` account, samples host TCP connection states and network counters, appends JSONL records to `/var/lib/aegis-skyshield/host-monitor.jsonl`, and sends Discord alerts when configured. The default interval is 15 seconds; set `AEGIS_MONITOR_INTERVAL` (minimum 5 seconds). The service restarts after failure and uses systemd hardening.

Useful commands:
```bash
sudo systemctl status aegis-monitor
sudo journalctl -u aegis-monitor -f
sudo systemctl restart aegis-monitor
```

The monitor is passive and advisory. It does not apply firewall rules. Connection enumeration may require elevated privileges; the service account may receive incomplete connection-state visibility on some kernels/hosts. Do not grant broad root privileges without a reviewed least-privilege design.

## Master/Slave signed heartbeat
The heartbeat endpoint requires HMAC-SHA256 over the exact raw JSON request body, timestamp, nonce and node ID. Requests older than 60 seconds are rejected and accepted nonce markers are persisted with restrictive permissions, so replay attempts remain rejected across API restarts. Node registry records are persisted to `nodes.json` with restrictive file permissions.

A Slave should use `aegis.node_auth.sign_heartbeat(node_id, body, secret)` and send the returned headers to `POST /api/nodes/heartbeat`. The JSON body must include the same `node_id`. The shared secret must be generated privately and distributed securely to trusted nodes only.

**Transport requirement:** HMAC authenticates and integrity-protects the request but does not encrypt it. Expose the API only through TLS with verified certificates or a private VPN; never send heartbeat credentials over plain public HTTP. The Slave client supports optional mutual TLS client certificates in addition to HMAC; see [Master/Slave mTLS setup](MASTER-SLAVE-MTLS.md). The API does not yet bind certificate identities to registered nodes. Per-node keys, enrollment, revocation, offline signed policy cache and a full Master/Slave policy channel remain future work.

## Limits
This is not upstream DDoS scrubbing. A local monitor cannot restore a provider link saturated by volumetric traffic. Use provider-side filtering or a properly routed scrubbing service for those attacks.
