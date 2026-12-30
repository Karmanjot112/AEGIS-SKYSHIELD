# AEGIS SKYSHIELD™ — Defensive monitoring

**MADE BY SKYKING™**

## Current host detection milestone
The authenticated `POST /api/defense/sample` endpoint samples local TCP connection states and host network counters using psutil. It flags configurable SYN_RECV and ESTABLISHED connection-count anomalies and sends Discord webhook alerts with a per-signal cooldown. This is passive detection: it does not send attack traffic or mutate firewall rules.

Configure:
- `AEGIS_ADMIN_API_TOKEN`: long random API token (required for admin endpoints).
- `DISCORD_WEBHOOK_URL`: optional Discord incoming webhook.
- `AEGIS_SYN_RECV_THRESHOLD`: warning threshold, default 80.
- `AEGIS_ESTABLISHED_THRESHOLD`: warning threshold, default 2000.

Example (replace the token locally; never put it in a URL or commit it):
```bash
curl -X POST http://127.0.0.1:8000/api/defense/sample \
  -H "X-Aegis-Admin: $AEGIS_ADMIN_API_TOKEN"
```

Connection enumeration may require elevated privileges. If unavailable, the response explicitly marks `connection_scan_available=false`; it does not pretend detection succeeded. Tune thresholds for the host's normal workload. The sample endpoint is pull-based and must be called by a trusted scheduler/dashboard for periodic monitoring.

## Important limits
This is not yet an inline packet filter, reverse proxy, or upstream scrubbing network. A local process cannot absorb traffic that saturates the provider's upstream link. The current response is advisory and makes no automatic firewall changes. Deploy provider DDoS protection / scrubbing for volumetric attacks.

## Security
Keep the API bound to localhost or a trusted private network behind TLS. Protect the environment file with restrictive permissions. The current shared admin header is a bootstrap mechanism, not the planned admin login + mandatory 2FA system. Do not expose this API directly to the public internet.
