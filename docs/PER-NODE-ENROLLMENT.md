# Per-node enrollment and revocation

AEGIS SKYSHIELD™ can issue a unique HMAC secret to each Master/Slave node. Enrollment and revocation use the authenticated local API. Keep port 8787 behind a private VPN or same-origin TLS reverse proxy; never publish it directly.

## Enroll

Run this on the Master. Replace the placeholder ID with a stable node ID. The API response contains a `node_secret` only once.

    curl -sS -X POST http://127.0.0.1:8787/api/nodes/enroll -H 'X-Aegis-Admin: YOUR_ADMIN_TOKEN' -H 'Content-Type: application/json' -d '{"node_id":"slave-eu-01","role":"slave"}'

Store the returned secret in the Slave's protected `/var/lib/aegis-skyshield/.env` as `AEGIS_NODE_SHARED_TOKEN`, and set `AEGIS_NODE_ID=slave-eu-01`. Do not put secrets in chat, tickets, shell history, or source control.

## Revoke

    curl -sS -X POST http://127.0.0.1:8787/api/nodes/slave-eu-01/revoke -H 'X-Aegis-Admin: YOUR_ADMIN_TOKEN'

Revocation invalidates the node credential immediately. Re-enroll to issue a new secret. Duplicate enrollment is refused.

## Migration and limits

- New credentials are stored in `node_credentials.json` with mode 0600 and atomic replacement.
- Existing nodes absent from the credential file temporarily use `AEGIS_NODE_SHARED_TOKEN` for backwards compatibility. Remove that shared token only after all nodes have migrated and their heartbeats have been verified.
- HMAC authenticates but does not encrypt. Use verified HTTPS or a private VPN.
- The Slave client supports optional mTLS transport, but the API does not yet bind client certificate identities to node IDs.
- Role binding, credential rotation, and multi-process-safe nonce storage remain production work.

**AEGIS SKYSHIELD™ — MADE BY SKYKING™**