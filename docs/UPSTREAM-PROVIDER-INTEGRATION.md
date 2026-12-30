# Cloudflare upstream integration

**Integration mode: read-only Cloudflare DNS/proxy diagnostics.**

AEGIS uses the Cloudflare API to discover zones and inspect A, AAAA, and CNAME records. It reports which records Cloudflare marks as proxied and which are DNS-only. It never edits DNS, changes proxy status, changes firewall rules, or changes routing.

## API token

Create a Cloudflare API token scoped only to the zone(s) AEGIS should inspect. Grant these read-only permissions:

- Zone: Read
- DNS: Read

Do not use a Global API Key and do not grant DNS Write. Store the token in the host's protected environment file, not in Git or chat.

```dotenv
AEGIS_UPSTREAM_PROVIDER=cloudflare
CLOUDFLARE_API_TOKEN=your-token-stored-on-the-server
# Optional, if you want to inspect only one zone:
AEGIS_CLOUDFLARE_ZONE_ID=
```

Official documentation:
- [Create a Cloudflare API token](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/)
- [List zones](https://developers.cloudflare.com/api/zones/methods/list/)
- [List DNS records](https://developers.cloudflare.com/api/dns/records/methods/list/)

## What AEGIS checks

- Zone discovery and zone status.
- A, AAAA, and CNAME DNS record names and proxy flags.
- Counts and names of proxied versus DNS-only web records.
- API token/scope failures, without returning the token or origin IP contents.

Authenticated endpoint: `GET /api/upstream/status`. The existing `GET /api/cloudflare/zones` endpoint remains available.

## Protection boundaries

A proxied record indicates that Cloudflare's proxy is enabled for that DNS record. It is useful configuration evidence, but does not prove that live traffic has traversed Cloudflare or that an attack is currently being mitigated. AEGIS therefore keeps `traffic_path_verified=false`, `provider_telemetry_verified=false`, and `scrubbing_confirmed=false`.

Ordinary Cloudflare proxying covers supported HTTP/HTTPS traffic. It does not proxy arbitrary Minecraft TCP/UDP ports. Minecraft and other non-HTTP services need a suitable Cloudflare product (for example, Spectrum for supported applications, or Magic Transit for routed network protection) and a separate product-specific integration and verification process.

## Current status

This integration is read-only diagnostics, not automatic traffic rerouting or a guarantee of DDoS mitigation. Keep origin services restricted to trusted Cloudflare origin traffic where appropriate, but do not apply firewall changes until a tested rollback plan exists.

**AEGIS SKYSHIELD™ — MADE BY SKYKING™**