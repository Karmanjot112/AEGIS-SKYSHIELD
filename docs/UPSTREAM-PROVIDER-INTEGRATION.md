# Upstream DDoS provider integration

**Current state: NOT CONNECTED — no provider is configured.**

AEGIS SKYSHIELD™ cannot scrub traffic upstream by itself. Upstream protection
must be delivered by a network/provider service before traffic reaches the
origin VPS. The local agent can report integration state, but it cannot create
provider capacity, announce routes, or redirect traffic.

## Current implementation

- Authenticated `GET /api/upstream/status` reports the provider selection and
  explicit integration blockers.
- `AEGIS_UPSTREAM_PROVIDER=none` is the truthful default.
- Selecting a provider is not treated as proof of routing or scrubbing.
- The status remains unconfirmed until a provider-specific integration can
  verify both the traffic path and provider-side mitigation telemetry.
- No DNS, BGP, firewall, or routing changes are made by this module.

## Provider selection

Set one of the following only after obtaining the relevant service:

| Value | Intended integration | Important limitation |
|---|---|---|
| `none` | No upstream provider | No upstream scrubbing |
| `cloudflare` | Cloudflare-proxied HTTP(S) | Ordinary proxying protects supported web traffic, not arbitrary Minecraft TCP/UDP; Spectrum and Magic Transit are separate products |
| `provider-managed` | Hosting/network provider's managed DDoS service | Requires that provider to expose a supported API or authenticated telemetry |
| `custom-scrubber` | Third-party scrubbing service | Requires a documented, authenticated provider API or telemetry feed |

Example environment setting:

```dotenv
AEGIS_UPSTREAM_PROVIDER=none
```

Do not put API keys in source control or in chat. Store provider credentials
in the host's protected secret environment only after the provider and product
are selected.

## Required provider-specific work before activation

1. Confirm the product covers the required protocols and ports (web,
   Minecraft TCP, Minecraft UDP, or other services).
2. Implement an adapter against the provider's official API and documented
   authentication method.
3. Verify the protected hostname/prefix and origin configuration.
4. Verify traffic actually traverses the provider using provider-supported
   routing/proxy evidence.
5. Retrieve provider-side mitigation state/events and validate their
   authenticity, freshness, and scope.
6. Add timeout, rate-limit, credential rotation, outage, and stale-telemetry
   handling.
7. Test origin bypass prevention and a documented DNS/BGP rollback plan.

A token being present, a DNS record existing, or a dashboard switch being
enabled is not evidence of active scrubbing. AEGIS must continue to report
`scrubbing_confirmed=false` until the provider adapter verifies both the
traffic path and provider-side mitigation telemetry.

## Current status

Because no upstream provider is configured, AEGIS reports
`state=provider_required`, `production_ready=false`, and
`scrubbing_confirmed=false`. Local host monitoring remains separate from
upstream bandwidth protection.

**AEGIS SKYSHIELD™ — MADE BY SKYKING™**
