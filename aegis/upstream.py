"""Provider-neutral upstream DDoS scrubbing integration contract. No provider changes are made."""
import os

SUPPORTED_PROVIDERS = ("cloudflare", "provider-managed", "custom-scrubber")

def upstream_status() -> dict:
    provider = os.getenv("AEGIS_UPSTREAM_PROVIDER", "none").strip().lower()
    configured = provider in SUPPORTED_PROVIDERS
    return {
        "provider": provider if configured else "none",
        "configured": configured,
        "traffic_rerouting_enabled": False,
        "scrubbing_confirmed": False,
        "note": "Provider credentials, routing and provider-side confirmation are required; AEGIS does not reroute traffic.",
    }
