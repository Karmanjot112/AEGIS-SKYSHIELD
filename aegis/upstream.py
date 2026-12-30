"""Truthful upstream DDoS integration state.

This module never treats local configuration as proof that traffic is routed
through a scrubbing provider. Provider-side telemetry and traffic-path
verification must be implemented by a provider-specific adapter before
scrubbing can ever be reported as active.
"""
import os

SUPPORTED_PROVIDERS = ("cloudflare", "provider-managed", "custom-scrubber")
PROVIDER_PROTOCOLS = {
    "cloudflare": ("http", "https"),
    "provider-managed": (),
    "custom-scrubber": (),
}


def _clean_provider(value: str) -> str:
    provider = (value or "none").strip().lower()
    return provider if provider in SUPPORTED_PROVIDERS else "none"


def upstream_status() -> dict:
    """Return upstream readiness without making unsupported protection claims."""
    provider = _clean_provider(os.getenv("AEGIS_UPSTREAM_PROVIDER", "none"))
    selected = provider != "none"
    protocols = list(PROVIDER_PROTOCOLS.get(provider, ()))
    if not selected:
        state = "provider_required"
        blockers = [
            "No upstream DDoS provider is configured.",
            "Select a provider/product that protects the required protocols and ports.",
            "Arrange provider-side routing or proxying before expecting upstream filtering.",
        ]
        note = (
            "AEGIS is monitoring locally only. No traffic is being scrubbed upstream; "
            "local VPS software cannot prevent an uplink from being saturated."
        )
    else:
        state = "integration_required"
        blockers = [
            "Provider-specific credentials and API adapter are not configured.",
            "Traffic routing/proxying has not been verified.",
            "Provider-side mitigation telemetry has not been verified.",
        ]
        note = (
            "A provider is selected, but this does not prove traffic traverses it "
            "or that scrubbing is active."
        )

    return {
        "provider": provider,
        "configured": selected,
        "state": state,
        "integration_mode": "not_connected",
        "supported_protocols": protocols,
        "traffic_rerouting_enabled": False,
        "traffic_path_verified": False,
        "provider_telemetry_verified": False,
        "scrubbing_confirmed": False,
        "production_ready": False,
        "blockers": blockers,
        "note": note,
    }
