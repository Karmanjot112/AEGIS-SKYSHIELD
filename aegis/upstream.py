"""Truthful upstream DDoS integration state."""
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
    provider = _clean_provider(os.getenv("AEGIS_UPSTREAM_PROVIDER", "none"))
    selected = provider != "none"
    blockers = [] if not selected else [
        "Provider-specific integration checks are required.",
        "Provider configuration does not by itself prove live traffic traversal or active mitigation.",
    ]
    if not selected:
        blockers = [
            "No upstream DDoS provider is configured.",
            "Select a provider/product that protects the required protocols and ports.",
        ]
    return {
        "provider": provider,
        "configured": selected,
        "state": "provider_required" if not selected else "integration_required",
        "integration_mode": "not_connected",
        "supported_protocols": list(PROVIDER_PROTOCOLS.get(provider, ())),
        "traffic_rerouting_enabled": False,
        "traffic_path_verified": False,
        "provider_telemetry_verified": False,
        "scrubbing_confirmed": False,
        "production_ready": False,
        "blockers": blockers,
        "note": (
            "No upstream provider is configured; local VPS software cannot prevent uplink saturation."
            if not selected else
            "A provider is selected, but traffic traversal and provider-side mitigation are not verified."
        ),
    }
