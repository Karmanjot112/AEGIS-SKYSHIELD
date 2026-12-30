"""Read-only Cloudflare diagnostics for AEGIS SKYSHIELD™.

Requires a scoped API token with Zone:Read and DNS:Read permissions. This
module never edits DNS, changes proxy settings, or claims that an attack is
being mitigated. It only reports the proxy state Cloudflare returns.
"""
import os
from typing import Any

import httpx

API = "https://api.cloudflare.com/client/v4"
TIMEOUT = httpx.Timeout(12.0, connect=5.0)
MAX_PAGES = 20


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "Accept": "application/json"}


async def _get(client: httpx.AsyncClient, path: str, token: str, params=None) -> dict:
    response = await client.get(f"{API}{path}", headers=_headers(token), params=params)
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict) or not payload.get("success"):
        raise RuntimeError("Cloudflare API returned an unsuccessful response")
    return payload


async def account_zones():
    token = os.getenv("CLOUDFLARE_API_TOKEN", "").strip()
    if not token:
        return {"configured": False, "zones": []}
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        payload = await _get(client, "/zones", token, {"per_page": 50, "page": 1})
    zones = payload.get("result") or []
    return {
        "configured": True,
        "zones": [
            {"id": z.get("id"), "name": z.get("name"), "status": z.get("status")}
            for z in zones if isinstance(z, dict)
        ],
    }


def summarize_dns_records(records: list[dict[str, Any]]) -> dict:
    """Summarize only web-proxyable records; never return origin IP contents."""
    web_records = []
    for record in records:
        if not isinstance(record, dict):
            continue
        record_type = str(record.get("type", "")).upper()
        if record_type not in {"A", "AAAA", "CNAME"}:
            continue
        name = record.get("name")
        if not isinstance(name, str) or not name:
            continue
        web_records.append({
            "name": name,
            "type": record_type,
            "proxied": record.get("proxied") is True,
        })
    proxied = [r for r in web_records if r["proxied"]]
    dns_only = [r for r in web_records if not r["proxied"]]
    return {
        "web_record_count": len(web_records),
        "proxied_record_count": len(proxied),
        "dns_only_record_count": len(dns_only),
        "proxied_records": proxied[:200],
        "dns_only_records": dns_only[:200],
    }


async def cloudflare_protection_status() -> dict:
    """Inspect Cloudflare zones and proxied web DNS records, without mutations."""
    token = os.getenv("CLOUDFLARE_API_TOKEN", "").strip()
    if not token:
        return {
            "provider": "cloudflare",
            "configured": False,
            "state": "token_required",
            "zone_count": 0,
            "zones": [],
            "scrubbing_confirmed": False,
            "traffic_path_verified": False,
            "note": "Cloudflare API token is not configured. No provider status has been checked.",
            "required_token_permissions": ["Zone:Read", "DNS:Read"],
        }

    requested_zone = os.getenv("AEGIS_CLOUDFLARE_ZONE_ID", "").strip()
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            zones_payload = await _get(client, "/zones", token, {"per_page": 50, "page": 1})
            all_zones = [z for z in (zones_payload.get("result") or []) if isinstance(z, dict)]
            if requested_zone:
                all_zones = [z for z in all_zones if z.get("id") == requested_zone]
                if not all_zones:
                    return {
                        "provider": "cloudflare", "configured": True,
                        "state": "zone_not_found_or_not_authorized", "zone_count": 0,
                        "zones": [], "scrubbing_confirmed": False,
                        "traffic_path_verified": False,
                        "note": "The configured zone ID was not returned for this token. Check the zone ID and token scope.",
                        "required_token_permissions": ["Zone:Read", "DNS:Read"],
                    }

            summaries = []
            for zone in all_zones[:100]:
                zone_id = zone.get("id")
                if not isinstance(zone_id, str) or not zone_id:
                    continue
                records = []
                for page in range(1, MAX_PAGES + 1):
                    dns_payload = await _get(
                        client, f"/zones/{zone_id}/dns_records", token,
                        {"per_page": 100, "page": page},
                    )
                    records.extend(
                        r for r in (dns_payload.get("result") or []) if isinstance(r, dict)
                    )
                    info = dns_payload.get("result_info") or {}
                    total_pages = info.get("total_pages", page)
                    if page >= total_pages or not dns_payload.get("result"):
                        break
                summaries.append({
                    "id": zone_id,
                    "name": zone.get("name"),
                    "zone_status": zone.get("status"),
                    **summarize_dns_records(records),
                })

        proxied_count = sum(z["proxied_record_count"] for z in summaries)
        dns_only_count = sum(z["dns_only_record_count"] for z in summaries)
        state = "proxy_records_found" if proxied_count else "no_proxied_web_records"
        return {
            "provider": "cloudflare",
            "configured": True,
            "state": state,
            "zone_count": len(summaries),
            "proxied_record_count": proxied_count,
            "dns_only_record_count": dns_only_count,
            "zones": summaries,
            "traffic_path_verified": False,
            "provider_telemetry_verified": False,
            "scrubbing_confirmed": False,
            "note": (
                "Cloudflare reports these DNS records as proxied. This is configuration evidence, "
                "not proof that live traffic traverses Cloudflare or that an attack is currently being mitigated. "
                "Ordinary proxy coverage is for supported HTTP/HTTPS traffic only."
            ),
            "required_token_permissions": ["Zone:Read", "DNS:Read"],
        }
    except (httpx.HTTPError, ValueError, RuntimeError, KeyError, TypeError):
        return {
            "provider": "cloudflare",
            "configured": True,
            "state": "api_check_failed",
            "zone_count": 0,
            "zones": [],
            "scrubbing_confirmed": False,
            "traffic_path_verified": False,
            "note": "Cloudflare API check failed. Verify token validity, Zone:Read and DNS:Read permissions, zone scope, and connectivity.",
            "required_token_permissions": ["Zone:Read", "DNS:Read"],
        }
