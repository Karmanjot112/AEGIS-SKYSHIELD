"""TLS-required Master heartbeat client for Slave nodes."""
import asyncio
import json
import os
import signal
from urllib.parse import urlparse

import httpx

from aegis.node_auth import sign_heartbeat


def configuration():
    master_url = os.getenv("AEGIS_MASTER_URL", "").strip().rstrip("/")
    node_id = os.getenv("AEGIS_NODE_ID", "").strip()
    secret = os.getenv("AEGIS_NODE_SHARED_TOKEN", "")
    if urlparse(master_url).scheme != "https" or not urlparse(master_url).netloc:
        raise RuntimeError("AEGIS_MASTER_URL must be an HTTPS URL (use a private VPN or verified TLS endpoint)")
    if not node_id or len(node_id) > 128:
        raise RuntimeError("AEGIS_NODE_ID must be configured")
    if len(secret) < 32:
        raise RuntimeError("AEGIS_NODE_SHARED_TOKEN must contain at least 32 characters")
    return master_url + "/api/nodes/heartbeat", node_id, secret


async def run():
    endpoint, node_id, secret = configuration()
    interval = max(10, int(os.getenv("AEGIS_HEARTBEAT_INTERVAL", "30")))
    stopping = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stopping.set)
        except NotImplementedError:
            pass

    print("AEGIS SKYSHIELD™ Slave heartbeat client started", flush=True)
    async with httpx.AsyncClient(timeout=httpx.Timeout(10.0, connect=5.0),
                                 follow_redirects=False, verify=True) as client:
        while not stopping.is_set():
            body = json.dumps({
                "node_id": node_id,
                "role": "slave",
                "capabilities": ["host-monitoring", "signed-heartbeat"],
            }, sort_keys=True, separators=(",", ":")).encode()
            headers = sign_heartbeat(node_id, body, secret)
            try:
                response = await client.post(endpoint, content=body,
                                             headers={**headers, "Content-Type": "application/json"})
                response.raise_for_status()
                print(f"Master heartbeat accepted: HTTP {response.status_code}", flush=True)
            except (httpx.HTTPError, ValueError) as exc:
                print(f"Master heartbeat failed: {type(exc).__name__}", flush=True)
            try:
                await asyncio.wait_for(stopping.wait(), timeout=interval)
            except asyncio.TimeoutError:
                pass
    print("AEGIS SKYSHIELD™ Slave heartbeat client stopped", flush=True)


if __name__ == "__main__":
    asyncio.run(run())
