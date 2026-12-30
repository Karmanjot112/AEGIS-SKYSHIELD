"""Continuous passive host monitoring loop."""
import asyncio
import json
import os
import signal
from datetime import datetime, timezone
from pathlib import Path

from aegis.defense import HostDefense
from aegis.notifications import discord_alert

async def run():
    interval = max(5, int(os.getenv("AEGIS_MONITOR_INTERVAL", "15")))
    state_dir = Path(os.getenv("AEGIS_STATE_DIR", "/var/lib/aegis-skyshield"))
    state_dir.mkdir(parents=True, exist_ok=True)
    detector = HostDefense()
    stopping = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stopping.set)
        except NotImplementedError:
            pass
    print("AEGIS SKYSHIELD™ continuous monitor started", flush=True)
    while not stopping.is_set():
        try:
            result = detector.sample()
            record = {"timestamp": datetime.now(timezone.utc).isoformat(), **result}
            with (state_dir / "host-monitor.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
            if detector.should_alert(result):
                await discord_alert("Continuous host anomaly", json.dumps(result, sort_keys=True))
        except Exception as exc:
            # Keep the service alive; details go to journald, not the Discord channel.
            print(f"monitor sample failed: {type(exc).__name__}: {exc}", flush=True)
        try:
            await asyncio.wait_for(stopping.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass
    print("AEGIS SKYSHIELD™ monitor stopped", flush=True)

if __name__ == "__main__":
    asyncio.run(run())
