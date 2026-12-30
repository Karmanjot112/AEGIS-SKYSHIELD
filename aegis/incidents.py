"""Bounded, privacy-conscious local incident history."""
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock

_lock = RLock()
_MAX_RECORDS = 1000


def _path() -> Path:
    return Path(os.getenv("AEGIS_STATE_DIR", "/var/lib/aegis-skyshield")) / "incidents.jsonl"


def record_incident(kind: str, level: str, signals: list[str] | None = None) -> dict:
    if kind not in {"host_network", "application_traffic"}:
        raise ValueError("Unsupported incident kind")
    if level not in {"warning", "critical"}:
        raise ValueError("Unsupported incident level")
    clean_signals = [str(item)[:80] for item in (signals or [])[:32]]
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "kind": kind,
        "level": level,
        "signals": clean_signals,
    }
    path = _path()
    with _lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        existing = []
        try:
            with path.open("r", encoding="utf-8") as stream:
                existing = stream.readlines()[-(_MAX_RECORDS - 1):]
        except FileNotFoundError:
            pass
        tmp = path.with_suffix(".jsonl.tmp")
        with tmp.open("w", encoding="utf-8") as stream:
            stream.writelines(existing)
            stream.write(json.dumps(record, sort_keys=True) + "\n")
        os.chmod(tmp, 0o600)
        tmp.replace(path)
    return record


def list_incidents(limit: int = 100) -> list[dict]:
    limit = max(1, min(int(limit), 200))
    path = _path()
    with _lock:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()[-limit:]
        except FileNotFoundError:
            return []
    result = []
    for line in lines:
        try:
            item = json.loads(line)
        except (TypeError, ValueError):
            continue
        if isinstance(item, dict):
            result.append(item)
    return result
