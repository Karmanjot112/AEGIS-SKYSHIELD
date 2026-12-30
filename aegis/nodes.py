"""Persistent node registry with per-node credentials and replay-resistant heartbeats."""
import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock

_nodes = {}
_lock = RLock()
_nonces = {}


def _registry_path():
    return Path(os.getenv("AEGIS_STATE_DIR", "/var/lib/aegis-skyshield")) / "nodes.json"


def _load():
    path = _registry_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            _nodes.update(data)
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        raise RuntimeError("Node registry is unreadable; inspect nodes.json before continuing")


def _save():
    path = _registry_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(_nodes, indent=2, sort_keys=True), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def _credentials_path():
    return _registry_path().with_name("node_credentials.json")


def _load_credentials():
    path = _credentials_path()
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise RuntimeError("Node credentials file is invalid")
        return value
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raise RuntimeError("Node credentials are unreadable; refusing shared-secret fallback")


def _save_credentials(value):
    path = _credentials_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(value, indent=2, sort_keys=True), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def enroll_node(node_id: str, role: str = "slave") -> dict:
    if not node_id or len(node_id) > 128 or not all(c.isalnum() or c in "_.:-" for c in node_id):
        raise ValueError("Invalid node ID")
    if role not in {"master", "slave"}:
        raise ValueError("Invalid node role")
    with _lock:
        credentials = _load_credentials()
        if node_id in credentials:
            raise ValueError("Node is already enrolled; revoke it before re-enrolling")
        secret = secrets.token_urlsafe(48)
        credentials[node_id] = {"secret": secret, "role": role, "created_at": datetime.now(timezone.utc).isoformat(), "revoked": False}
        _save_credentials(credentials)
        return {"node_id": node_id, "role": role, "secret": secret, "status": "enrolled"}


def revoke_node(node_id: str) -> bool:
    with _lock:
        credentials = _load_credentials()
        if node_id not in credentials or credentials[node_id].get("revoked"):
            return False
        credentials[node_id]["revoked"] = True
        credentials[node_id]["secret"] = ""
        credentials[node_id]["revoked_at"] = datetime.now(timezone.utc).isoformat()
        _save_credentials(credentials)
        return True


def _secret_for(node_id: str):
    credentials = _load_credentials()
    entry = credentials.get(node_id)
    if entry is not None:
        if entry.get("revoked") or not entry.get("secret"):
            return ""
        return entry["secret"]
    # Transitional compatibility for existing deployments. Remove the shared token
    # after every node has been individually enrolled and configured.
    return os.getenv("AEGIS_NODE_SHARED_TOKEN", "")


def node_role_allowed(node_id: str, role: str) -> bool:
    """Enforce the role assigned at enrollment; legacy nodes remain transitional."""
    try:
        entry = _load_credentials().get(node_id)
    except RuntimeError:
        return False
    if entry is None:
        return True
    return not entry.get("revoked") and entry.get("role") == role


def heartbeat(node_id: str, role: str, capabilities: list[str] | None = None):
    if role not in {"master", "slave"}:
        raise ValueError("Invalid node role")
    if not node_id or len(node_id) > 128:
        raise ValueError("Invalid node id")
    with _lock:
        if not _nodes:
            _load()
        item = {"node_id": node_id, "role": role, "capabilities": capabilities or [],
                "last_seen": datetime.now(timezone.utc).isoformat(), "status": "online"}
        _nodes[node_id] = item
        _save()
        return dict(item)


def list_nodes():
    with _lock:
        if not _nodes:
            _load()
        return [dict(v) for v in _nodes.values()]


def _nonce_path():
    return _registry_path().with_name("node_nonces.json")


def verify_signed_heartbeat(node_id: str, timestamp: str, nonce: str, body: bytes, signature: str, now=None):
    secret = _secret_for(node_id)
    if len(secret) < 32:
        return False
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    now = int(time.time() if now is None else now)
    if abs(now - ts) > 60 or not nonce or len(nonce) > 128:
        return False
    message = timestamp.encode() + b"\n" + nonce.encode() + b"\n" + node_id.encode() + b"\n" + body
    expected = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature or ""):
        return False
    with _lock:
        path = _nonce_path()
        try:
            try:
                persisted = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(persisted, dict):
                    return False
            except FileNotFoundError:
                persisted = {}
            cutoff = now - 120
            persisted = {key: int(seen) for key, seen in persisted.items()
                         if isinstance(seen, (int, float)) and int(seen) >= cutoff}
            replay_key = f"{node_id}:{nonce}"
            if replay_key in persisted:
                return False
            persisted[replay_key] = now
            if len(persisted) > 10000:
                persisted = dict(sorted(persisted.items(), key=lambda item: item[1])[-10000:])
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(persisted, sort_keys=True), encoding="utf-8")
            os.chmod(tmp, 0o600)
            tmp.replace(path)
            _nonces[(node_id, nonce)] = now
        except (OSError, ValueError, TypeError, RuntimeError):
            return False
    return True
