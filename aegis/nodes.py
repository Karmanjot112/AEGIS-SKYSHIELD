from datetime import datetime, timezone
from threading import RLock

_nodes = {}
_lock = RLock()

def heartbeat(node_id: str, role: str, capabilities: list[str] | None = None):
    if role not in {'master', 'slave'}: raise ValueError('Invalid node role')
    with _lock:
        _nodes[node_id] = {'node_id': node_id, 'role': role, 'capabilities': capabilities or [], 'last_seen': datetime.now(timezone.utc).isoformat(), 'status': 'online'}
        return dict(_nodes[node_id])

def list_nodes():
    with _lock: return [dict(v) for v in _nodes.values()]
