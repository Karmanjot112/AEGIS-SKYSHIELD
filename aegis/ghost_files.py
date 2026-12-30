"""Ghost Files™ integrity monitor. Detects changes; never retaliates or damages the host."""
import hashlib
import json
import os
from pathlib import Path

def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()

def scan_paths(paths):
    events = []
    for root in paths:
        root = Path(root)
        if not root.exists():
            events.append({'path': str(root), 'status': 'missing'})
            continue
        candidates = [root] if root.is_file() else sorted(p for p in root.rglob('*') if p.is_file())
        for path in candidates:
            try:
                st = path.stat()
                events.append({'path': str(path), 'status': 'present', 'sha256': sha256_file(path), 'size': st.st_size, 'mtime': int(st.st_mtime)})
            except OSError as exc:
                events.append({'path': str(path), 'status': 'error', 'error': str(exc)})
    return events

def write_baseline(paths, destination: Path):
    records = scan_paths(paths)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(records, indent=2), encoding='utf-8')
    os.chmod(destination, 0o600)
    return records

def compare_baseline(baseline: Path, paths):
    previous = json.loads(baseline.read_text(encoding='utf-8'))
    old = {item['path']: item for item in previous}
    current = {item['path']: item for item in scan_paths(paths)}
    changes = []
    for name in sorted(set(old) | set(current)):
        if name not in current:
            changes.append({'path': name, 'event': 'removed'})
        elif name not in old:
            changes.append({'path': name, 'event': 'added'})
        elif old[name].get('sha256') != current[name].get('sha256'):
            changes.append({'path': name, 'event': 'modified'})
    return changes
