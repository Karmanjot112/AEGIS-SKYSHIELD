import json
from datetime import datetime, timezone
from pathlib import Path

def record_event(state_dir: Path, event: dict):
    state_dir.mkdir(parents=True, exist_ok=True)
    record = {'timestamp': datetime.now(timezone.utc).isoformat(), **event}
    with (state_dir / 'audit.jsonl').open('a', encoding='utf-8') as stream:
        stream.write(json.dumps(record, sort_keys=True) + '\n')
    return record
