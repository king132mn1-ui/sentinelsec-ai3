from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_EVENT_LOG_BYTES = 2 * 1024 * 1024
_LOCK = threading.Lock()


def log_event(kind: str, details: dict[str, Any] | None = None, path: str | Path = "data/events.jsonl") -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    event = {
        "at": datetime.now(timezone.utc).isoformat(),
        "kind": str(kind)[:100],
        "details": details or {},
    }
    line = json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n"
    with _LOCK:
        try:
            if target.exists() and target.stat().st_size + len(line.encode("utf-8")) > MAX_EVENT_LOG_BYTES:
                rotated = target.with_suffix(target.suffix + ".1")
                try:
                    rotated.unlink()
                except FileNotFoundError:
                    pass
                os.replace(target, rotated)
            with target.open("a", encoding="utf-8") as stream:
                stream.write(line)
                stream.flush()
        except OSError:
            # Logging failure must not change discovery or audit results.
            return
