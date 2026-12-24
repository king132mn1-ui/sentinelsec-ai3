import json
from pathlib import Path
from typing import Any

def load_state(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    if not target.exists(): return {"schema_version": 1, "seen_program_ids": [], "last_run_utc": None}
    data = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != 1: raise ValueError("Unsupported state file format")
    data.setdefault("seen_program_ids", []); return data

def save_state(path: str | Path, state: dict[str, Any]) -> None:
    target = Path(path); target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")

def unseen(programs: list[Any], state: dict[str, Any]) -> list[Any]:
    seen = set(state.get("seen_program_ids", [])); return [p for p in programs if p.program_id not in seen]

def mark_seen(programs: list[Any], state: dict[str, Any]) -> None:
    state["seen_program_ids"] = sorted(set(state.get("seen_program_ids", [])) | {p.program_id for p in programs})
