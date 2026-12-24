import json
import os
from pathlib import Path
from typing import Any


def _default_state() -> dict[str, Any]:
    return {"schema_version": 2, "seen_program_ids": [], "program_history": {}, "last_run_utc": None}


def _load_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") not in {1, 2}:
        raise ValueError("Unsupported state file format")
    data.setdefault("seen_program_ids", [])
    data.setdefault("program_history", {})
    data.setdefault("last_run_utc", None)
    data["schema_version"] = 2
    return data


def load_state(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    if not target.exists():
        return _default_state()
    try:
        return _load_json(target)
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as primary_error:
        backup = target.with_suffix(target.suffix + ".bak")
        try:
            return _load_json(backup)
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as backup_error:
            raise ValueError(f"State file is corrupt and backup recovery failed: {target}") from backup_error


def save_state(path: str | Path, state: dict[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(target.suffix + ".tmp")
    temporary.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if target.exists():
        backup = target.with_suffix(target.suffix + ".bak")
        backup.write_bytes(target.read_bytes())
    os.replace(temporary, target)


def _snapshot(program: Any) -> dict[str, Any]:
    return {
        "program_id": program.program_id,
        "name": program.name,
        "program_url": program.url,
        "max_bounty_usd": program.max_bounty_usd,
        "launch_date": program.launch_date,
        "kyc_required": program.kyc_required,
        "invite_only": program.invite_only,
        "eligibility": program.eligibility,
    }


def unseen(programs: list[Any], state: dict[str, Any]) -> list[Any]:
    seen = set(state.get("seen_program_ids", []))
    return [program for program in programs if program.program_id not in seen]


def changed(programs: list[Any], state: dict[str, Any]) -> list[Any]:
    history = state.get("program_history", {})
    return [program for program in programs if program.program_id in history and history[program.program_id] != _snapshot(program)]


def record_history(programs: list[Any], state: dict[str, Any]) -> None:
    history = state.setdefault("program_history", {})
    for program in programs:
        history[program.program_id] = _snapshot(program)


def mark_seen(programs: list[Any], state: dict[str, Any]) -> None:
    state["seen_program_ids"] = sorted(set(state.get("seen_program_ids", [])) | {p.program_id for p in programs})
    record_history(programs, state)
