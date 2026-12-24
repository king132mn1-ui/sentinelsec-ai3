import json
from pathlib import Path
from typing import Any


def load_state(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    if not target.exists():
        return {"schema_version": 2, "seen_program_ids": [], "program_history": {}, "last_run_utc": None}
    data = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") not in {1, 2}:
        raise ValueError("Unsupported state file format")
    data.setdefault("seen_program_ids", [])
    data.setdefault("program_history", {})
    data.setdefault("last_run_utc", None)
    data["schema_version"] = 2
    return data


def save_state(path: str | Path, state: dict[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def unseen(programs: list[Any], state: dict[str, Any]) -> list[Any]:
    seen = set(state.get("seen_program_ids", []))
    return [program for program in programs if program.program_id not in seen]


def mark_seen(programs: list[Any], state: dict[str, Any]) -> None:
    state["seen_program_ids"] = sorted(set(state.get("seen_program_ids", [])) | {p.program_id for p in programs})
    history = state.setdefault("program_history", {})
    for program in programs:
        history[program.program_id] = {
            "program_id": program.program_id,
            "name": program.name,
            "program_url": program.url,
            "max_bounty_usd": program.max_bounty_usd,
            "launch_date": program.launch_date,
            "kyc_required": program.kyc_required,
            "invite_only": program.invite_only,
            "eligibility": program.eligibility,
        }
