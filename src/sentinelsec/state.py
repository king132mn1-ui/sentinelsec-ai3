from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any


def _default_state() -> dict[str, Any]:
    return {
        "schema_version": 3,
        "seen_program_ids": [],
        "program_history": {},
        "last_run_utc": None,
        "task_queue": [],
        "active_task_id": None,
    }


def _load_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    original_schema_version = data.get("schema_version") if isinstance(data, dict) else None
    if not isinstance(data, dict) or original_schema_version not in {1, 2, 3}:
        raise ValueError("Unsupported state file format")
    data.setdefault("seen_program_ids", [])
    data.setdefault("program_history", {})
    data.setdefault("last_run_utc", None)
    data.setdefault("task_queue", [])
    data.setdefault("active_task_id", None)
    if not isinstance(data["seen_program_ids"], list) or not all(isinstance(item, str) for item in data["seen_program_ids"]):
        raise ValueError("State seen_program_ids must be a list of strings")
    if not isinstance(data["program_history"], dict) or not all(
        isinstance(key, str) and isinstance(value, dict) for key, value in data["program_history"].items()
    ):
        raise ValueError("State program_history must map program IDs to objects")
    if data["last_run_utc"] is not None and not isinstance(data["last_run_utc"], str):
        raise ValueError("State last_run_utc must be a string or null")
    if not isinstance(data["task_queue"], list) or not all(isinstance(item, dict) for item in data["task_queue"]):
        raise ValueError("State task_queue must be a list of objects")
    if data["active_task_id"] is not None and not isinstance(data["active_task_id"], str):
        raise ValueError("State active_task_id must be a string or null")
    # Preserve the established v1 -> v2 migration contract. New state files
    # use v3 for queue fields, while already-versioned files keep their
    # schema marker when read.
    if original_schema_version == 1:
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


def _atomic_write(target: Path, content: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, target)
        try:
            directory_fd = os.open(target.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            # Directory fsync is unavailable on some supported platforms, including Windows.
            pass
    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass


def save_state(path: str | Path, state: dict[str, Any]) -> None:
    target = Path(path)
    content = (json.dumps(state, indent=2, sort_keys=True) + "\n").encode("utf-8")
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        backup = target.with_suffix(target.suffix + ".bak")
        _atomic_write(backup, target.read_bytes())
    _atomic_write(target, content)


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
        "source_name": getattr(program, "source_name", ""),
        "source_url": getattr(program, "source_url", ""),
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
