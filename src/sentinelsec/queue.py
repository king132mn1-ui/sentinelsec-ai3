from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
from typing import Any


def task_id(program_id: str) -> str:
    return "task-" + sha256(program_id.encode("utf-8")).hexdigest()[:16]


def enqueue_candidates(programs: list[Any], state: dict[str, Any]) -> int:
    queue = state.setdefault("task_queue", [])
    existing = {item.get("task_id") for item in queue if isinstance(item, dict)}
    added = 0
    for program in sorted(programs, key=lambda item: float(item.max_bounty_usd or 0), reverse=True):
        identifier = task_id(str(program.program_id))
        if identifier in existing:
            continue
        repository_urls = list(getattr(program, "repository_urls", []) or [])
        queue.append(
            {
                "task_id": identifier,
                "program_id": str(program.program_id),
                "program_name": str(program.name),
                "program_url": str(program.url),
                "repository_urls": repository_urls,
                "repository_url": repository_urls[0] if repository_urls else "",
                "max_bounty_usd": program.max_bounty_usd,
                "priority": float(program.max_bounty_usd or 0),
                "status": "awaiting_authorization",
                "attempts": 0,
                "authorization_confirmed": False,
                "source_commit_sha": "",
                "official_scope_url": str(program.url),
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        existing.add(identifier)
        added += 1
    queue.sort(key=lambda item: float(item.get("priority", 0)), reverse=True)
    return added


def _task_repository_url(item: dict[str, Any]) -> str:
    direct = str(item.get("repository_url") or "").strip()
    if direct:
        return direct
    urls = item.get("repository_urls")
    if isinstance(urls, list):
        for url in urls:
            if str(url).strip():
                return str(url).strip()
    return ""


def next_authorized_task(state: dict[str, Any]) -> dict[str, Any] | None:
    for item in state.get("task_queue", []):
        if (
            item.get("status") in {"authorized", "retryable"}
            and item.get("authorization_confirmed") is True
            and _task_repository_url(item)
            and item.get("source_commit_sha")
            and item.get("official_scope_url")
        ):
            # Normalize legacy queue rows that only stored the plural field.
            item["repository_url"] = _task_repository_url(item)
            return item
    return None


def mark_task(state: dict[str, Any], identifier: str, status: str, **extra: Any) -> None:
    for item in state.get("task_queue", []):
        if item.get("task_id") == identifier:
            item.update({"status": status, "updated_at": datetime.now(timezone.utc).isoformat(), **extra})
            return
    raise KeyError(identifier)
