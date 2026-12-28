from __future__ import annotations

from datetime import date, datetime, timezone
from hashlib import sha256
from typing import Any

from sentinelsec.discovery import exact_github_repository_urls


def _feed_date(item: Any, *keys: str) -> str:
    """First non-empty feed date among ``keys`` as an ISO date string."""
    for key in keys:
        value = getattr(item, key, None)
        if value not in (None, ""):
            return str(value)
        raw = getattr(item, "raw", None)
        if isinstance(raw, dict) and raw.get(key) not in (None, ""):
            return str(raw.get(key))
    return ""


def _is_ended(end_date: str, today: date | None = None) -> bool:
    text = str(end_date or "").strip()
    if not text:
        return False
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        end = parsed.astimezone(timezone.utc).date() if parsed.tzinfo else parsed.date()
    except ValueError:
        try:
            end = date.fromisoformat(text[:10])
        except ValueError:
            return False
    current = today or datetime.now(timezone.utc).date()
    return end < current


def eligible_for_queue(program: Any) -> bool:
    """Strict gate for entering the task queue.

    A program may be queued only when the discovery filters already selected
    it (positive bounty, not KYC-required, not invite-only) *and* it declares
    at least one exact ``https://github.com/<owner>/<repo>`` repository.
    Organisation-root URLs (``https://github.com/SomeOrg/``) do not qualify.
    Queueing never implies the repository is in scope: tasks still start as
    ``awaiting_authorization`` and need official scope verification plus an
    exact deployed commit before any review can run.
    """
    if program is None:
        return False
    bounty = getattr(program, "max_bounty_usd", None)
    if bounty is None or float(bounty) <= 0:
        return False
    if getattr(program, "kyc_required", None) is True:
        return False
    if getattr(program, "invite_only", None) is True:
        return False
    # A finished/ended program (feed endDate in the past) must never enter
    # the queue. The evaluation window for already-submitted reports does
    # not reopen submissions, so it is deliberately not consulted here.
    if _is_ended(_feed_date(program, "end_date", "endDate")):
        return False
    return bool(exact_github_repository_urls(getattr(program, "repository_urls", []) or []))


def queued_program_ids(state: dict[str, Any]) -> set[str]:
    """Program IDs that already have a task row in any status (dedupe key)."""
    result: set[str] = set()
    for item in state.get("task_queue", []) or []:
        if isinstance(item, dict) and item.get("program_id"):
            result.add(str(item["program_id"]))
    return result


def queue_candidates(programs: list[Any], state: dict[str, Any]) -> int:
    """Enqueue every strictly eligible program that has no task yet.

    Unlike the legacy fresh-only path, previously seen programs are
    re-evaluated on every discovery run, so candidates recorded before the
    queue existed are not permanently skipped. Deterministic task IDs plus
    upsert-by-task_id persistence keep this idempotent.
    """
    already = queued_program_ids(state)
    pending = [p for p in programs if eligible_for_queue(p) and str(p.program_id) not in already]
    return enqueue_candidates(pending, state)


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
        # Store exact repositories first; keep any other declared URLs after
        # them for transparency, but never let a non-exact URL be selected as
        # the task repository.
        exact_urls = exact_github_repository_urls(getattr(program, "repository_urls", []) or [])
        declared_urls = [str(u).strip() for u in (getattr(program, "repository_urls", []) or []) if str(u).strip()]
        repository_urls = list(dict.fromkeys(exact_urls + declared_urls))
        queue.append(
            {
                "task_id": identifier,
                "program_id": str(program.program_id),
                "program_name": str(program.name),
                "program_url": str(program.url),
                "repository_urls": repository_urls,
                "repository_url": exact_urls[0] if exact_urls else "",
                "max_bounty_usd": program.max_bounty_usd,
                "priority": float(program.max_bounty_usd or 0),
                "status": "awaiting_authorization",
                "attempts": 0,
                "authorization_confirmed": False,
                "source_commit_sha": "",
                "official_scope_url": str(program.url),
                "end_date": _feed_date(program, "end_date", "endDate"),
                "evaluation_end_date": _feed_date(program, "evaluation_end_date", "evaluationEndDate"),
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        existing.add(identifier)
        added += 1
    queue.sort(key=lambda item: float(item.get("priority", 0)), reverse=True)
    return added


def _task_repository_url(item: dict[str, Any]) -> str:
    direct = str(item.get("repository_url") or "").strip()
    exact_direct = exact_github_repository_urls([direct]) if direct else []
    if exact_direct:
        return exact_direct[0]
    urls = item.get("repository_urls")
    if isinstance(urls, list):
        exact = exact_github_repository_urls(urls)
        if exact:
            return exact[0]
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
