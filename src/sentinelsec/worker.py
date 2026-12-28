from __future__ import annotations

import re
import shutil
import subprocess
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Callable

from sentinelsec.queue import _task_repository_url, mark_task
from sentinelsec.state import save_state

_COMMIT_RE = re.compile(r"[0-9a-fA-F]{40}")
_TERMINAL_STATUSES = {"review_completed", "review_completed_with_findings", "closed_no_audit", "failed_permanent"}
_MAX_ATTEMPTS = 3


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_date(value: Any) -> date | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).date()
    if isinstance(value, date):
        return value
    text = str(value).strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            return date.fromisoformat(text[:10])
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).date()


def program_ended(task_or_program: dict[str, Any], today: date | None = None) -> bool:
    """True when the official feed dates show the program has ended.

    Reads ``end_date``/``evaluation_end_date`` (and feed-style
    ``endDate``/``evaluationEndDate``) from a task row or program dict. A
    program is ended once its submission ``end_date`` is in the past; the
    evaluation window only governs judging already-submitted reports and
    never re-opens submissions, so it does not keep a task auditable.
    Missing/unparseable dates are treated as not ended (unknown), never as
    proof of liveness.
    """
    if not isinstance(task_or_program, dict):
        return False
    end_raw = None
    for key in ("end_date", "endDate"):
        if task_or_program.get(key) not in (None, ""):
            end_raw = task_or_program.get(key)
            break
    end = _parse_date(end_raw)
    if end is None:
        return False
    current = today or datetime.now(timezone.utc).date()
    return end < current


def task_is_auditable(task: dict[str, Any], today: date | None = None) -> bool:
    """Claim predicate: authorized, pinned, and not ended per feed dates."""
    if program_ended(task, today=today):
        return False
    return (
        str(task.get("status")) in {"authorized", "retryable"}
        and task.get("authorization_confirmed") is True
        and bool(_task_repository_url(task))
        and bool(_COMMIT_RE.fullmatch(str(task.get("source_commit_sha", "")).strip().lower() or ""))
        and str(task.get("official_scope_url", "")).startswith("https://")
    )


def close_ended_authorized_tasks(state: dict[str, Any], today: date | None = None) -> list[str]:
    """Close authorized/retryable tasks whose program has ended.

    Defense in depth for the scheduled worker: even if a task was authorized
    while its evaluation window was still open, it must not be audited once
    the submission end date has passed. Returns the closed task IDs.
    """
    closed: list[str] = []
    for task in state.get("task_queue", []) or []:
        if not isinstance(task, dict):
            continue
        if str(task.get("status")) not in {"authorized", "retryable"}:
            continue
        if program_ended(task, today=today):
            mark_closed_no_audit(
                state,
                str(task.get("task_id", "")),
                "Program ended (feed endDate in the past); no new audit permitted.",
            )
            closed.append(str(task.get("task_id", "")))
    return closed


def validate_authorization(task: dict[str, Any], commit_sha: str, scope_url: str, deployed_note: str) -> dict[str, Any]:
    """Validate the three authorization facts for one queue task.

    Returns a verified-authorization record. Raises ValueError when any fact
    is missing or malformed. This is the ONLY path that may set
    ``authorization_confirmed`` on a task: exact repository (already on the
    task), an exact 40-char source commit, the official scope URL, and a
    note documenting how the deployed version was matched to that commit.
    """
    repository_url = _task_repository_url(task)
    if not repository_url:
        raise ValueError("task has no exact GitHub repository URL")
    commit = (commit_sha or "").strip().lower()
    if not _COMMIT_RE.fullmatch(commit):
        raise ValueError("source_commit_sha must be an exact 40-character commit SHA")
    scope = (scope_url or "").strip()
    if not scope.startswith("https://") or "immunefi.com" not in scope:
        raise ValueError("official_scope_url must be the Immunefi scope URL")
    note = (deployed_note or "").strip()
    if len(note) < 20:
        raise ValueError("deployed-version evidence note is required (min 20 chars)")
    return {
        "repository_url": repository_url,
        "source_commit_sha": commit,
        "official_scope_url": scope,
        "scope_verification_note": note,
        "scope_verification": {
            "status": "verified",
            "verified_at": _now(),
            "evidence_note": note,
        },
    }


def mark_authorized(state: dict[str, Any], task_id_value: str, verification: dict[str, Any]) -> dict[str, Any]:
    for task in state.get("task_queue", []) or []:
        if isinstance(task, dict) and str(task.get("task_id")) == task_id_value:
            if str(task.get("status")) in _TERMINAL_STATUSES:
                raise ValueError(f"task {task_id_value} is in terminal status {task.get('status')}")
            task.update(verification)
            task["status"] = "authorized"
            task["authorization_confirmed"] = True
            task["updated_at"] = _now()
            return task
    raise KeyError(task_id_value)


def mark_closed_no_audit(state: dict[str, Any], task_id_value: str, reason: str) -> dict[str, Any]:
    """Close a task without auditing (e.g. finished/ended program)."""
    for task in state.get("task_queue", []) or []:
        if isinstance(task, dict) and str(task.get("task_id")) == task_id_value:
            if str(task.get("status")) in _TERMINAL_STATUSES:
                raise ValueError(f"task {task_id_value} is in terminal status {task.get('status')}")
            task["status"] = "closed_no_audit"
            task["closure_reason"] = reason.strip()
            task["updated_at"] = _now()
            return task
    raise KeyError(task_id_value)


def fetch_exact_commit(repository_url: str, commit_sha: str, destination: Path) -> str:
    """Fetch exactly one commit into a fresh directory; return the actual SHA.

    Raises RuntimeError on any mismatch so a worker can never audit source
    that differs from the authorized commit.
    """
    destination.mkdir(parents=True, exist_ok=True)
    expected = commit_sha.strip().lower()
    if not _COMMIT_RE.fullmatch(expected):
        raise ValueError("commit_sha must be an exact 40-character SHA")
    if not repository_url.startswith("https://github.com/"):
        raise ValueError("repository_url must be an exact https://github.com/<owner>/<repo> URL")
    commands = [
        ["git", "-C", str(destination), "init", "-q"],
        ["git", "-C", str(destination), "remote", "add", "origin", repository_url],
        ["git", "-C", str(destination), "fetch", "--depth", "1", "origin", expected],
        ["git", "-C", str(destination), "checkout", "-q", "--detach", "FETCH_HEAD"],
    ]
    for command in commands:
        result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False, timeout=1800)
        if result.returncode != 0:
            raise RuntimeError(f"git fetch failed ({' '.join(command[:2])}...): {(result.stdout or '')[-500:]}")
    actual = subprocess.run(
        ["git", "-C", str(destination), "rev-parse", "HEAD"],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False, timeout=120,
    )
    actual_sha = (actual.stdout or "").strip().lower()
    if actual_sha != expected:
        raise RuntimeError(f"fetched commit mismatch: expected {expected}, got {actual_sha}")
    return actual_sha


def claim_next_task(state: dict[str, Any]) -> dict[str, Any] | None:
    """Return the highest-priority authorized task and mark it running."""
    queue = [t for t in (state.get("task_queue") or []) if isinstance(t, dict)]
    queue.sort(key=lambda t: float(t.get("priority", 0) or 0), reverse=True)
    for task in queue:
        if task_is_auditable(task):
            task["status"] = "running"
            task["updated_at"] = _now()
            state["active_task_id"] = str(task.get("task_id", ""))
            return task
    return None


def settle_task(state: dict[str, Any], task: dict[str, Any], outcome: dict[str, Any]) -> None:
    """Apply an audit outcome to the task: completed, retryable, or failed."""
    task_id_value = str(task.get("task_id", ""))
    status = str(outcome.get("status", ""))
    if status in {"review_completed", "review_completed_with_findings"}:
        mark_task(
            state, task_id_value, status,
            last_execution_id=str(outcome.get("execution_id", "")),
            last_finding_count=int(outcome.get("finding_count", 0) or 0),
            attempts=int(task.get("attempts", 0) or 0) + 1,
        )
    elif status == "retryable":
        attempts = int(task.get("attempts", 0) or 0) + 1
        if attempts >= _MAX_ATTEMPTS:
            mark_task(state, task_id_value, "failed_permanent", attempts=attempts,
                      last_error=str(outcome.get("reason", ""))[:500])
        else:
            mark_task(state, task_id_value, "retryable", attempts=attempts,
                      last_error=str(outcome.get("reason", ""))[:500])
    else:
        mark_task(state, task_id_value, "failed_permanent",
                  attempts=int(task.get("attempts", 0) or 0) + 1,
                  last_error=str(outcome.get("reason", ""))[:500])
    if state.get("active_task_id") == task_id_value:
        state["active_task_id"] = None


def process_one_task(
    state: dict[str, Any],
    work_root: Path,
    audit_runner: Callable[[dict[str, Any], Path], dict[str, Any]],
) -> dict[str, Any]:
    """Claim, fetch, audit and settle one authorized task.

    ``audit_runner(task, source_dir)`` performs the review and cloud
    persistence, returning at least ``status`` and ``finding_count``. Fetch
    failures are retryable; a fetched-commit mismatch is permanent because
    the authorized source could not be obtained exactly.
    """
    task = claim_next_task(state)
    if task is None:
        return {"status": "no_authorized_task", "processed": 0}
    repository_url = _task_repository_url(task)
    commit_sha = str(task.get("source_commit_sha", "")).strip().lower()
    destination = Path(work_root) / str(task.get("task_id", "task"))
    try:
        if destination.exists():
            shutil.rmtree(destination)
        fetch_exact_commit(repository_url, commit_sha, destination)
    except RuntimeError as exc:
        settle_task(state, task, {"status": "retryable", "reason": str(exc)})
        return {"status": "fetch_failed_retryable", "processed": 1, "task_id": str(task.get("task_id", "")), "reason": str(exc)[:300]}
    outcome = audit_runner(task, destination)
    settle_task(state, task, outcome)
    return {
        "status": str(outcome.get("status", "")),
        "processed": 1,
        "task_id": str(task.get("task_id", "")),
        "program_id": str(task.get("program_id", "")),
        "execution_id": str(outcome.get("execution_id", "")),
        "finding_count": int(outcome.get("finding_count", 0) or 0),
    }


def persist_state_safely(state: dict[str, Any], cloud: Any, state_path: str | Path) -> dict[str, Any]:
    """Persist queue state to Supabase (when configured) and the local file."""
    result: dict[str, Any] = {"cloud": "not_configured"}
    if cloud is not None and getattr(cloud, "configured", False):
        try:
            cloud.save_state(state)
            for task in state.get("task_queue", []) or []:
                if isinstance(task, dict) and task.get("task_id"):
                    cloud.upsert(
                        "sentinel_tasks",
                        {
                            "task_id": str(task["task_id"]),
                            "status": str(task.get("status", "queued")),
                            "priority": int(float(task.get("priority", 0) or 0)),
                            "payload": task,
                        },
                        "task_id",
                    )
            result["cloud"] = "persisted"
        except Exception as exc:  # surface, but still keep the local copy
            result = {"cloud": "failed", "reason": str(exc)[:300]}
    save_state(state_path, state)
    result["local_state"] = str(state_path)
    return result
