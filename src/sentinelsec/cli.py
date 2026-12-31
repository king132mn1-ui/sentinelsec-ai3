import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from sentinelsec.audit import run_source_review
from sentinelsec.discovery import discover
from sentinelsec.events import log_event
from sentinelsec.integrations import send_webhook
from sentinelsec.queue import queue_candidates
from sentinelsec.state import changed, load_state, mark_seen, record_history, save_state, unseen
from sentinelsec.supabase_store import SupabaseStore, SupabaseUnavailable
from sentinelsec.worker import (
    close_ended_authorized_tasks,
    mark_authorized,
    mark_closed_no_audit,
    persist_state_safely,
    process_one_task,
    validate_authorization,
)


def discover_command(args):
    cloud = SupabaseStore()
    require_cloud = os.getenv("SENTINELSEC_REQUIRE_CLOUD", "").strip() == "1"
    if require_cloud and not cloud.configured:
        raise SupabaseUnavailable("SENTINELSEC_REQUIRE_CLOUD=1 but SUPABASE_SERVICE_ROLE_KEY is missing")
    config_path = Path(args.config)
    settings = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(settings, dict):
        raise ValueError("Configuration file must contain a JSON object")
    programs = discover(settings)
    state = cloud.load_state() if cloud.configured else None
    if not isinstance(state, dict):
        state = load_state(args.state)
    fresh = unseen(programs, state)
    changed_programs = changed(programs, state)
    # Re-evaluate every filtered candidate on each run (not only unseen ones):
    # programs recorded as seen before the queue existed must still enter it
    # once they pass the strict eligibility gate. Deterministic task IDs and
    # program-ID dedupe keep repeated runs idempotent.
    queue_added = queue_candidates(programs, state)
    mark_seen(fresh, state)
    record_history(programs, state)
    state["last_run_utc"] = datetime.now(timezone.utc).isoformat()
    state["last_run"] = {
        "candidate_count": len(programs),
        "new_count": len(fresh),
        "changed_program_ids": [program.program_id for program in changed_programs],
        "queue_added": queue_added,
        "status": "success",
        "source_name": str(settings.get("source_name", "Immunefi")),
        "source_url": str(settings.get("feed_url", "")),
    }
    if cloud.configured:
        cloud.persist_discovery([program.to_dict() for program in programs], state)
    save_state(args.state, state)
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps([program.to_dict() for program in fresh], indent=2) + "\n", encoding="utf-8")
    log_event("discovery.completed", {"candidate_count": len(programs), "new_count": len(fresh), "changed_count": len(changed_programs)})
    print(f"Candidates: {len(programs)}; new: {len(fresh)}; changed: {len(changed_programs)}; queued: {queue_added}")
    webhook = send_webhook("sentinelsec.discovery.completed", {
        "candidate_count": len(programs),
        "new_count": len(fresh),
        "changed_count": len(changed_programs),
    })
    if webhook["status"] not in {"not_configured", "delivered"}:
        print(f"Webhook status: {webhook['status']} ({webhook.get('reason', webhook.get('http_status', 'unavailable'))})", file=sys.stderr)
    return 0


def _program_id_from_scope_url(scope_url: str) -> str:
    """Best-effort program slug from an Immunefi-style scope URL path."""
    try:
        from urllib.parse import urlsplit

        parts = [part for part in urlsplit(scope_url).path.split("/") if part]
    except ValueError:
        return ""
    if not parts:
        return ""
    return parts[-1].strip().casefold()


def _persist_audit_to_cloud(summary: dict, args) -> dict:
    """Persist one authorized local review to Supabase when configured.

    Scanner output is stored as unconfirmed (``detected``) findings, never as
    confirmed vulnerabilities. The matching queue task (deterministic ID from
    the program slug in the scope URL, when present) is updated in state and
    re-persisted so the dashboard reflects the completed cycle.

    Always returns a stable ``execution_id``: the Supabase ID when persisted,
    otherwise a deterministic local ID derived from program + commit +
    timestamp (``local-...``). This keeps ``last_execution_id`` on the task
    non-empty even when the service-role key is unavailable locally, so the
    queue state never loses the link between a task and its audit run.
    """
    program_id = (getattr(args, "program_id", "") or "").strip() or _program_id_from_scope_url(str(summary.get("scope_url") or ""))
    commit_hash = str(summary.get("commit_hash", "")).strip()
    finished_at = str(summary.get("created_at") or datetime.now(timezone.utc).isoformat())
    suffix = commit_hash[:12] if commit_hash else finished_at.replace(":", "").replace("-", "")
    local_execution_id = f"local-{program_id or 'audit'}-{suffix}-{finished_at[:19].replace(':', '').replace('-', '')}"
    cloud = SupabaseStore()
    if not cloud.configured:
        return {"status": "not_configured", "execution_id": local_execution_id}
    try:
        execution_id = cloud.persist_audit(summary, program_id)
        return {"status": "persisted", "execution_id": execution_id}
    except Exception as exc:  # keep local report authoritative; surface failure
        return {"status": "failed", "reason": str(exc)[:300], "execution_id": local_execution_id}


def audit_command(args):
    summary = run_source_review(
        args.source,
        args.report_dir,
        args.scope_url,
        args.confirm_authorization,
        args.repository_url,
        args.run_build_checks,
    )
    persistence = _persist_audit_to_cloud(summary, args)
    summary["cloud_persistence"] = persistence
    if persistence["status"] == "persisted":
        summary_path = Path(args.report_dir) / "audit-summary.json"
        try:
            summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        except OSError:
            pass
    log_event("audit.completed", {"commit_hash": summary.get("commit_hash", ""), "report_dir": str(args.report_dir)})
    print(f"Report written to {args.report_dir}")
    if persistence["status"] not in {"not_configured", "persisted"}:
        print(f"Cloud persistence: {persistence['status']} ({persistence.get('reason', '')})", file=sys.stderr)
    return 0


def _load_queue_state(args):
    cloud = SupabaseStore()
    require_cloud = os.getenv("SENTINELSEC_REQUIRE_CLOUD", "").strip() == "1"
    if require_cloud and not cloud.configured:
        raise SupabaseUnavailable("SENTINELSEC_REQUIRE_CLOUD=1 but SUPABASE_SERVICE_ROLE_KEY is missing")
    state = cloud.load_state() if cloud.configured else None
    if not isinstance(state, dict):
        state = load_state(args.state)
    return cloud, state


def authorize_command(args):
    """Record verified authorization facts for one queued program."""
    cloud, state = _load_queue_state(args)
    task = None
    for item in state.get("task_queue", []) or []:
        if isinstance(item, dict) and str(item.get("program_id")) == args.program_id:
            task = item
            break
    if task is None:
        raise KeyError(f"no queue task for program_id {args.program_id}")
    verification = validate_authorization(task, args.source_commit_sha, args.official_scope_url, args.deployed_note)
    mark_authorized(state, str(task["task_id"]), verification)
    persistence = persist_state_safely(state, cloud, args.state)
    print(f"Authorized task {task['task_id']} for {args.program_id} at {verification['source_commit_sha']} (cloud: {persistence['cloud']})")
    return 0


def close_command(args):
    """Close a queued task without auditing (finished/ended program)."""
    cloud, state = _load_queue_state(args)
    task = None
    for item in state.get("task_queue", []) or []:
        if isinstance(item, dict) and str(item.get("program_id")) == args.program_id:
            task = item
            break
    if task is None:
        raise KeyError(f"no queue task for program_id {args.program_id}")
    mark_closed_no_audit(state, str(task["task_id"]), args.reason)
    persistence = persist_state_safely(state, cloud, args.state)
    print(f"Closed task {task['task_id']} for {args.program_id}: {args.reason} (cloud: {persistence['cloud']})")
    return 0


def work_command(args):
    """Consume authorized queue tasks: fetch exact commit, audit, persist."""
    cloud, state = _load_queue_state(args)
    require_cloud = os.getenv("SENTINELSEC_REQUIRE_CLOUD", "").strip() == "1"
    work_root = Path(args.work_dir)
    work_root.mkdir(parents=True, exist_ok=True)
    # Defense in depth: close any authorized task whose program has ended
    # (feed endDate in the past) before claiming work. The evaluation window
    # for submitted reports does not make a finished program auditable.
    closed_ended = close_ended_authorized_tasks(state)
    if closed_ended:
        print(f"Closed {len(closed_ended)} ended-program task(s) without audit: {', '.join(closed_ended)}")

    def _runner(task, source_dir):
        report_dir = work_root / "reports" / str(task.get("task_id", "task"))
        summary = run_source_review(
            str(source_dir),
            str(report_dir),
            str(task.get("official_scope_url", "")),
            True,
            str(task.get("repository_url", "")),
            args.run_build_checks,
        )
        persistence = _persist_audit_to_cloud(summary, _ArgsLike(program_id=str(task.get("program_id", ""))))
        finding_count = 0
        for item in summary.get("results", []) or []:
            if isinstance(item, dict) and isinstance(item.get("finding_count"), int):
                finding_count += int(item["finding_count"])
        return {
            "status": "review_completed_with_findings" if finding_count else "review_completed",
            "finding_count": finding_count,
            "execution_id": persistence.get("execution_id", ""),
            "persistence": persistence,
        }

    results = []
    for _ in range(max(1, int(args.max_tasks))):
        outcome = process_one_task(state, work_root, _runner)
        results.append(outcome)
        if outcome.get("status") == "no_authorized_task":
            break
    persistence = persist_state_safely(state, cloud, args.state)
    processed = [r for r in results if r.get("processed")]
    print(f"Processed {len(processed)} task(s); cloud state: {persistence['cloud']}")
    for outcome in processed:
        print(f"- {outcome.get('program_id', '')} ({outcome.get('task_id', '')}): {outcome.get('status', '')} findings={outcome.get('finding_count', 0)} execution={outcome.get('execution_id', '')}")
    if require_cloud and persistence["cloud"] != "persisted":
        raise SupabaseUnavailable(f"cloud persistence failed: {persistence}")
    return 0


class _ArgsLike:
    def __init__(self, program_id: str = ""):
        self.program_id = program_id


def build_parser():
    parser = argparse.ArgumentParser(prog="sentinelsec")
    subs = parser.add_subparsers(dest="command", required=True)
    discover_parser = subs.add_parser("discover")
    discover_parser.add_argument("--config", default="config/settings.json")
    discover_parser.add_argument("--state", default="data/state.json")
    discover_parser.add_argument("--output", default="reports/candidates.json")
    discover_parser.set_defaults(func=discover_command)
    audit_parser = subs.add_parser("audit")
    audit_parser.add_argument("--source", required=True)
    audit_parser.add_argument("--scope-url", required=True)
    audit_parser.add_argument("--repository-url", default="")
    audit_parser.add_argument("--program-id", default="", help="Optional discovered program ID whose queue task should be updated after the review.")
    audit_parser.add_argument("--task-id", default="", help="Optional explicit queue task ID to update after the review.")
    audit_parser.add_argument("--confirm-authorization", action="store_true")
    audit_parser.add_argument(
        "--run-build-checks",
        action="store_true",
        help="Run Cargo/Forge/Anchor builds and tests; use only in a disposable environment without secrets.",
    )
    audit_parser.add_argument("--report-dir", default="reports/audit")
    audit_parser.set_defaults(func=audit_command)
    authorize_parser = subs.add_parser("authorize", help="Record verified authorization facts for one queued program.")
    authorize_parser.add_argument("--program-id", required=True)
    authorize_parser.add_argument("--source-commit-sha", required=True)
    authorize_parser.add_argument("--official-scope-url", required=True)
    authorize_parser.add_argument("--deployed-note", required=True, help="Evidence note: how the deployed version was matched to this exact commit.")
    authorize_parser.add_argument("--state", default="data/state.json")
    authorize_parser.set_defaults(func=authorize_command)
    close_parser = subs.add_parser("close", help="Close a queued task without auditing (finished/ended program).")
    close_parser.add_argument("--program-id", required=True)
    close_parser.add_argument("--reason", required=True)
    close_parser.add_argument("--state", default="data/state.json")
    close_parser.set_defaults(func=close_command)
    work_parser = subs.add_parser("work", help="Consume authorized queue tasks: fetch exact commit, audit locally, persist.")
    work_parser.add_argument("--state", default="data/state.json")
    work_parser.add_argument("--work-dir", default="work/queue")
    work_parser.add_argument("--max-tasks", type=int, default=1)
    work_parser.add_argument("--run-build-checks", action="store_true")
    work_parser.set_defaults(func=work_command)
    return parser


def main(argv: list[str] | None = None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        log_event("cli.error", {"command": args.command, "error": str(exc)[:1000]})
        print(f"sentinelsec: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
