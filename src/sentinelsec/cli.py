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
from sentinelsec.queue import enqueue_candidates, mark_task, next_authorized_task
from sentinelsec.state import changed, load_state, mark_seen, record_history, save_state, unseen
from sentinelsec.supabase_store import SupabaseStore, SupabaseUnavailable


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
    queue_added = enqueue_candidates(fresh, state)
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


def audit_command(args):
    summary = run_source_review(
        args.source,
        args.report_dir,
        args.scope_url,
        args.confirm_authorization,
        args.repository_url,
        args.run_build_checks,
    )
    log_event("audit.completed", {"commit_hash": summary.get("commit_hash", ""), "report_dir": str(args.report_dir)})
    print(f"Report written to {args.report_dir}")
    return 0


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
    audit_parser.add_argument("--confirm-authorization", action="store_true")
    audit_parser.add_argument(
        "--run-build-checks",
        action="store_true",
        help="Run Cargo/Forge/Anchor builds and tests; use only in a disposable environment without secrets.",
    )
    audit_parser.add_argument("--report-dir", default="reports/audit")
    audit_parser.set_defaults(func=audit_command)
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
