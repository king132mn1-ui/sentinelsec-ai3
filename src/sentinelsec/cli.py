import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from sentinelsec.audit import run_source_review
from sentinelsec.discovery import discover
from sentinelsec.integrations import send_webhook
from sentinelsec.state import changed, load_state, mark_seen, record_history, save_state, unseen


def discover_command(args):
    settings = json.loads(Path(args.config).read_text(encoding="utf-8"))
    programs = discover(settings)
    state = load_state(args.state)
    fresh = unseen(programs, state)
    changed_programs = changed(programs, state)
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps([program.to_dict() for program in fresh], indent=2) + "\n", encoding="utf-8")
    mark_seen(fresh, state)
    record_history(programs, state)
    state["last_run_utc"] = datetime.now(timezone.utc).isoformat()
    state["last_run"] = {
        "candidate_count": len(programs),
        "new_count": len(fresh),
        "changed_program_ids": [program.program_id for program in changed_programs],
        "status": "success",
    }
    save_state(args.state, state)
    print(f"Candidates: {len(programs)}; new: {len(fresh)}; changed: {len(changed_programs)}")
    webhook = send_webhook("sentinelsec.discovery.completed", {
        "candidate_count": len(programs),
        "new_count": len(fresh),
        "changed_count": len(changed_programs),
    })
    if webhook["status"] not in {"not_configured", "delivered"}:
        print(f"Webhook status: {webhook['status']} ({webhook.get('reason', webhook.get('http_status', 'unavailable'))})")
    return 0


def audit_command(args):
    run_source_review(args.source, args.report_dir, args.scope_url, args.confirm_authorization, args.repository_url)
    print(f"Report written to {args.report_dir}")
    return 0


def main():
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
    audit_parser.add_argument("--report-dir", default="reports/audit")
    audit_parser.set_defaults(func=audit_command)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
