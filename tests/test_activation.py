"""Activation regressions: exact-repo extraction, queue backfill, audit persistence.

Covers the three defects that left autonomous operation idle:
- Immunefi ``assets`` repositories were never extracted, and organisation-root
  GitHub URLs were treated as repositories.
- Discovery only queued *unseen* programs, so candidates recorded in an early
  run (16 seen, 0 queued in production) could never enter the queue later.
- Authorized audits wrote only local artifacts; nothing reached Supabase.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

from sentinelsec.discovery import (
    exact_github_repository_urls,
    extract_scope_assets,
    normalize_entry,
    normalize_github_repository_url,
)
from sentinelsec.queue import eligible_for_queue, enqueue_candidates, queue_candidates, task_id


def _program(program_id="demo", bounty=5000, repos=None, kyc=False, invite=False):
    return SimpleNamespace(
        program_id=program_id,
        name="Demo",
        url="https://immunefi.com/bug-bounty/demo",
        max_bounty_usd=bounty,
        kyc_required=kyc,
        invite_only=invite,
        repository_urls=repos or [],
    )


# --- exact repository extraction -------------------------------------------------


def test_org_root_github_url_is_not_an_exact_repository():
    assert normalize_github_repository_url("https://github.com/Metricxyz/") is None
    assert normalize_github_repository_url("https://github.com/Metricxyz") is None
    assert normalize_github_repository_url("https://github.com/lidofinance/lend-markets") == "https://github.com/lidofinance/lend-markets"
    assert normalize_github_repository_url("https://github.com/lidofinance/lend-markets.git") == "https://github.com/lidofinance/lend-markets"
    assert exact_github_repository_urls(["https://github.com/org/", "https://github.com/a/b", "https://github.com/a/b"]) == ["https://github.com/a/b"]


def test_assets_repositories_are_extracted_smart_contracts_first():
    item = {
        "slug": "lido-lend",
        "name": "Lido Lend",
        "maxBounty": 2000000,
        "launchDate": "2026-11-27",
        "kycRequired": False,
        "inviteOnly": False,
        "assets": [
            {"type": "website", "url": "https://docs.lido.fi/lend/deployed-contracts/"},
            {"type": "smart_contract", "url": "https://github.com/lidofinance/lend-markets"},
            {"type": "smart_contract", "url": "https://github.com/lidofinance/lend"},
        ],
    }
    program = normalize_entry(item)
    assert program.repository_urls == [
        "https://github.com/lidofinance/lend-markets",
        "https://github.com/lidofinance/lend",
    ]
    assets = extract_scope_assets(item)
    assert [a["type"] for a in assets] == ["website", "smart_contract", "smart_contract"]


def test_top_level_and_asset_repositories_merge_without_duplicates():
    item = {
        "slug": "demo",
        "name": "Demo",
        "maxBounty": 1000,
        "githubUrl": "https://github.com/example/root",
        "assets": [{"type": "smart_contract", "url": "https://github.com/example/root"}],
    }
    program = normalize_entry(item)
    assert program.repository_urls == ["https://github.com/example/root"]


# --- strict eligibility + backfill -----------------------------------------------


def test_eligibility_requires_exact_repository_and_clean_flags():
    assert eligible_for_queue(_program(repos=["https://github.com/example/repo"])) is True
    assert eligible_for_queue(_program(repos=["https://github.com/example-org/"])) is False
    assert eligible_for_queue(_program(repos=[])) is False
    assert eligible_for_queue(_program(repos=["https://github.com/example/repo"], kyc=True)) is False
    assert eligible_for_queue(_program(repos=["https://github.com/example/repo"], invite=True)) is False
    assert eligible_for_queue(_program(repos=["https://github.com/example/repo"], bounty=None)) is False
    assert eligible_for_queue(_program(repos=["https://github.com/example/repo"], bounty=0)) is False


def test_seen_candidates_are_backfilled_into_queue_idempotently():
    state = {"seen_program_ids": ["demo"], "task_queue": []}
    program = _program(repos=["https://github.com/example/repo"])
    assert queue_candidates([program], state) == 1
    assert state["task_queue"][0]["task_id"] == task_id("demo")
    assert state["task_queue"][0]["repository_url"] == "https://github.com/example/repo"
    # Second run: no duplicate.
    assert queue_candidates([program], state) == 0
    assert len(state["task_queue"]) == 1


def test_existing_task_for_program_blocks_duplicate_even_with_other_id():
    state = {"task_queue": [{"task_id": "task-legacy", "program_id": "demo", "status": "awaiting_authorization"}]}
    assert queue_candidates([_program(repos=["https://github.com/example/repo"])], state) == 0
    assert len(state["task_queue"]) == 1


def test_enqueue_never_selects_org_root_as_task_repository():
    state = {"task_queue": []}
    program = _program(repos=["https://github.com/example-org/", "https://github.com/example/repo"])
    enqueue_candidates([program], state)
    task = state["task_queue"][0]
    assert task["repository_url"] == "https://github.com/example/repo"
    assert task["repository_urls"][0] == "https://github.com/example/repo"


# --- audit persistence ------------------------------------------------------------


def test_persist_audit_writes_execution_unconfirmed_finding_and_task(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_SERVICE_ROLE_KEY", "server-test")
    from sentinelsec.supabase_store import SupabaseStore

    store = SupabaseStore()
    calls = []
    stored_state = {
        "schema_version": 3,
        "task_queue": [
            {
                "task_id": task_id("lido-lend"),
                "program_id": "lido-lend",
                "status": "awaiting_authorization",
                "priority": 2000000,
                "attempts": 0,
                "repository_url": "https://github.com/lidofinance/lend-markets",
                "repository_urls": ["https://github.com/lidofinance/lend-markets"],
                "official_scope_url": "https://immunefi.com/bug-bounty/lido-lend",
                "source_commit_sha": "",
            }
        ],
    }

    def fake_request(method, table, **kwargs):
        calls.append((method, table, kwargs))
        if method == "GET" and table == "sentinel_state":
            return [{"payload": stored_state}]
        return [kwargs.get("body", {})]

    monkeypatch.setattr(store, "_request", fake_request)
    summary = {
        "created_at": "2026-12-25T18:30:00+00:00",
        "repository_url": "https://github.com/lidofinance/lend-markets",
        "commit_hash": "a" * 40,
        "scope_url": "https://immunefi.com/bug-bounty/lido-lend",
        "solidity_file_count": 42,
        "build_checks_enabled": False,
        "limitations": ["scanner output is not proof"],
        "results": [
            {"command": ["slither", "."], "status": "completed_with_findings", "exit_code": 1, "finding_count": 3},
            {"command": ["forge", "test"], "status": "not_applicable", "exit_code": None},
        ],
    }
    execution_id = store.persist_audit(summary, "lido-lend")

    writes = [(table, kwargs.get("body", {})) for method, table, kwargs in calls if method == "POST"]
    tables = {table for table, _ in writes}
    assert {"sentinel_executions", "sentinel_findings", "sentinel_tasks", "sentinel_state", "sentinel_events"} <= tables
    execution = next(body for table, body in writes if table == "sentinel_executions")
    assert execution["execution_id"] == execution_id
    assert execution["status"] == "completed_with_findings"
    assert execution["payload"]["finding_count"] == 3
    finding = next(body for table, body in writes if table == "sentinel_findings")
    assert finding["status"] == "detected"
    assert finding["payload"]["confirmation_status"] == "scanner_output_unconfirmed"
    task_row = next(body for table, body in writes if table == "sentinel_tasks")
    assert task_row["status"] == "review_completed_with_findings"
    assert task_row["payload"]["source_commit_sha"] == "a" * 40
    assert task_row["payload"]["last_finding_count"] == 3
    state_row = next(body for table, body in writes if table == "sentinel_state")
    assert state_row["payload"]["task_queue"][0]["status"] == "review_completed_with_findings"


def test_discover_command_backfills_seen_program_with_exact_repo(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SENTINELSEC_REQUIRE_CLOUD", "1")
    config = tmp_path / "settings.json"
    config.write_text(json.dumps({"source_name": "test", "feed_url": "https://example.invalid/feed"}), encoding="utf-8")
    program = _program(program_id="p-9", bounty=2500, repos=["https://github.com/example/repo"])
    program.to_dict = lambda: {"program_id": "p-9", "name": "Demo", "chains": []}
    program.launch_date = ""
    program.eligibility = "candidate_requires_official_verification"
    cloud_state = {
        "schema_version": 3,
        "seen_program_ids": ["p-9"],
        "program_history": {},
        "task_queue": [],
    }

    class StoreStub:
        configured = True

        def load_state(self):
            return cloud_state

        def persist_discovery(self, programs, state):
            self.persisted = (programs, state)

    store = StoreStub()
    monkeypatch.setattr("sentinelsec.cli.SupabaseStore", lambda: store)
    monkeypatch.setattr("sentinelsec.cli.discover", lambda settings: [program])
    monkeypatch.setattr("sentinelsec.cli.send_webhook", lambda *args, **kwargs: {"status": "not_configured"})
    monkeypatch.setattr("sentinelsec.cli.log_event", lambda *args, **kwargs: None)

    from sentinelsec.cli import main

    code = main([
        "discover",
        "--config", str(config),
        "--state", str(tmp_path / "state.json"),
        "--output", str(tmp_path / "candidates.json"),
    ])
    assert code == 0
    out = capsys.readouterr().out
    assert "new: 0" in out and "queued: 1" in out
    assert store.persisted[1]["last_run"]["queue_added"] == 1
    assert len(store.persisted[1]["task_queue"]) == 1
    assert store.persisted[1]["task_queue"][0]["program_id"] == "p-9"
