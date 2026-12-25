from __future__ import annotations

import json

from sentinelsec.supabase_store import SupabaseStore


def test_publishable_key_is_not_treated_as_privileged(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co/rest/v1")
    monkeypatch.setenv("SUPABASE_KEY", "sb_publishable_test")
    monkeypatch.delenv("SUPABASE_SERVICE_ROLE_KEY", raising=False)
    result = SupabaseStore().status()
    assert result["configured"] is False
    assert result["status"] == "needs_server_key"
    assert result["publishable_key_configured"] is True


def test_state_round_trip_uses_server_key(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co/rest/v1")
    monkeypatch.setenv("SUPABASE_SERVICE_ROLE_KEY", "server-test")
    store = SupabaseStore()
    calls = []

    def fake_request(method, table, **kwargs):
        calls.append((method, table, kwargs))
        if method == "GET":
            return [{"payload": {"schema_version": 3, "active_task_id": "task-1"}}]
        return [{"state_key": "application"}]

    monkeypatch.setattr(store, "_request", fake_request)
    state = {"schema_version": 3, "active_task_id": "task-1"}
    store.save_state(state)
    assert store.load_state() == state
    assert calls[0][0:2] == ("POST", "sentinel_state")
    assert calls[1][0:2] == ("GET", "sentinel_state")
    assert calls[0][2]["body"]["payload"] == state


def test_discovery_snapshot_persists_programs_queue_execution_state_and_event(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_SERVICE_ROLE_KEY", "server-test")
    store = SupabaseStore()
    calls = []

    def fake_request(method, table, **kwargs):
        calls.append((method, table, kwargs))
        return [kwargs.get("body", {})]

    monkeypatch.setattr(store, "_request", fake_request)
    state = {
        "schema_version": 3,
        "seen_program_ids": ["p-1"],
        "program_history": {},
        "last_run_utc": "2026-12-25T00:00:00+00:00",
        "last_run": {"status": "success", "candidate_count": 1, "new_count": 1, "queue_added": 1},
        "task_queue": [{"task_id": "task-1", "priority": 99.5, "status": "awaiting_authorization"}],
    }
    store.persist_discovery([{"program_id": "p-1", "name": "Example"}], state)

    writes = [(method, table, kwargs.get("body", {})) for method, table, kwargs in calls]
    assert {table for method, table, _ in writes if method == "POST"} == {
        "sentinel_programs", "sentinel_tasks", "sentinel_executions", "sentinel_state", "sentinel_events"
    }
    task = next(body for _, table, body in writes if table == "sentinel_tasks")
    assert task["task_id"] == "task-1"
    assert task["priority"] == 99
    state_row = next(body for _, table, body in writes if table == "sentinel_state")
    assert state_row["payload"] == state
    event = next(body for _, table, body in writes if table == "sentinel_events")
    assert event["kind"] == "discovery.completed"


def test_findings_and_execution_reads_use_allowlisted_tables(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_SERVICE_ROLE_KEY", "server-test")
    store = SupabaseStore()
    calls = []
    finding = {"finding_id": "F-1", "status": "detected", "severity": "low"}

    def fake_request(method, table, **kwargs):
        calls.append((method, table, kwargs))
        if method == "GET" and table == "sentinel_findings":
            return [{"payload": finding}]
        if method == "GET" and table == "sentinel_executions":
            return [{"execution_id": "run-1", "status": "success"}]
        return [kwargs.get("body", {})]

    monkeypatch.setattr(store, "_request", fake_request)
    store.upsert_finding(finding)
    assert store.list_findings() == [finding]
    assert store.list_executions()[0]["execution_id"] == "run-1"
    assert {table for _, table, _ in calls} == {"sentinel_findings", "sentinel_executions"}
    assert calls[0][2]["body"]["payload"] == finding


def test_table_allowlist_rejects_untrusted_table_names(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_SERVICE_ROLE_KEY", "server-test")
    store = SupabaseStore()
    try:
        store.list_rows("sentinel_programs?select=*;drop table users")
    except ValueError as exc:
        assert "unsupported table" in str(exc)
    else:
        raise AssertionError("untrusted table name was accepted")
