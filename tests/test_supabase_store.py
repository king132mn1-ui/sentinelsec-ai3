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
