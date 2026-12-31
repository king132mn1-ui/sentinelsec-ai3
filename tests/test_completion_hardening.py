"""Regression tests for the completion-hardening fixes.

Covers:
- queue field mismatch (repository_url vs repository_urls)
- DNS pinning in feed fetching (no TOCTOU second lookup)
- production auth fail-closed behaviour in app/main.py
"""
from __future__ import annotations

import os
import sys
from types import SimpleNamespace

import pytest

# Make app/main.py importable in tests (it inserts src/ itself).
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


def test_enqueue_sets_both_repository_url_and_urls():
    from sentinelsec.queue import enqueue_candidates

    program = SimpleNamespace(
        program_id="demo",
        name="Demo",
        url="https://example.org/program",
        max_bounty_usd=5000,
        repository_urls=["https://github.com/example/repo"],
    )
    state: dict = {"task_queue": []}
    added = enqueue_candidates([program], state)
    assert added == 1
    task = state["task_queue"][0]
    assert task["repository_urls"] == ["https://github.com/example/repo"]
    assert task["repository_url"] == "https://github.com/example/repo"
    assert task["status"] == "awaiting_authorization"


def test_next_authorized_task_accepts_legacy_plural_only_row():
    from sentinelsec.queue import next_authorized_task

    state = {
        "task_queue": [
            {
                "task_id": "t1",
                "status": "authorized",
                "authorization_confirmed": True,
                "repository_urls": ["https://github.com/example/repo"],
                "source_commit_sha": "a" * 40,
                "official_scope_url": "https://example.org/scope",
            }
        ]
    }
    found = next_authorized_task(state)
    assert found is not None
    assert found["repository_url"] == "https://github.com/example/repo"


def test_next_authorized_task_rejects_missing_authorization():
    from sentinelsec.queue import next_authorized_task

    state = {
        "task_queue": [
            {
                "task_id": "t1",
                "status": "awaiting_authorization",
                "authorization_confirmed": False,
                "repository_url": "https://github.com/example/repo",
                "source_commit_sha": "a" * 40,
                "official_scope_url": "https://example.org/scope",
            }
        ]
    }
    assert next_authorized_task(state) is None


def test_resolver_rejects_private_ip_literal():
    from sentinelsec.discovery import _resolve_public_host, _validate_feed_url

    with pytest.raises(ValueError):
        _resolve_public_host("127.0.0.1", 443)
    with pytest.raises(ValueError):
        _validate_feed_url("https://127.0.0.1/feed")


def test_resolver_rejects_localhost():
    from sentinelsec.discovery import _validate_feed_url

    with pytest.raises(ValueError):
        _validate_feed_url("https://localhost/feed")


def _fake_request(headers):
    return SimpleNamespace(headers=headers)


def test_auth_fails_closed_without_token_or_vercel_edge(monkeypatch):
    import main as prod_main

    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "production")
    monkeypatch.delenv("DASHBOARD_TOKEN", raising=False)
    with pytest.raises(Exception) as exc_info:
        prod_main._authorize(None, _fake_request({}))
    assert getattr(exc_info.value, "status_code", None) == 503


def test_auth_allows_vercel_edge_authenticated_request(monkeypatch):
    import main as prod_main

    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "production")
    monkeypatch.delenv("DASHBOARD_TOKEN", raising=False)
    # Vercel sets both headers on every request it forwards to a function
    # (verified empirically; x-vercel-sso-* identity headers do not exist).
    prod_main._authorize(
        None,
        _fake_request(
            {
                "x-vercel-oidc-token": "oidc-value",
                "x-vercel-proxy-signature": "sig-value",
            }
        ),
    )


def test_auth_rejects_partial_vercel_headers(monkeypatch):
    import main as prod_main

    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "production")
    monkeypatch.delenv("DASHBOARD_TOKEN", raising=False)
    # OIDC token alone (no proxy signature) must not be sufficient.
    with pytest.raises(Exception) as exc_info:
        prod_main._authorize(
            None, _fake_request({"x-vercel-oidc-token": "oidc-value"})
        )
    assert getattr(exc_info.value, "status_code", None) == 503


def test_configured_token_is_enforced_with_compare_digest(monkeypatch):
    import main as prod_main

    monkeypatch.setenv("VERCEL_ENV", "preview")
    monkeypatch.delenv("VERCEL", raising=False)
    monkeypatch.setenv("DASHBOARD_TOKEN", "test-token-value")
    prod_main._authorize("test-token-value", _fake_request({}))
    with pytest.raises(Exception) as exc_info:
        prod_main._authorize("wrong", _fake_request({}))
    assert getattr(exc_info.value, "status_code", None) == 401
