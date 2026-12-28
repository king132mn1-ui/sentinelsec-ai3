import json

import pytest

from sentinelsec.queue import task_id
from sentinelsec.worker import (
    claim_next_task,
    close_ended_authorized_tasks,
    mark_authorized,
    mark_closed_no_audit,
    program_ended,
    process_one_task,
    settle_task,
    validate_authorization,
)

COMMIT = "a" * 40
REPO = "https://github.com/example/contracts"


def _task(program_id="prog-a", status="awaiting_authorization", priority=100):
    return {
        "task_id": task_id(program_id),
        "program_id": program_id,
        "program_name": program_id,
        "repository_url": REPO,
        "repository_urls": [REPO],
        "status": status,
        "priority": priority,
        "attempts": 0,
        "authorization_confirmed": False,
        "source_commit_sha": "",
        "official_scope_url": "https://immunefi.com/bug-bounty/prog-a/",
        "updated_at": "2026-01-01T00:00:00+00:00",
    }


def _authorized_state():
    task = _task()
    state = {"schema_version": 3, "task_queue": [task], "active_task_id": None}
    verification = validate_authorization(
        task, COMMIT, "https://immunefi.com/bug-bounty/prog-a/scope/",
        "Deployed contracts page pins the proxy to this exact commit.",
    )
    mark_authorized(state, task["task_id"], verification)
    return state, task


def test_validate_authorization_requires_exact_commit_and_evidence():
    task = _task()
    with pytest.raises(ValueError):
        validate_authorization(task, "abc123", "https://immunefi.com/bug-bounty/prog-a/scope/", "Deployed page pins this commit exactly.")
    with pytest.raises(ValueError):
        validate_authorization(task, COMMIT, "https://example.com/scope/", "Deployed page pins this commit exactly.")
    with pytest.raises(ValueError):
        validate_authorization(task, COMMIT, "https://immunefi.com/bug-bounty/prog-a/scope/", "short")


def test_authorize_then_claim_marks_running():
    state, task = _authorized_state()
    assert task["status"] == "authorized"
    assert task["authorization_confirmed"] is True
    assert task["source_commit_sha"] == COMMIT
    claimed = claim_next_task(state)
    assert claimed is not None and claimed["task_id"] == task["task_id"]
    assert claimed["status"] == "running"
    assert state["active_task_id"] == task["task_id"]


def test_claim_skips_unauthorized_tasks():
    state = {"schema_version": 3, "task_queue": [_task()], "active_task_id": None}
    assert claim_next_task(state) is None


def test_terminal_task_cannot_be_reauthorized():
    state, task = _authorized_state()
    task["status"] = "review_completed"
    verification = validate_authorization(
        task, COMMIT, "https://immunefi.com/bug-bounty/prog-a/scope/",
        "Deployed page pins this commit exactly for the test.",
    )
    with pytest.raises(ValueError):
        mark_authorized(state, task["task_id"], verification)


def test_settle_completed_and_retry_limits():
    state, task = _authorized_state()
    claim_next_task(state)
    settle_task(state, task, {"status": "review_completed", "execution_id": "exec-1", "finding_count": 0})
    assert task["status"] == "review_completed"
    assert task["attempts"] == 1
    assert state["active_task_id"] is None

    state2, task2 = _authorized_state()
    claim_next_task(state2)
    settle_task(state2, task2, {"status": "retryable", "reason": "network down"})
    assert task2["status"] == "retryable" and task2["attempts"] == 1
    task2["status"] = "authorized"
    settle_task(state2, task2, {"status": "retryable", "reason": "network down"})
    task2["status"] = "authorized"
    settle_task(state2, task2, {"status": "retryable", "reason": "network down"})
    assert task2["status"] == "failed_permanent"


def test_close_without_audit():
    state = {"schema_version": 3, "task_queue": [_task()], "active_task_id": None}
    task = state["task_queue"][0]
    mark_closed_no_audit(state, task["task_id"], "Program finished; no audit permitted.")
    assert task["status"] == "closed_no_audit"
    assert "finished" in task["closure_reason"]


def test_process_one_task_full_cycle_with_fake_runner(tmp_path, monkeypatch):
    state, task = _authorized_state()
    seen = {}

    def fake_fetch(url, sha, dest):
        assert url == REPO and sha == COMMIT
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "Contract.sol").write_text("// SPDX-License-Identifier: MIT\ncontract C {}\n")
        seen["fetched"] = str(dest)
        return sha

    def runner(task_arg, source_dir):
        seen["task"] = task_arg["program_id"]
        return {"status": "review_completed", "finding_count": 0, "execution_id": "exec-fake"}

    monkeypatch.setattr("sentinelsec.worker.fetch_exact_commit", fake_fetch)
    outcome = process_one_task(state, tmp_path, runner)
    assert outcome["status"] == "review_completed"
    assert outcome["processed"] == 1
    assert seen["task"] == "prog-a"
    assert task["status"] == "review_completed"


def test_process_one_task_fetch_failure_is_retryable(tmp_path, monkeypatch):
    state, task = _authorized_state()

    def bad_fetch(url, sha, dest):
        raise RuntimeError("network unreachable")

    monkeypatch.setattr("sentinelsec.worker.fetch_exact_commit", bad_fetch)
    outcome = process_one_task(state, tmp_path, lambda t, s: {"status": "review_completed"})
    assert outcome["status"] == "fetch_failed_retryable"
    assert task["status"] == "retryable"


def test_cli_authorize_work_close_cycle(tmp_path, monkeypatch):
    from sentinelsec import cli

    state_path = tmp_path / "state.json"
    task = _task()
    state_path.write_text(json.dumps({"schema_version": 3, "seen_program_ids": [], "program_history": {}, "last_run_utc": None, "task_queue": [task], "active_task_id": None}))
    monkeypatch.delenv("SUPABASE_SERVICE_ROLE_KEY", raising=False)
    monkeypatch.delenv("SUPABASE_URL", raising=False)

    rc = cli.main([
        "authorize", "--program-id", "prog-a", "--source-commit-sha", COMMIT,
        "--official-scope-url", "https://immunefi.com/bug-bounty/prog-a/scope/",
        "--deployed-note", "Deployed contracts page pins the proxy to this exact commit.",
        "--state", str(state_path),
    ])
    assert rc == 0
    saved = json.loads(state_path.read_text())
    assert saved["task_queue"][0]["status"] == "authorized"

    def fake_fetch(url, sha, dest):
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "Contract.sol").write_text("// SPDX-License-Identifier: MIT\ncontract C {}\n")
        return sha

    monkeypatch.setattr("sentinelsec.worker.fetch_exact_commit", fake_fetch)
    monkeypatch.setattr(
        "sentinelsec.cli.run_source_review",
        lambda source, report, scope, auth, repo, build=False: {
            "results": [{"command": ["slither", "."], "status": "completed_no_findings", "finding_count": 0}],
            "scope_url": scope, "repository_url": repo, "commit_hash": COMMIT,
            "created_at": "2026-12-28T00:00:00+00:00",
        },
    )
    rc = cli.main(["work", "--state", str(state_path), "--work-dir", str(tmp_path / "work"), "--max-tasks", "1"])
    assert rc == 0
    saved = json.loads(state_path.read_text())
    assert saved["task_queue"][0]["status"] == "review_completed"

    rc = cli.main(["close", "--program-id", "prog-a", "--reason", "test close", "--state", str(state_path)])
    assert rc == 2  # terminal task refuses re-closing via authorize path guard surfaces as error


def test_program_ended_reads_feed_dates():
    from datetime import date

    today = date(2026, 12, 28)
    assert program_ended({"end_date": "2026-12-20", "evaluation_end_date": "2027-01-13"}, today=today) is True
    assert program_ended({"endDate": "2026-12-20T00:00:00Z"}, today=today) is True
    assert program_ended({"end_date": "2027-06-01"}, today=today) is False
    assert program_ended({"end_date": ""}, today=today) is False
    assert program_ended({}, today=today) is False
    assert program_ended({"end_date": "not-a-date"}, today=today) is False


def test_claim_skips_ended_authorized_task_and_close_ended_closes_it():
    state, task = _authorized_state()
    task["end_date"] = "2026-12-20"
    task["evaluation_end_date"] = "2027-01-13"
    assert claim_next_task(state) is None
    closed = close_ended_authorized_tasks(state)
    assert closed == [task["task_id"]]
    assert task["status"] == "closed_no_audit"
    assert "ended" in task["closure_reason"]


def test_persist_audit_to_cloud_returns_local_execution_id_without_key(monkeypatch):
    from sentinelsec import cli

    monkeypatch.delenv("SUPABASE_SERVICE_ROLE_KEY", raising=False)
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    summary = {
        "commit_hash": COMMIT,
        "created_at": "2026-12-28T00:00:00+00:00",
        "scope_url": "https://immunefi.com/bug-bounty/prog-a/",
        "results": [],
    }
    result = cli._persist_audit_to_cloud(summary, cli._ArgsLike(program_id="prog-a"))
    assert result["status"] == "not_configured"
    assert result["execution_id"].startswith("local-prog-a-aaaaaaaaaaaa-")


def test_cli_work_links_local_execution_id_to_task(tmp_path, monkeypatch):
    from sentinelsec import cli

    state_path = tmp_path / "state.json"
    task = _task()
    state_path.write_text(json.dumps({"schema_version": 3, "seen_program_ids": [], "program_history": {}, "last_run_utc": None, "task_queue": [task], "active_task_id": None}))
    monkeypatch.delenv("SUPABASE_SERVICE_ROLE_KEY", raising=False)
    monkeypatch.delenv("SUPABASE_URL", raising=False)

    rc = cli.main([
        "authorize", "--program-id", "prog-a", "--source-commit-sha", COMMIT,
        "--official-scope-url", "https://immunefi.com/bug-bounty/prog-a/scope/",
        "--deployed-note", "Deployed contracts page pins the proxy to this exact commit.",
        "--state", str(state_path),
    ])
    assert rc == 0

    def fake_fetch(url, sha, dest):
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "Contract.sol").write_text("// SPDX-License-Identifier: MIT\ncontract C {}\n")
        return sha

    monkeypatch.setattr("sentinelsec.worker.fetch_exact_commit", fake_fetch)
    monkeypatch.setattr(
        "sentinelsec.cli.run_source_review",
        lambda source, report, scope, auth, repo, build=False: {
            "results": [{"command": ["slither", "."], "status": "completed_with_findings", "finding_count": 2}],
            "scope_url": scope, "repository_url": repo, "commit_hash": COMMIT,
            "created_at": "2026-12-28T00:00:00+00:00",
        },
    )
    rc = cli.main(["work", "--state", str(state_path), "--work-dir", str(tmp_path / "work"), "--max-tasks", "1"])
    assert rc == 0
    saved = json.loads(state_path.read_text())
    saved_task = saved["task_queue"][0]
    assert saved_task["status"] == "review_completed_with_findings"
    assert saved_task["last_execution_id"].startswith("local-prog-a-")
    assert saved_task["last_finding_count"] == 2
