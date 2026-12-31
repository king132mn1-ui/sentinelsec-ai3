import json
from types import SimpleNamespace

from sentinelsec.cli import main


def test_missing_settings_file_returns_concise_error(tmp_path, capsys):
    code = main(["discover", "--config", str(tmp_path / "missing.json"), "--state", str(tmp_path / "state.json")])
    captured = capsys.readouterr()
    assert code == 2
    assert "sentinelsec:" in captured.err
    assert "Traceback" not in captured.err
    assert not (tmp_path / "state.json").exists()


def test_invalid_settings_json_returns_nonzero_without_success_message(tmp_path, capsys):
    config = tmp_path / "bad.json"
    config.write_text("{broken", encoding="utf-8")
    code = main(["discover", "--config", str(config)])
    captured = capsys.readouterr()
    assert code == 2
    assert "sentinelsec:" in captured.err
    assert "Candidates:" not in captured.out


def test_invalid_settings_shape_is_reported(tmp_path, capsys):
    config = tmp_path / "bad.json"
    config.write_text(json.dumps(["not", "an object"]), encoding="utf-8")
    code = main(["discover", "--config", str(config)])
    captured = capsys.readouterr()
    assert code == 2
    assert "JSON object" in captured.err


def test_cloud_required_fails_before_discovery_when_server_key_is_missing(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SENTINELSEC_REQUIRE_CLOUD", "1")
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.delenv("SUPABASE_SERVICE_ROLE_KEY", raising=False)
    monkeypatch.setattr("sentinelsec.cli.log_event", lambda *args, **kwargs: None)

    missing_config = tmp_path / "settings.json"
    state_path = tmp_path / "state.json"
    code = main(["discover", "--config", str(missing_config), "--state", str(state_path)])

    captured = capsys.readouterr()
    assert code == 2
    assert "SUPABASE_SERVICE_ROLE_KEY is missing" in captured.err
    assert "Traceback" not in captured.err
    assert not state_path.exists()


def test_discovery_resumes_from_cloud_state_without_duplicate_queue_items(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SENTINELSEC_REQUIRE_CLOUD", "1")
    config = tmp_path / "settings.json"
    config.write_text(json.dumps({"source_name": "test", "feed_url": "https://example.invalid/feed"}), encoding="utf-8")
    program = SimpleNamespace(
        program_id="p-1",
        name="Already seen",
        url="https://example.invalid/program",
        max_bounty_usd=2500,
        launch_date=None,
        kyc_required=None,
        invite_only=False,
        eligibility={},
        repository_urls=["https://github.com/example/repo"],
        to_dict=lambda: {"program_id": "p-1", "name": "Already seen", "chains": ["Ethereum"]},
    )
    cloud_state = {
        "schema_version": 3,
        "seen_program_ids": ["p-1"],
        "program_history": {},
        "task_queue": [{"task_id": "task-existing", "program_id": "p-1", "status": "awaiting_authorization", "priority": 2500}],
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
    state_path = tmp_path / "state.json"
    output_path = tmp_path / "candidates.json"

    code = main(["discover", "--config", str(config), "--state", str(state_path), "--output", str(output_path)])

    assert code == 0
    assert "new: 0" in capsys.readouterr().out
    assert store.persisted[1]["last_run"]["new_count"] == 0
    assert len(store.persisted[1]["task_queue"]) == 1
    assert json.loads(state_path.read_text(encoding="utf-8"))["task_queue"][0]["task_id"] == "task-existing"
    assert json.loads(output_path.read_text(encoding="utf-8")) == []
