import json

import pytest

from sentinelsec.models import Program
from sentinelsec.state import changed, load_state, record_history, save_state


def test_state_roundtrip(tmp_path):
    path = tmp_path / "state.json"; state = {"schema_version": 2, "seen_program_ids": ["alpha"], "program_history": {}, "last_run_utc": None}
    save_state(path, state); assert json.loads(path.read_text()) == state; assert load_state(path)["seen_program_ids"] == ["alpha"]


def test_state_migrates_schema_one(tmp_path):
    path = tmp_path / "state.json"; path.write_text(json.dumps({"schema_version": 1, "seen_program_ids": ["alpha"], "last_run_utc": None}))
    state = load_state(path)
    assert state["schema_version"] == 2 and state["program_history"] == {}


def test_corrupt_state_recovers_from_backup(tmp_path):
    path = tmp_path / "state.json"
    original = {"schema_version": 2, "seen_program_ids": ["alpha"], "program_history": {}, "last_run_utc": None}
    save_state(path, original)
    save_state(path, {**original, "last_run_utc": "2026-12-24T00:00:00+00:00"})
    path.write_text("{not-json")
    assert load_state(path)["seen_program_ids"] == ["alpha"]


def test_changed_program_is_detected():
    program = Program("alpha", "Alpha", url="https://alpha.example", max_bounty_usd=1000, launch_date="2026-01-01")
    state = {"schema_version": 2, "seen_program_ids": [], "program_history": {}, "last_run_utc": None}
    record_history([program], state)
    program.max_bounty_usd = 2000
    assert [p.program_id for p in changed([program], state)] == ["alpha"]


def test_invalid_state_without_backup_fails_closed(tmp_path):
    path = tmp_path / "state.json"; path.write_text("{not-json")
    with pytest.raises(ValueError): load_state(path)


def test_state_rejects_invalid_field_shapes(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"schema_version": 2, "seen_program_ids": [None], "program_history": {}, "last_run_utc": None}))
    with pytest.raises(ValueError, match="corrupt"):
        load_state(path)


def test_source_change_is_recorded_in_program_history():
    program = Program("alpha", "Alpha", source_name="Immunefi", source_url="https://immunefi.com/public-api/bounties.json")
    state = {"schema_version": 2, "seen_program_ids": [], "program_history": {}, "last_run_utc": None}
    record_history([program], state)
    program.source_url = "https://immunefi.com/changed-feed.json"
    assert [item.program_id for item in changed([program], state)] == ["alpha"]
