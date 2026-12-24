import json
from sentinelsec.state import load_state, save_state


def test_state_roundtrip(tmp_path):
    path = tmp_path / "state.json"; state = {"schema_version": 2, "seen_program_ids": ["alpha"], "program_history": {}, "last_run_utc": None}
    save_state(path, state); assert json.loads(path.read_text()) == state; assert load_state(path)["seen_program_ids"] == ["alpha"]


def test_state_migrates_schema_one(tmp_path):
    path = tmp_path / "state.json"; path.write_text(json.dumps({"schema_version": 1, "seen_program_ids": ["alpha"], "last_run_utc": None}))
    state = load_state(path)
    assert state["schema_version"] == 2 and state["program_history"] == {}
