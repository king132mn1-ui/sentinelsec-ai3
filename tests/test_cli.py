import json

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
