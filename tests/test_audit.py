import json

import pytest

from sentinelsec.audit import run_source_review


def test_requires_authorization(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "A.sol").write_text("pragma solidity ^0.8.0; contract A {}")
    with pytest.raises(ValueError, match="Authorization"):
        run_source_review(str(source), str(tmp_path / "out"), "https://example.org/scope", False)


def test_rejects_non_https_provenance_urls(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "A.sol").write_text("contract A {}")
    with pytest.raises(ValueError, match="HTTPS"):
        run_source_review(str(source), str(tmp_path / "out"), "http://example.org/scope", True)


def test_writes_report_with_provenance(tmp_path, monkeypatch):
    source = tmp_path / "src"
    source.mkdir()
    (source / "A.sol").write_text("pragma solidity ^0.8.0; contract A {}")

    def fake_run(command, cwd, timeout):
        return {"command": command, "status": "tool_missing", "exit_code": None, "output": ""}

    monkeypatch.setattr("sentinelsec.audit.run_command", fake_run)
    result = run_source_review(str(source), str(tmp_path / "out"), "https://example.org/scope", True, "https://github.com/example/repo")
    assert result["solidity_file_count"] == 1
    assert result["repository_url"] == "https://github.com/example/repo"
    assert result["program_url"] == "https://example.org/scope"
    assert result["scope_verification_status"] == "operator_confirmed_requires_independent_verification"
    assert result["build_checks_enabled"] is False
    assert (tmp_path / "out" / "audit-summary.json").exists()
    assert (tmp_path / "out" / "audit-report.md").exists()


def test_report_never_exposes_credentials_embedded_in_git_remote(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    (source / "A.sol").write_text("contract A {}")
    monkeypatch.setattr("sentinelsec.audit.git_value", lambda _source, *args: "https://user:TOPSECRET@github.com/example/repo.git?token=LEAK" if args[0] == "config" else "deadbeef")
    monkeypatch.setattr("sentinelsec.audit.run_command", lambda command, cwd, timeout: {"command": command, "status": "tool_missing", "exit_code": None, "output": ""})
    result = run_source_review(str(source), str(tmp_path / "out"), "https://example.org/scope", True)
    report = (tmp_path / "out" / "audit-report.md").read_text(encoding="utf-8")
    assert result["repository_url"] == ""
    assert "TOPSECRET" not in report and "LEAK" not in report


def test_nested_cargo_manifests_and_anchor_are_discovered_without_duplicate_workspace_runs(monkeypatch, tmp_path):
    source = tmp_path / "source"
    program_a = source / "programs" / "vault"
    program_b = source / "programs" / "token"
    program_a.mkdir(parents=True)
    program_b.mkdir(parents=True)
    (source / "Anchor.toml").write_text("[provider]\ncluster = 'localnet'\n")
    (source / "Cargo.toml").write_text('[workspace]\nmembers = ["programs/*"]\n')
    (program_a / "Cargo.toml").write_text('[package]\nname="vault"\nversion="0.1.0"\nedition="2021"\n')
    (program_b / "Cargo.toml").write_text('[package]\nname="token"\nversion="0.1.0"\nedition="2021"\n')
    observed = []

    def fake_run(command, cwd, timeout):
        observed.append((command, cwd))
        return {"command": command, "status": "tool_missing", "exit_code": None, "output": ""}

    monkeypatch.setattr("sentinelsec.audit.run_command", fake_run)
    result = run_source_review(str(source), str(tmp_path / "out"), "https://example.org/scope", True)
    assert result["anchor_project_found"] is True
    assert result["rust_manifests"] == ["Cargo.toml"]
    assert len(observed) == 1
    assert observed[0][0][0:2] == ["cargo", "fmt"]
    assert observed[0][1] == source
    assert any(item["status"] == "skipped_build_checks_disabled" for item in result["results"])


def test_slither_nonempty_output_is_unconfirmed_scanner_output(monkeypatch, tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "A.sol").write_text("contract A {}")
    report = tmp_path / "out"

    def fake_run(command, cwd, timeout):
        output_path = command[command.index("--json") + 1]
        (tmp_path / "out").mkdir(exist_ok=True)
        (tmp_path / "out" / "slither.json").write_text(json.dumps({"results": {"detectors": [{"check": "test"}]}}))
        return {"command": command, "status": "nonzero_exit", "exit_code": 1, "output": "analysis produced detector"}

    monkeypatch.setattr("sentinelsec.audit.run_command", fake_run)
    result = run_source_review(str(source), str(report), "https://example.org/scope", True)
    slither = next(item for item in result["results"] if item["command"][0] == "slither")
    assert slither["status"] == "completed_with_findings"
    assert slither["finding_count"] == 1
    assert slither["finding_status"] == "scanner_output_unconfirmed"


def test_slither_empty_and_invalid_output_are_not_reported_as_findings(monkeypatch, tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "A.sol").write_text("contract A {}")
    output_dir = tmp_path / "out"

    def empty_run(command, cwd, timeout):
        output_dir.mkdir(exist_ok=True)
        (output_dir / "slither.json").write_text(json.dumps({"results": {"detectors": []}}))
        return {"command": command, "status": "completed", "exit_code": 0, "output": ""}

    monkeypatch.setattr("sentinelsec.audit.run_command", empty_run)
    result = run_source_review(str(source), str(output_dir), "https://example.org/scope", True)
    slither = next(item for item in result["results"] if item["command"][0] == "slither")
    assert slither["status"] == "completed_no_findings"
    assert "finding_count" in slither and slither["finding_count"] == 0

    def bad_run(command, cwd, timeout):
        (output_dir / "slither.json").write_text("not-json")
        return {"command": command, "status": "completed", "exit_code": 0, "output": ""}

    monkeypatch.setattr("sentinelsec.audit.run_command", bad_run)
    result = run_source_review(str(source), str(output_dir), "https://example.org/scope", True)
    slither = next(item for item in result["results"] if item["command"][0] == "slither")
    assert slither["status"] == "invalid_output"


def test_build_commands_require_explicit_opt_in(monkeypatch, tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "foundry.toml").write_text("[profile.default]\n")
    observed = []

    def fake_run(command, cwd, timeout):
        observed.append(command)
        return {"command": command, "status": "completed", "exit_code": 0, "output": "ok"}

    monkeypatch.setattr("sentinelsec.audit.run_command", fake_run)
    result = run_source_review(str(source), str(tmp_path / "out"), "https://example.org/scope", True)
    assert not any(command[0] == "forge" for command in observed)
    assert next(item for item in result["results"] if item["command"][0] == "forge")["status"] == "skipped_build_checks_disabled"

    result = run_source_review(str(source), str(tmp_path / "out2"), "https://example.org/scope", True, run_build_checks=True)
    assert ["forge", "test", "-vv"] in observed
    assert result["build_checks_enabled"] is True
