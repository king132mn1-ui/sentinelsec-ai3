import pytest
from sentinelsec.audit import run_source_review


def test_requires_authorization(tmp_path):
    source = tmp_path / "src"; source.mkdir(); (source / "A.sol").write_text("pragma solidity ^0.8.0; contract A {}")
    with pytest.raises(ValueError): run_source_review(str(source), str(tmp_path / "out"), "https://example.org/scope", False)


def test_writes_report_with_provenance(tmp_path):
    source = tmp_path / "src"; source.mkdir(); (source / "A.sol").write_text("pragma solidity ^0.8.0; contract A {}")
    result = run_source_review(str(source), str(tmp_path / "out"), "https://example.org/scope", True, "https://github.com/example/repo")
    assert result["solidity_file_count"] == 1
    assert result["repository_url"] == "https://github.com/example/repo"
    assert result["program_url"] == "https://example.org/scope"
    assert result["scope_verification_status"] == "operator_confirmed_requires_independent_verification"
    assert (tmp_path / "out" / "audit-report.md").exists()


def test_detects_nested_anchor_rust_manifest(monkeypatch, tmp_path):
    source = tmp_path / "source"
    program = source / "programs" / "vault"
    program.mkdir(parents=True)
    (source / "Anchor.toml").write_text("[provider]\ncluster = 'localnet'\n")
    (program / "Cargo.toml").write_text("[package]\nname='vault'\nversion='0.1.0'\nedition='2021'\n")
    observed = []

    def fake_run(command, cwd, timeout):
        observed.append((command, cwd))
        return {"command": command, "status": "tool_missing", "exit_code": None, "output": ""}

    monkeypatch.setattr("sentinelsec.audit.run_command", fake_run)
    result = run_source_review(str(source), str(tmp_path / "out"), "https://example.org/scope", True)
    assert result["anchor_project_found"] is True
    assert result["rust_manifests"] == ["programs/vault/Cargo.toml"]
    assert len(observed) == 4
    assert all(cwd == program for _, cwd in observed)
