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
