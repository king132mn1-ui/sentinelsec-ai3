import pytest
from sentinelsec.audit import run_source_review

def test_requires_authorization(tmp_path):
    source = tmp_path / "src"; source.mkdir(); (source / "A.sol").write_text("pragma solidity ^0.8.0; contract A {}")
    with pytest.raises(ValueError): run_source_review(str(source), str(tmp_path / "out"), "https://example.org/scope", False)

def test_writes_report(tmp_path):
    source = tmp_path / "src"; source.mkdir(); (source / "A.sol").write_text("pragma solidity ^0.8.0; contract A {}")
    result = run_source_review(str(source), str(tmp_path / "out"), "https://example.org/scope", True)
    assert result["solidity_file_count"] == 1 and (tmp_path / "out" / "audit-report.md").exists()
