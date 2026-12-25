import pytest

from sentinelsec.findings import Finding, FindingStore


def test_finding_deduplicates_and_preserves_history(tmp_path):
    store = FindingStore(tmp_path / "findings.json")
    finding = Finding(project="fixture", title="Access control", severity="high", detected_by=["slither"])
    store.upsert(finding)
    same = Finding(project="fixture", title="Access control", severity="high", detected_by=["slither"])
    assert same.finding_id == finding.finding_id
    updated = store.update_status(finding.finding_id, "candidate", "triage started")
    assert updated.status == "candidate"
    assert updated.history[-1]["reason"] == "triage started"
    assert len(store.list()) == 1


def test_finding_status_is_validated(tmp_path):
    store = FindingStore(tmp_path / "findings.json")
    finding = store.upsert(Finding(project="fixture", title="Issue"))
    with pytest.raises(ValueError):
        store.update_status(finding.finding_id, "confirmed", "bad status")


def test_upsert_status_change_keeps_history_consistent(tmp_path):
    store = FindingStore(tmp_path / "findings.json")
    finding = store.upsert(Finding(project="fixture", title="Issue"))
    updated = Finding(project="fixture", title="Issue", status="candidate")
    saved = store.upsert(updated)
    assert saved.finding_id == finding.finding_id
    assert saved.status == "candidate"
    assert saved.history[-1]["status"] == "candidate"
    assert saved.history[0]["status"] == "detected"


def test_corrupt_findings_file_recovers_from_backup(tmp_path):
    path = tmp_path / "findings.json"
    store = FindingStore(path)
    finding = store.upsert(Finding(project="fixture", title="Issue"))
    store.upsert(Finding(project="fixture", title="Issue", description="updated"))
    path.write_text("{not-json")
    restored = FindingStore(path).list()
    assert len(restored) == 1
    assert restored[0].finding_id == finding.finding_id
    assert restored[0].description == ""


def test_findings_schema_validation_fails_closed(tmp_path):
    path = tmp_path / "findings.json"
    path.write_text('{"schema_version":1,"findings":{"x":"not-an-object"}}')
    with pytest.raises(ValueError, match="backup recovery failed"):
        FindingStore(path).list()
