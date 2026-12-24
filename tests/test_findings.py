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
