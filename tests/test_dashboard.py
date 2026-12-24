import json

from sentinelsec.dashboard import DashboardService
from sentinelsec.findings import Finding


def test_dashboard_reads_real_state_and_reports(tmp_path):
    (tmp_path / "data").mkdir(); (tmp_path / "reports").mkdir()
    (tmp_path / "data/state.json").write_text(json.dumps({"seen_program_ids": ["one"], "program_history": {"one": {}}}))
    (tmp_path / "reports/candidates.json").write_text("[]")
    service = DashboardService(tmp_path)
    service.findings.upsert(Finding(project="fixture", title="Candidate"))
    overview = service.overview()
    assert overview["programs_seen"] == 1
    assert overview["findings"]["detected"] == 1
    assert any(item["name"] == "reports/candidates.json" for item in service.reports())


def test_dashboard_tool_status_is_explicit():
    tools = DashboardService(".").tools()
    assert tools and {"name", "available", "path"} <= tools[0].keys()
