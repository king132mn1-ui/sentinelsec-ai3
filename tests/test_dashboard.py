import json
import threading
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from sentinelsec.dashboard import DashboardService, Handler, _is_loopback_bind, serve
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


def test_dashboard_bind_rejects_non_loopback(tmp_path):
    assert _is_loopback_bind("127.0.0.1")
    with pytest.raises(ValueError, match="loopback"):
        serve(str(tmp_path), host="0.0.0.0", port=0)


def test_dashboard_security_headers_and_same_origin_post(tmp_path):
    service = DashboardService(tmp_path)
    handler = type("TestHandler", (Handler,), {"service": service})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with urlopen(base + "/api/integrations") as response:
            assert response.headers["X-Content-Type-Options"] == "nosniff"
            assert response.headers["Cache-Control"] == "no-store"
            assert b"SENTINELSEC_WEBHOOK_SECRET" not in response.read()
        try:
            urlopen(Request(base + "/api/unknown", data=b"{}", headers={"Content-Type": "application/json", "Origin": base}, method="POST"))
        except HTTPError as exc:
            assert exc.code == 404
        else:
            raise AssertionError("unknown same-origin route should be a 404")
        for headers in (
            {"Content-Type": "application/json", "Origin": "https://evil.example"},
            {"Content-Type": "text/plain", "Origin": base},
        ):
            try:
                urlopen(Request(base + "/api/discovery/run", data=b"{}", headers=headers, method="POST"))
            except HTTPError as exc:
                assert exc.code == 403
            else:
                raise AssertionError("cross-origin or simple POST was accepted")
        try:
            urlopen(Request(base + "/api/overview", headers={"Host": "attacker.example"}))
        except HTTPError as exc:
            assert exc.code == 403
        else:
            raise AssertionError("untrusted Host was accepted")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
