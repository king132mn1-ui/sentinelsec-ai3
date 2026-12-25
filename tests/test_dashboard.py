import json
import socket
import threading
from http.server import ThreadingHTTPServer
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from sentinelsec.dashboard import DashboardService, Handler, MAX_REQUEST_BODY, _is_loopback_bind, serve
from sentinelsec.findings import Finding


def _start_server(service):
    handler = type("TestHandler", (Handler,), {"service": service})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_port}"


def test_dashboard_reads_real_state_and_reports(tmp_path):
    (tmp_path / "data").mkdir()
    (tmp_path / "reports").mkdir()
    (tmp_path / "data/state.json").write_text(json.dumps({"seen_program_ids": ["one"], "program_history": {"one": {}}}))
    (tmp_path / "reports/candidates.json").write_text(json.dumps([{"chains": ["Ethereum", "Base"]}]))
    service = DashboardService(tmp_path)
    service.findings.upsert(Finding(project="fixture", title="Candidate"))
    overview = service.overview()
    assert overview["programs_seen"] == 1
    assert overview["findings"]["detected"] == 1
    assert overview["findings_by_severity"]["informational"] == 1
    assert overview["new_candidates"] == 1
    assert service.supported_chains() == ["Base", "Ethereum"]


def test_dashboard_reads_persistent_supabase_records_when_configured(tmp_path):
    finding = Finding(project="persisted", title="Stored result", severity="high").to_dict()

    class StoreStub:
        configured = True

        def load_state(self):
            return {
                "schema_version": 3,
                "seen_program_ids": ["p-1"],
                "program_history": {"p-1": {}},
                "last_run": {"new_count": 3},
                "task_queue": [{"task_id": "task-1", "status": "awaiting_authorization"}],
            }

        def list_programs(self):
            return [{"program_id": "p-1", "chains": ["Ethereum"]}]

        def list_tasks(self):
            return [{"task_id": "task-1", "status": "awaiting_authorization"}]

        def list_findings(self):
            return [finding]

        def list_events(self, **kwargs):
            return [{"event_id": 1, "kind": "discovery.completed", "payload": {}, "created_at": "2026-12-25T00:00:00Z"}]

        def list_executions(self):
            return [{"execution_id": "run-1", "status": "success"}]

    service = DashboardService(tmp_path)
    service.supabase = StoreStub()

    assert service.programs()[0]["program_id"] == "p-1"
    assert service.tasks()[0]["task_id"] == "task-1"
    assert service.list_findings()[0].finding_id == finding["finding_id"]
    assert service.executions()[0]["execution_id"] == "run-1"
    assert service.logs()[0]["kind"] == "discovery.completed"
    overview = service.overview()
    assert overview["programs_seen"] == 1
    assert overview["new_candidates"] == 3
    assert overview["findings_by_severity"]["high"] == 1


def test_dashboard_adapts_scanner_finding_payload_without_500(tmp_path):
    # Shape persisted by SupabaseStore.persist_audit (detector fields, no
    # project/title). Previously Finding.from_dict raised and /api/findings
    # returned HTTP 500 once the first scanner row existed.
    scanner_payload = {
        "finding_id": "audit-9c0ba34580ab-20261225T181800-slither",
        "status": "detected",
        "confirmation_status": "scanner_output_unconfirmed",
        "severity": "high",
        "tool": "slither",
        "check": "reentrancy-balance",
        "finding_count": 1,
        "repository_url": "https://github.com/lidofinance/lend-markets",
        "commit_hash": "9c0ba34580ab5cff4354be8cb701419fb02b65d5",
        "scope_url": "https://immunefi.com/bug-bounty/lido-lend/scope/",
        "program_id": "lido-lend",
        "execution_id": "audit-9c0ba34580ab-20261225T181800",
        "function": "LidoLendVaultAdapter.fallbackExit",
        "file": "src/adapters/LidoLendVaultAdapter.sol",
        "lines": [44, 65],
        "description": "Reentrancy in LidoLendVaultAdapter.fallbackExit",
        "updated_at": "2026-12-25T18:18:00+00:00",
    }

    class StoreStub:
        configured = True

        def load_state(self):
            return {"seen_program_ids": [], "program_history": {}, "task_queue": []}

        def list_programs(self):
            return []

        def list_findings(self):
            return [scanner_payload]

    service = DashboardService(tmp_path)
    service.supabase = StoreStub()
    findings = service.list_findings()
    assert len(findings) == 1
    finding = findings[0]
    assert finding.finding_id == scanner_payload["finding_id"]
    assert finding.project == "lido-lend"
    assert "reentrancy-balance" in finding.title
    assert finding.status == "detected"
    assert finding.severity == "high"
    assert finding.extra["confirmation_status"] == "scanner_output_unconfirmed"
    assert finding.extra["check"] == "reentrancy-balance"
    overview = service.overview()
    assert overview["findings"]["detected"] == 1
    assert overview["findings_by_severity"]["high"] == 1


def test_dashboard_tool_status_requires_a_successful_version_probe(monkeypatch, tmp_path):
    monkeypatch.setattr("sentinelsec.dashboard.shutil.which", lambda name: f"/fake/{name}")
    monkeypatch.setattr("sentinelsec.dashboard.subprocess.run", lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout="tool 1.2.3\n"))
    tools = DashboardService(tmp_path).tools()
    assert tools
    assert all(item["status"] == "verified" and item["version"] == "tool 1.2.3" for item in tools)

    service = DashboardService(tmp_path)
    monkeypatch.setattr("sentinelsec.dashboard.subprocess.run", lambda *args, **kwargs: SimpleNamespace(returncode=127, stdout="missing subcommand"))
    tools = service.tools(refresh=True)
    assert all(item["status"] == "failed" for item in tools)


def test_dashboard_bind_rejects_non_loopback(tmp_path):
    assert _is_loopback_bind("127.0.0.1")
    with pytest.raises(ValueError, match="loopback"):
        serve(str(tmp_path), host="0.0.0.0", port=0)


def test_dashboard_security_headers_and_same_origin_post(tmp_path):
    service = DashboardService(tmp_path)
    server, thread, base = _start_server(service)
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


def test_malformed_content_length_returns_400(tmp_path):
    server, thread, base = _start_server(DashboardService(tmp_path))
    try:
        port = server.server_port
        with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
            client.sendall(
                b"POST /api/discovery/run HTTP/1.1\r\n"
                + f"Host: 127.0.0.1:{port}\r\n".encode()
                + f"Origin: {base}\r\n".encode()
                + b"Content-Type: application/json\r\nContent-Length: not-a-number\r\nConnection: close\r\n\r\n{}"
            )
            response = b""
            while chunk := client.recv(4096):
                response += chunk
        assert b"400 Bad Request" in response
        assert b"invalid_content_length" in response
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_oversized_body_returns_400(tmp_path):
    server, thread, base = _start_server(DashboardService(tmp_path))
    try:
        port = server.server_port
        with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
            client.sendall(
                b"POST /api/discovery/run HTTP/1.1\r\n"
                + f"Host: 127.0.0.1:{port}\r\n".encode()
                + f"Origin: {base}\r\n".encode()
                + b"Content-Type: application/json\r\n"
                + f"Content-Length: {MAX_REQUEST_BODY + 1}\r\nConnection: close\r\n\r\n".encode()
            )
            response = b""
            while chunk := client.recv(4096):
                response += chunk
        assert b"400 Bad Request" in response
        assert b"request_body_too_large" in response
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_missing_dashboard_asset_returns_controlled_404(tmp_path):
    server, thread, base = _start_server(DashboardService(tmp_path))
    try:
        with pytest.raises(HTTPError) as exc:
            urlopen(base + "/")
        assert exc.value.code == 404
        assert json.loads(exc.value.read())["error"] == "dashboard_asset_not_found"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_settings_endpoint_exposes_only_nonsecret_configuration(tmp_path, monkeypatch):
    (tmp_path / "config").mkdir()
    (tmp_path / ".github/workflows").mkdir(parents=True)
    (tmp_path / "config/settings.json").write_text(json.dumps({"feed_url": "https://immunefi.com/public-api/bounties.json", "api_key": "never-expose", "minimum_bounty_usd": 100}))
    (tmp_path / ".github/workflows/tests.yml").write_text("name: tests")
    monkeypatch.setenv("SENTINELSEC_WEBHOOK_SECRET", "do-not-return")
    service = DashboardService(tmp_path)
    assert service.settings() == {"feed_url": "https://immunefi.com/public-api/bounties.json", "minimum_bounty_usd": 100}
    assert "do-not-return" not in repr(service.integrations())
    integrations = {item["name"]: item for item in service.integrations()}
    assert integrations["GitHub Actions"]["status"] == "workflow_present"
