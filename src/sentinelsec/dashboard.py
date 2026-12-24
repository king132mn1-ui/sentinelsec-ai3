import argparse
import ipaddress
import json
import shutil
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from sentinelsec.findings import FindingStore
from sentinelsec.integrations import webhook_status

MAX_REQUEST_BODY = 16 * 1024


def _is_loopback_bind(host: str) -> bool:
    try:
        addresses = {item[4][0].split("%", 1)[0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
        return bool(addresses) and all(ipaddress.ip_address(address).is_loopback for address in addresses)
    except (OSError, ValueError):
        return False


class DashboardService:
    def __init__(self, root: str | Path = ".") -> None:
        self.root = Path(root).resolve()
        self.state_path = self.root / "data/state.json"
        self.candidates_path = self.root / "reports/candidates.json"
        self.findings = FindingStore(self.root / "data/findings.json")
        self.run_lock = threading.Lock()
        self.last_job: dict = {"status": "idle"}

    def _read_json(self, path: Path, fallback):
        try:
            return json.loads(path.read_text(encoding="utf-8")) if path.exists() else fallback
        except (OSError, json.JSONDecodeError):
            return fallback

    def overview(self) -> dict:
        state = self._read_json(self.state_path, {"seen_program_ids": [], "program_history": {}})
        candidates = self._read_json(self.candidates_path, [])
        findings = self.findings.list()
        return {
            "programs_seen": len(state.get("seen_program_ids", [])),
            "history_count": len(state.get("program_history", {})),
            "new_candidates": len(candidates) if isinstance(candidates, list) else 0,
            "findings": {status: sum(f.status == status for f in findings) for status in ("detected", "candidate", "under_review", "locally_reproduced", "validated", "rejected", "report_ready")},
            "last_run": state.get("last_run"),
            "discovery_status": self.last_job,
        }

    def programs(self) -> list:
        candidates = self._read_json(self.candidates_path, [])
        return candidates if isinstance(candidates, list) else []

    def tools(self) -> list[dict]:
        names = ("python", "pytest", "slither", "solc", "forge", "cast", "cargo", "cargo-audit", "anchor", "solana", "echidna-test")
        return [{"name": name, "available": bool(shutil.which(name)), "path": shutil.which(name) or ""} for name in names]

    def integrations(self) -> list[dict]:
        # Public feed/local analyzers need no API keys. Never expose secret values.
        configured = webhook_status()["configured"]
        return [
            {"name": "Immunefi public feed", "authentication_required": False, "configured": True},
            {"name": "Outgoing webhook", "authentication_required": True, "configured": configured},
        ]

    def reports(self) -> list[dict]:
        result = []
        for path in sorted((self.root / "reports").rglob("*") if (self.root / "reports").exists() else []):
            if path.is_file():
                result.append({"name": path.relative_to(self.root).as_posix(), "bytes": path.stat().st_size})
        return result

    def run_discovery(self) -> dict:
        if not self.run_lock.acquire(blocking=False):
            return {"status": "already_running"}
        try:
            self.last_job = {"status": "running"}
            process = subprocess.run([sys.executable, "-m", "sentinelsec", "discover"], cwd=self.root, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300, check=False)
            self.last_job = {"status": "completed" if process.returncode == 0 else "failed", "exit_code": process.returncode, "output": process.stdout[-4000:]}
            return self.last_job
        except subprocess.TimeoutExpired as exc:
            self.last_job = {"status": "timeout", "output": str(exc.stdout or "")[-4000:]}
            return self.last_job
        finally:
            self.run_lock.release()

    def update_finding(self, finding_id: str, body: dict) -> dict:
        finding = self.findings.update_status(finding_id, str(body.get("status", "")), str(body.get("reason", "")))
        return finding.to_dict()


class Handler(BaseHTTPRequestHandler):
    service: DashboardService

    def _send(self, status: int, payload, content_type: str = "application/json") -> None:
        body = payload if isinstance(payload, bytes) else (json.dumps(payload).encode() if content_type == "application/json" else str(payload).encode())
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _local_host_valid(self) -> bool:
        try:
            parsed = urlparse("//" + self.headers.get("Host", ""))
            if parsed.username or parsed.password or not parsed.hostname:
                return False
            if parsed.hostname.rstrip(".").lower() not in {"localhost", "127.0.0.1", "::1"}:
                return False
            return parsed.port in (None, self.server.server_port)
        except ValueError:
            return False

    def _csrf_valid(self) -> bool:
        if not self._local_host_valid():
            return False
        host = self.headers.get("Host", "")
        expected_origin = f"http://{host}"
        if self.headers.get("Origin") != expected_origin:
            return False
        fetch_site = self.headers.get("Sec-Fetch-Site")
        if fetch_site and fetch_site != "same-origin":
            return False
        return self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() == "application/json"

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > MAX_REQUEST_BODY:
            raise ValueError("request_body_too_large")
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("json_object_required")
            return body
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise ValueError("invalid_json_body")

    def do_GET(self) -> None:
        if not self._local_host_valid():
            return self._send(403, {"error": "local_host_required"})
        route = urlparse(self.path).path
        if route == "/":
            html = (self.service.root / "dashboard/index.html").read_bytes()
            return self._send(200, html, "text/html")
        if route == "/app.css":
            return self._send(200, (self.service.root / "dashboard/app.css").read_bytes(), "text/css")
        if route == "/app.js":
            return self._send(200, (self.service.root / "dashboard/app.js").read_bytes(), "application/javascript")
        if route.startswith("/reports/"):
            candidate = (self.service.root / route.lstrip("/")).resolve()
            reports_root = (self.service.root / "reports").resolve()
            if reports_root == candidate or reports_root not in candidate.parents or not candidate.is_file():
                return self._send(404, {"error": "report_not_found"})
            content_type = "text/markdown" if candidate.suffix == ".md" else "application/json" if candidate.suffix == ".json" else "application/octet-stream"
            return self._send(200, candidate.read_bytes(), content_type)
        routes = {"/api/overview": self.service.overview, "/api/programs": self.service.programs, "/api/findings": lambda: [f.to_dict() for f in self.service.findings.list()], "/api/tools": self.service.tools, "/api/reports": self.service.reports, "/api/integrations": self.service.integrations}
        if route in routes:
            return self._send(200, routes[route]())
        return self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if not self._local_host_valid():
            return self._send(403, {"error": "local_host_required"})
        if not self._csrf_valid():
            return self._send(403, {"error": "same_origin_json_required"})
        try:
            body = self._body()
        except ValueError as exc:
            return self._send(400, {"error": str(exc)})
        route = urlparse(self.path).path
        if route == "/api/discovery/run":
            return self._send(202, self.service.run_discovery())
        if route.startswith("/api/findings/") and route.endswith("/status"):
            finding_id = route[len("/api/findings/") : -len("/status")]
            try:
                return self._send(200, self.service.update_finding(finding_id, body))
            except KeyError:
                return self._send(404, {"error": "finding_not_found"})
            except ValueError as exc:
                return self._send(400, {"error": str(exc)})
        return self._send(404, {"error": "not_found"})

    def log_message(self, format: str, *args) -> None:
        return


def serve(root: str = ".", host: str = "127.0.0.1", port: int = 8787) -> None:
    if not _is_loopback_bind(host):
        raise ValueError("Dashboard must bind only to a loopback address (localhost, 127.0.0.1, or ::1)")
    service = DashboardService(root)
    handler = type("DashboardHandler", (Handler,), {"service": service})
    server = ThreadingHTTPServer((host, port), handler)
    print(f"SentinelSec dashboard (loopback only): http://{host}:{port}")
    server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve the local SentinelSec AI dashboard")
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    serve(args.root, args.host, args.port)


if __name__ == "__main__":
    main()
