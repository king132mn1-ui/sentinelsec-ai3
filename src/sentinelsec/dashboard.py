from __future__ import annotations

import argparse
import ipaddress
import json
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from sentinelsec.events import log_event
from sentinelsec.findings import Finding, FindingStore
from sentinelsec.integrations import webhook_status
from sentinelsec.supabase_store import SupabaseStore

MAX_REQUEST_BODY = 16 * 1024
TOOL_PROBES = (
    ("Python", [sys.executable, "--version"], None),
    ("pytest", [sys.executable, "-m", "pytest", "--version"], None),
    ("Slither", ["slither", "--version"], "slither"),
    ("solc", ["solc", "--version"], "solc"),
    ("Foundry Forge", ["forge", "--version"], "forge"),
    ("Foundry Cast", ["cast", "--version"], "cast"),
    ("Rust Cargo", ["cargo", "--version"], "cargo"),
    ("rustfmt", ["rustfmt", "--version"], "rustfmt"),
    ("Clippy", ["cargo", "clippy", "--version"], "cargo"),
    ("Cargo Audit", ["cargo", "audit", "--version"], "cargo"),
    ("Solana CLI", ["solana", "--version"], "solana"),
    ("Solana test validator", ["solana-test-validator", "--version"], "solana-test-validator"),
    ("Anchor CLI", ["anchor", "--version"], "anchor"),
    ("Echidna", ["echidna-test", "--version"], "echidna-test"),
    ("Mythril", ["myth", "version"], "myth"),
)


class DashboardService:
    def __init__(self, root: str | Path = ".") -> None:
        self.root = Path(root).resolve()
        self.state_path = self.root / "data/state.json"
        self.candidates_path = self.root / "reports/candidates.json"
        self.findings = FindingStore(self.root / "data/findings.json")
        self.supabase = SupabaseStore()
        self.run_lock = threading.Lock()
        self.last_job: dict = {"status": "idle"}
        self._tools_cache: list[dict] = []
        self._tools_checked_at = 0.0
        self._tools_lock = threading.Lock()

    def _read_json(self, path: Path, fallback):
        try:
            return json.loads(path.read_text(encoding="utf-8")) if path.exists() else fallback
        except (OSError, json.JSONDecodeError, TypeError):
            return fallback

    def _report_updated_at(self) -> str | None:
        try:
            return datetime.fromtimestamp(self.candidates_path.stat().st_mtime, tz=timezone.utc).isoformat()
        except OSError:
            return None

    def _stored_state(self) -> dict:
        if self.supabase.configured:
            state = self.supabase.load_state()
            return state if isinstance(state, dict) else {"seen_program_ids": [], "program_history": {}}
        return self._read_json(self.state_path, {"seen_program_ids": [], "program_history": {}})

    def list_findings(self) -> list[Finding]:
        if self.supabase.configured:
            return [self._finding_from_payload(item) for item in self.supabase.list_findings()]
        return self.findings.list()

    @staticmethod
    def _finding_from_payload(item: dict) -> Finding:
        """Adapt a stored payload to the dashboard Finding model.

        Local findings already match the model. Scanner findings persisted by
        ``persist_audit`` use detector fields (check/tool/file/lines,
        ``confirmation_status``) and historically lacked the required
        ``project``/``title`` — which made /api/findings fail with HTTP 500 as
        soon as the first scanner row existed. Map them explicitly and keep
        every original field in ``extra``; never invent confirmation.
        """
        if not isinstance(item, dict):
            raise ValueError("Finding record must be an object")
        if item.get("project") and item.get("title"):
            return Finding.from_dict(item)
        check = str(item.get("check") or item.get("vulnerability_type") or "scanner_detector")
        file_name = str(item.get("file") or "")
        title = str(item.get("title") or f"{check}: {item.get('function') or file_name or 'scanner result'}").strip()
        project = str(item.get("program_id") or item.get("project") or "unknown-program")
        files = [file_name] if file_name else []
        lines = item.get("lines")
        evidence = [
            str(item.get("description") or ""),
            f"tool={item.get('tool', 'slither')} check={check}" + (f" lines={lines}" if lines else ""),
        ]
        return Finding.from_dict(
            {
                "project": project,
                "title": title,
                "description": str(item.get("description") or ""),
                "files": files,
                "vulnerability_type": check,
                "severity": str(item.get("severity") or "informational"),
                "confidence": str(item.get("confidence") or "low"),
                "detected_by": [str(item.get("tool") or "slither")],
                "evidence": [line for line in evidence if line],
                "program_url": str(item.get("program_url") or ""),
                "scope_url": str(item.get("scope_url") or ""),
                "commit_hash": str(item.get("commit_hash") or ""),
                "status": str(item.get("status") or "detected"),
                "finding_id": str(item.get("finding_id") or ""),
                "created_at": str(item.get("created_at") or item.get("updated_at") or ""),
                "updated_at": str(item.get("updated_at") or ""),
                "extra": {key: value for key, value in item.items() if key not in Finding.__dataclass_fields__},
            }
        )

    def overview(self) -> dict:
        state = self._stored_state()
        candidates = self.programs()
        findings = self.list_findings()
        task_queue = state.get("task_queue", []) if isinstance(state, dict) else []
        task_queue = task_queue if isinstance(task_queue, list) else []
        statuses = ("detected", "candidate", "under_review", "locally_reproduced", "validated", "rejected", "report_ready")
        severity_names = ("critical", "high", "medium", "low", "informational", "unknown")
        severities = {severity: sum((f.severity or "unknown").lower() == severity for f in findings) for severity in severity_names}
        audit_count = sum(1 for item in self.reports() if item["name"].endswith("audit-summary.json"))
        return {
            "programs_seen": len(state.get("seen_program_ids", [])) if isinstance(state.get("seen_program_ids", []), list) else 0,
            "history_count": len(state.get("program_history", {})) if isinstance(state.get("program_history", {}), dict) else 0,
            "new_candidates": int((state.get("last_run") or {}).get("new_count", len(candidates))) if isinstance(state.get("last_run"), dict) else len(candidates),
            "queued_tasks": sum(1 for item in task_queue if isinstance(item, dict) and item.get("status") not in {"completed", "rejected"}),
            "active_task_id": state.get("active_task_id") if isinstance(state, dict) else None,
            "candidate_report_updated_at": self._report_updated_at(),
            "findings": {status: sum(f.status == status for f in findings) for status in statuses},
            "findings_by_severity": severities,
            "audit_report_count": audit_count,
            "last_run": state.get("last_run"),
            "last_run_utc": state.get("last_run_utc"),
            "discovery_status": self.last_job,
        }

    def programs(self) -> list:
        if self.supabase.configured:
            return self.supabase.list_programs()
        candidates = self._read_json(self.candidates_path, [])
        return candidates if isinstance(candidates, list) else []

    def tasks(self) -> list[dict]:
        if self.supabase.configured:
            return self.supabase.list_tasks()
        state = self._stored_state()
        tasks = state.get("task_queue", []) if isinstance(state, dict) else []
        return tasks if isinstance(tasks, list) else []

    def executions(self) -> list[dict]:
        return self.supabase.list_executions() if self.supabase.configured else []

    def supported_chains(self) -> list[str]:
        values = []
        for program in self.programs():
            if isinstance(program, dict) and isinstance(program.get("chains"), list):
                values.extend(str(chain) for chain in program["chains"] if chain)
        return sorted(set(values), key=str.casefold)

    def tools(self, refresh: bool = False) -> list[dict]:
        now = time.monotonic()
        with self._tools_lock:
            if self._tools_cache and not refresh and now - self._tools_checked_at < 60:
                return list(self._tools_cache)
            results = []
            for name, command, executable in TOOL_PROBES:
                path = str(Path(sys.executable).resolve()) if executable is None and command[0] == sys.executable else (shutil.which(executable) if executable else None)
                if not path:
                    results.append({"name": name, "status": "missing", "path": "", "version": "", "exit_code": None})
                    continue
                try:
                    proc = subprocess.run(command, text=True, errors="replace", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=4, check=False)
                    version = proc.stdout.strip().splitlines()[0][:300] if proc.stdout.strip() else ""
                    results.append({
                        "name": name,
                        "status": "verified" if proc.returncode == 0 else "failed",
                        "path": path,
                        "version": version,
                        "exit_code": proc.returncode,
                    })
                except subprocess.TimeoutExpired:
                    results.append({"name": name, "status": "timeout", "path": path, "version": "", "exit_code": None})
                except OSError as exc:
                    results.append({"name": name, "status": "failed", "path": path, "version": str(exc)[:200], "exit_code": None})
            self._tools_cache = results
            self._tools_checked_at = time.monotonic()
            return list(results)

    def integrations(self) -> list[dict]:
        hook = webhook_status()
        workflows = (self.root / ".github/workflows/tests.yml").is_file()
        database = self.supabase.status()
        return [
            {"name": "Immunefi public feed", "authentication_required": False, "status": "configured", "configured": True, "details": "Public feed; no API key required."},
            {"name": "Outgoing signed webhook", "authentication_required": True, "status": "configured" if hook["configured"] else "not_configured", "configured": hook["configured"], "details": "Configure a public HTTPS URL and signing secret in the process environment; values are not shown here."},
            {"name": "GitHub Actions", "authentication_required": False, "status": "workflow_present" if workflows else "not_configured", "configured": workflows, "details": "Local dashboard does not authenticate to GitHub or query remote run status."},
            {"name": "Supabase persistent storage", "authentication_required": True, "status": database["status"], "configured": database["configured"], "details": "Server-side service key required; publishable keys are never treated as privileged."},
        ]

    def settings(self) -> dict:
        source = self._read_json(self.root / "config/settings.json", {})
        allowed = (
            "source_name", "feed_url", "minimum_bounty_usd", "launch_year", "exclude_kyc_required",
            "exclude_invite_only", "request_timeout_seconds", "retry_attempts", "retry_backoff_seconds",
            "cache_ttl_seconds",
        )
        return {key: source[key] for key in allowed if key in source}

    def reports(self) -> list[dict]:
        reports_root = self.root / "reports"
        result = []
        try:
            paths = sorted(reports_root.rglob("*")) if reports_root.exists() else []
            for path in paths:
                if path.is_file():
                    result.append({"name": path.relative_to(self.root).as_posix(), "bytes": path.stat().st_size})
        except OSError:
            return result
        return result

    def audits(self) -> list[dict]:
        result = []
        reports_root = self.root / "reports"
        if not reports_root.exists():
            return result
        for path in reports_root.rglob("audit-summary.json"):
            data = self._read_json(path, {})
            if isinstance(data, dict):
                result.append({
                    "name": str(path.relative_to(self.root)).replace("\\", "/"),
                    "repository_url": data.get("repository_url", ""),
                    "commit_hash": data.get("commit_hash", ""),
                    "scope_url": data.get("scope_url", ""),
                    "created_at": data.get("created_at", ""),
                    "solidity_file_count": data.get("solidity_file_count", 0),
                    "rust_manifest_found": data.get("rust_manifest_found", False),
                    "anchor_project_found": data.get("anchor_project_found", False),
                    "build_checks_enabled": data.get("build_checks_enabled", False),
                })
        return result

    def logs(self, limit: int = 100) -> list[dict]:
        if self.supabase.configured:
            return list(reversed(self.supabase.list_events(limit=max(1, min(int(limit), 500)))))
        path = self.root / "data/events.jsonl"
        records = []
        for source in (path.with_suffix(path.suffix + ".1"), path):
            try:
                if source.is_file():
                    for line in source.read_text(encoding="utf-8").splitlines():
                        try:
                            item = json.loads(line)
                            if isinstance(item, dict):
                                records.append(item)
                        except json.JSONDecodeError:
                            continue
            except OSError:
                continue
        return records[-max(1, min(int(limit), 500)):]

    def test_status(self) -> dict:
        return self._read_json(self.root / "data/test_status.json", {"status": "unknown", "updated_at": None, "message": "Run scripts/run-tests.py to record a local test result."})

    def github_status(self) -> dict:
        def git(*args: str) -> str:
            try:
                result = subprocess.run(["git", *args], cwd=self.root, text=True, errors="replace", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3, check=False)
                return result.stdout.strip() if result.returncode == 0 else ""
            except (OSError, subprocess.TimeoutExpired):
                return ""

        raw = git("remote", "get-url", "origin")
        remote_url = ""
        repository = ""
        if raw:
            if raw.startswith("https://"):
                parsed = urlparse(raw)
                if parsed.hostname:
                    repository = parsed.hostname + parsed.path.removesuffix(".git")
                    remote_url = "https://" + parsed.hostname + parsed.path
            elif raw.startswith("git@") and ":" in raw:
                host, path = raw[4:].split(":", 1)
                repository = host + "/" + path.removesuffix(".git")
                remote_url = "https://" + host + "/" + path
        return {
            "status": "local_repository_detected" if raw else "not_detected",
            "repository": repository,
            "remote_url": remote_url,
            "branch": git("branch", "--show-current"),
            "commit": git("rev-parse", "HEAD"),
            "remote_authentication": "not_checked",
        }

    def run_discovery(self) -> dict:
        if not self.run_lock.acquire(blocking=False):
            return {"status": "already_running"}
        try:
            self.last_job = {"status": "running"}
            process = subprocess.run([sys.executable, "-m", "sentinelsec", "discover"], cwd=self.root, text=True, errors="replace", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300, check=False)
            self.last_job = {"status": "completed" if process.returncode == 0 else "failed", "exit_code": process.returncode, "output": process.stdout[-4000:]}
            return self.last_job
        except subprocess.TimeoutExpired as exc:
            self.last_job = {"status": "timeout", "output": str(exc.stdout or "")[-4000:]}
            log_event("dashboard.discovery.timeout", {}, self.root / "data/events.jsonl")
            return self.last_job
        except OSError as exc:
            self.last_job = {"status": "failed", "error": str(exc)[:500]}
            log_event("dashboard.discovery.failed", {"error": str(exc)[:500]}, self.root / "data/events.jsonl")
            return self.last_job
        finally:
            self.run_lock.release()

    def update_finding(self, finding_id: str, body: dict) -> dict:
        if self.supabase.configured:
            records = self.supabase.list_findings()
            stored = next((item for item in records if item.get("finding_id") == finding_id), None)
            if stored is None:
                raise KeyError(finding_id)
            finding = Finding.from_dict(stored)
            status = str(body.get("status", ""))
            if status not in {"detected", "candidate", "under_review", "locally_reproduced", "validated", "rejected", "report_ready"}:
                raise ValueError(f"Unsupported finding status: {status}")
            if finding.status != status:
                finding.status = status
                finding.updated_at = datetime.now(timezone.utc).isoformat()
                finding.history.append({"status": status, "at": finding.updated_at, "reason": str(body.get("reason", ""))[:2000]})
            self.supabase.upsert_finding(finding.to_dict())
        else:
            finding = self.findings.update_status(finding_id, str(body.get("status", "")), str(body.get("reason", "")))
        log_event("finding.status_changed", {"finding_id": finding.finding_id, "status": finding.status}, self.root / "data/events.jsonl")
        if self.supabase.configured:
            self.supabase.record_event("finding.status_changed", {"finding_id": finding.finding_id, "status": finding.status})
        return finding.to_dict()


class Handler(BaseHTTPRequestHandler):
    service: DashboardService

    def _send(self, status: int, payload, content_type: str = "application/json") -> None:
        body = payload if isinstance(payload, bytes) else (json.dumps(payload).encode("utf-8") if content_type == "application/json" else str(payload).encode("utf-8"))
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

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
        if self.headers.get("Transfer-Encoding"):
            return False
        return self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() == "application/json"

    def _body(self) -> dict:
        try:
            raw_length = self.headers.get("Content-Length")
            if raw_length is None or not raw_length.strip():
                raise ValueError("content_length_required")
            length = int(raw_length)
        except (TypeError, ValueError):
            raise ValueError("invalid_content_length")
        if length < 0:
            raise ValueError("invalid_content_length")
        if length > MAX_REQUEST_BODY:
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
        if route in {"/", "/index.html"}:
            target = self.service.root / "dashboard/index.html"
            content_type = "text/html"
        elif route == "/app.css":
            target = self.service.root / "dashboard/app.css"
            content_type = "text/css"
        elif route == "/app.js":
            target = self.service.root / "dashboard/app.js"
            content_type = "application/javascript"
        elif route.startswith("/reports/"):
            candidate = (self.service.root / route.lstrip("/")).resolve()
            reports_root = (self.service.root / "reports").resolve()
            if reports_root == candidate or reports_root not in candidate.parents or not candidate.is_file():
                return self._send(404, {"error": "report_not_found"})
            try:
                return self._send(200, candidate.read_bytes(), "text/markdown" if candidate.suffix == ".md" else "application/json" if candidate.suffix == ".json" else "application/octet-stream")
            except OSError:
                return self._send(500, {"error": "report_read_failed"})
        else:
            routes = {
                "/api/overview": self.service.overview,
                "/api/programs": self.service.programs,
                "/api/tasks": self.service.tasks,
                "/api/executions": self.service.executions,
                "/api/chains": self.service.supported_chains,
                "/api/findings": lambda: [finding.to_dict() for finding in self.service.list_findings()],
                "/api/tools": lambda: self.service.tools(refresh=urlparse(self.path).query == "refresh=1"),
                "/api/integrations": self.service.integrations,
                "/api/reports": self.service.reports,
                "/api/audits": self.service.audits,
                "/api/settings": self.service.settings,
                "/api/logs": self.service.logs,
                "/api/test-status": self.service.test_status,
                "/api/github": self.service.github_status,
            }
            if route in routes:
                try:
                    return self._send(200, routes[route]())
                except (OSError, ValueError) as exc:
                    return self._send(500, {"error": "dashboard_data_unavailable", "detail": str(exc)[:200]})
            return self._send(404, {"error": "not_found"})
        try:
            return self._send(200, target.read_bytes(), content_type)
        except OSError:
            return self._send(404, {"error": "dashboard_asset_not_found"})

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
            except OSError:
                return self._send(500, {"error": "finding_write_failed"})
        return self._send(404, {"error": "not_found"})

    def log_message(self, format: str, *args) -> None:
        return


def _is_loopback_bind(host: str) -> bool:
    try:
        addresses = {item[4][0].split("%", 1)[0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
        return bool(addresses) and all(ipaddress.ip_address(address).is_loopback for address in addresses)
    except (OSError, ValueError):
        return False


def serve(root: str = ".", host: str = "127.0.0.1", port: int = 8787) -> None:
    if not _is_loopback_bind(host):
        raise ValueError("Dashboard must bind only to a loopback address (localhost, 127.0.0.1, or ::1)")
    service = DashboardService(root)
    handler = type("DashboardHandler", (Handler,), {"service": service})
    server = ThreadingHTTPServer((host, port), handler)
    print(f"SentinelSec dashboard (loopback only): http://{host}:{port}")
    try:
        server.serve_forever()
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve the local SentinelSec AI dashboard")
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    serve(args.root, args.host, args.port)


if __name__ == "__main__":
    main()
