from __future__ import annotations

import os
import sys
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelsec.dashboard import DashboardService

service = DashboardService(ROOT)
app = FastAPI(title="SentinelSec AI Dashboard", docs_url=None, redoc_url=None)


def _authorize(token: str | None) -> None:
    expected = os.getenv("DASHBOARD_TOKEN", "").strip()
    # The Vercel project is protected by SSO. A token is still required when
    # the app is moved to a custom/public domain or when explicitly configured.
    if not expected and os.getenv("VERCEL") == "1":
        return
    if not expected:
        raise HTTPException(status_code=503, detail="DASHBOARD_TOKEN is not configured")
    if token != expected:
        raise HTTPException(status_code=401, detail="unauthorized")


@app.get("/api/health")
def health() -> dict:
    storage = service.supabase.status()
    return {
        "status": "ok" if storage.get("configured") else "degraded",
        "service": "sentinelsec-dashboard",
        "storage": storage,
    }


@app.get("/api/overview")
def overview(x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token)
    return service.overview()


@app.get("/api/programs")
def programs(x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token)
    return service.programs()


@app.get("/api/tasks")
def tasks(x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token)
    return service.tasks()


@app.get("/api/executions")
def executions(x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token)
    return service.executions()


@app.get("/api/chains")
def chains(x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token)
    return service.supported_chains()


@app.get("/api/tools")
def tools(x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token)
    return service.tools()


@app.get("/api/integrations")
def integrations(x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token)
    return service.integrations()


@app.get("/api/findings")
def findings(x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token)
    return [finding.to_dict() for finding in service.list_findings()]


@app.get("/api/reports")
def reports(x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token)
    return service.reports()


@app.get("/api/audits")
def audits(x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token)
    return service.audits()


@app.get("/api/settings")
def settings(x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token)
    return service.settings()


@app.get("/api/logs")
def logs(x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token)
    return service.logs()


@app.get("/api/test-status")
def test_status(x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token)
    return service.test_status()


@app.get("/api/github")
def github(x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token)
    return service.github_status()


@app.api_route("/api/{path:path}", methods=["POST", "PUT", "PATCH", "DELETE"])
def read_only_api(path: str):
    raise HTTPException(status_code=405, detail="cloud dashboard is read-only; use the isolated runner")


@app.exception_handler(HTTPException)
async def http_error(_: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"error": exc.detail})


# Static assets are mounted last so /api routes remain authoritative.
app.mount("/", StaticFiles(directory=ROOT / "dashboard", html=True), name="dashboard")
