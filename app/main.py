from __future__ import annotations

import os
import sys
from hmac import compare_digest
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelsec.dashboard import DashboardService

service = DashboardService(ROOT)
app = FastAPI(title="SentinelSec AI Dashboard", docs_url=None, redoc_url=None)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
    )
    response.headers.setdefault("Cache-Control", "no-store")
    return response


def _is_production() -> bool:
    return os.getenv("VERCEL_ENV", "").strip().lower() == "production" or os.getenv("VERCEL", "") == "1"


def _authorize(token: str | None) -> None:
    expected = os.getenv("DASHBOARD_TOKEN", "").strip()
    # Fail closed in production: Vercel SSO is defense-in-depth, not the
    # application's own authorization. A missing token must never silently
    # expose the API if SSO is ever disabled or bypassed via a custom domain.
    # Non-production Vercel previews keep the SSO-only behaviour for usability,
    # but still enforce the token whenever one is configured.
    if not expected:
        if _is_production() and os.getenv("VERCEL_ENV", "").strip().lower() == "production":
            raise HTTPException(status_code=503, detail="DASHBOARD_TOKEN is not configured")
        if os.getenv("VERCEL") == "1":
            return
        raise HTTPException(status_code=503, detail="DASHBOARD_TOKEN is not configured")
    if not token or not compare_digest(token, expected):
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
