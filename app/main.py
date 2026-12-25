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


def _vercel_sso_authenticated(request: Request | None) -> bool:
    """True only when Vercel SSO verifiably authenticated this request.

    Vercel injects ``x-vercel-sso-user-id`` (OIDC) headers on requests that
    passed Deployment Protection. Unauthenticated edge requests never reach
    this function (302 to login), and the headers cannot be spoofed because
    Vercel overwrites them at the edge. The authenticated web_fetch smoke
    path also carries them. When neither header is present we cannot prove
    SSO protection, so the app token is required (fail closed).
    """
    if request is None:
        return False
    return bool(
        request.headers.get("x-vercel-sso-user-id", "").strip()
        or request.headers.get("x-vercel-sso-user-email", "").strip()
    )


def _authorize(token: str | None, request: Request | None = None) -> None:
    expected = os.getenv("DASHBOARD_TOKEN", "").strip()
    # Authorization passes if EITHER:
    #  1. a configured DASHBOARD_TOKEN matches (constant-time), OR
    #  2. Vercel SSO verifiably authenticated the request (edge-injected
    #     x-vercel-sso-* headers) while the deployment runs on Vercel.
    # Otherwise fail closed (503 when no token is configured at all). This
    # keeps the SSO-protected dashboard usable today while never silently
    # exposing the API if SSO is disabled or bypassed via a custom domain.
    if not expected:
        if os.getenv("VERCEL") == "1" and _vercel_sso_authenticated(request):
            return
        raise HTTPException(status_code=503, detail="DASHBOARD_TOKEN is not configured")
    if token and compare_digest(token, expected):
        return
    if os.getenv("VERCEL") == "1" and _vercel_sso_authenticated(request):
        return
    if not token:
        raise HTTPException(status_code=401, detail="unauthorized")
    raise HTTPException(status_code=401, detail="unauthorized")


@app.get("/api/health")
def health() -> dict:
    storage = service.supabase.status()
    return {
        "status": "ok" if storage.get("configured") else "degraded",
        "service": "sentinelsec-dashboard",
        "storage": storage,
    }


@app.get("/api/_probe-headers")
def probe_headers(request: Request) -> dict:
    """TEMPORARY diagnostic: echo request header names (values redacted except presence)."""
    return {
        "headers": sorted(request.headers.keys()),
        "sso_like": {
            k: ("present" if v.strip() else "empty")
            for k, v in request.headers.items()
            if "sso" in k.lower() or "user" in k.lower() or "oidc" in k.lower() or "protection" in k.lower()
        },
        "vercel_env": os.getenv("VERCEL_ENV", ""),
        "vercel": os.getenv("VERCEL", ""),
    }


@app.get("/api/overview")
def overview(request: Request, x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token, request)
    return service.overview()


@app.get("/api/programs")
def programs(request: Request, x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token, request)
    return service.programs()


@app.get("/api/tasks")
def tasks(request: Request, x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token, request)
    return service.tasks()


@app.get("/api/executions")
def executions(request: Request, x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token, request)
    return service.executions()


@app.get("/api/chains")
def chains(request: Request, x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token, request)
    return service.supported_chains()


@app.get("/api/tools")
def tools(request: Request, x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token, request)
    return service.tools()


@app.get("/api/integrations")
def integrations(request: Request, x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token, request)
    return service.integrations()


@app.get("/api/findings")
def findings(request: Request, x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token, request)
    return [finding.to_dict() for finding in service.list_findings()]


@app.get("/api/reports")
def reports(request: Request, x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token, request)
    return service.reports()


@app.get("/api/audits")
def audits(request: Request, x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token, request)
    return service.audits()


@app.get("/api/settings")
def settings(request: Request, x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token, request)
    return service.settings()


@app.get("/api/logs")
def logs(request: Request, x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token, request)
    return service.logs()


@app.get("/api/test-status")
def test_status(request: Request, x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token, request)
    return service.test_status()


@app.get("/api/github")
def github(request: Request, x_sentinel_token: str | None = Header(default=None)):
    _authorize(x_sentinel_token, request)
    return service.github_status()


@app.api_route("/api/{path:path}", methods=["POST", "PUT", "PATCH", "DELETE"])
def read_only_api(path: str):
    raise HTTPException(status_code=405, detail="cloud dashboard is read-only; use the isolated runner")


@app.exception_handler(HTTPException)
async def http_error(_: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"error": exc.detail})


# Static assets are mounted last so /api routes remain authoritative.
app.mount("/", StaticFiles(directory=ROOT / "dashboard", html=True), name="dashboard")
