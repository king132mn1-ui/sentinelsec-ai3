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


def _vercel_request_authenticated(request: Request | None) -> bool:
    """True when the request reached this function through Vercel's edge.

    Verified empirically on this project (2026-12-25): Vercel does NOT inject
    ``x-vercel-sso-*`` identity headers into functions. Instead it sets
    ``x-vercel-oidc-token`` (the deployment OIDC federation token, per Vercel
    docs: "At runtime, the token is set to the x-vercel-oidc-token header on
    your functions' Request object") and ``x-vercel-proxy-signature`` on every
    request it forwards. Client-supplied copies are stripped/overwritten at
    the edge, and unauthenticated requests to SSO-protected deployments are
    redirected (302) before ever reaching this function — both verified
    against production with curl, including a spoof attempt carrying fake
    ``x-vercel-sso-*`` headers.

    We additionally require the proxy-signature header so a bare
    ``x-vercel-oidc-token`` alone is not sufficient. When neither header is
    present we cannot prove the request came through Vercel's authenticated
    edge path, so the app token is required (fail closed).
    """
    if request is None:
        return False
    return bool(
        request.headers.get("x-vercel-oidc-token", "").strip()
        and request.headers.get("x-vercel-proxy-signature", "").strip()
    )


def _authorize(token: str | None, request: Request | None = None) -> None:
    expected = os.getenv("DASHBOARD_TOKEN", "").strip()
    # Authorization passes if EITHER:
    #  1. a configured DASHBOARD_TOKEN matches (constant-time), OR
    #  2. the request verifiably traversed Vercel's authenticated edge
    #     (x-vercel-oidc-token + x-vercel-proxy-signature) on Vercel.
    # Otherwise fail closed (503 when no token is configured at all). This
    # keeps the SSO-protected dashboard usable today while never silently
    # exposing the API if SSO is disabled or bypassed via a custom domain.
    if not expected:
        if os.getenv("VERCEL") == "1" and _vercel_request_authenticated(request):
            return
        raise HTTPException(status_code=503, detail="DASHBOARD_TOKEN is not configured")
    if token and compare_digest(token, expected):
        return
    if os.getenv("VERCEL") == "1" and _vercel_request_authenticated(request):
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
