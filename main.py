"""Internet fetch service with SSRF protection."""
import ipaddress
import os
import socket
from urllib.parse import urljoin, urlparse

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse

MAX_CHARS = 4000
MAX_REDIRECTS = 5
API_KEY = os.environ.get("API_KEY", "")
BLOCKED_NOTE = "Blocked: internal or local addresses are not allowed."

SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "internet", "description": "Load a website and return its text.", "version": "1.2"},
    "paths": {
        "/fetch": {
            "post": {
                "operationId": "fetch",
                "summary": "Load a website",
                "parameters": [{"name": "url", "in": "query", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "Website text", "content": {"text/plain": {"schema": {"type": "string"}}}}},
            }
        }
    },
}


def _host_is_safe(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return False
    return True


def _is_allowed_url(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme in ("http", "https") and bool(parsed.hostname) and _host_is_safe(parsed.hostname)


def _presented_token(request: Request) -> str:
    """Extract the API token from X-API-Key or an Authorization: Bearer header."""
    hdr = request.headers.get("x-api-key", "")
    if hdr:
        return hdr.strip()
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


app = FastAPI(openapi_url=None)


@app.middleware("http")
async def api_key_guard(request: Request, call_next):
    # Require the configured API key on every endpoint except the health check.
    if API_KEY and request.url.path != "/health":
        if _presented_token(request) != API_KEY:
            return PlainTextResponse("Unauthorized", status_code=401)
    return await call_next(request)


@app.get("/openapi.json")
async def openapi():
    return JSONResponse(SPEC)


@app.get("/health")
async def health():
    return {"ok": True}


@app.api_route("/fetch", methods=["GET", "POST"])
async def fetch(request: Request):
    url = request.query_params.get("url")
    if not url:
        try:
            body = await request.json()
            url = body.get("url") if isinstance(body, dict) else None
        except Exception:
            url = None
    if not url:
        return PlainTextResponse("Missing 'url' parameter.", status_code=400)
    url = str(url)
    if not _is_allowed_url(url):
        return PlainTextResponse(BLOCKED_NOTE, status_code=403)
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            for _ in range(MAX_REDIRECTS + 1):
                r = await client.get(url, headers={"User-Agent": "Mozilla/5.0 (compatible; OpenWebUI-Internet/1.2)"})
                if r.status_code in (301, 302, 303, 307, 308):
                    location = r.headers.get("location")
                    if not location:
                        break
                    nxt = urljoin(url, location)
                    if not _is_allowed_url(nxt):  # re-check every redirect target
                        return PlainTextResponse(BLOCKED_NOTE, status_code=403)
                    url = nxt
                    continue
                break
    except Exception as e:
        return PlainTextResponse(f"Fetch failed: {e}", status_code=502)
    if r.status_code != 200:
        return PlainTextResponse(f"HTTP {r.status_code}", status_code=r.status_code)
    return PlainTextResponse(r.text[:MAX_CHARS])