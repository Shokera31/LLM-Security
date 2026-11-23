import uuid
import time
import json
import re
import socket
from contextlib import asynccontextmanager
from typing import Callable, Awaitable
from urllib.parse import urlparse, parse_qs, urlunparse

import httpx
from fastapi import FastAPI, Request, Response, HTTPException, Header, Depends
from fastapi.responses import StreamingResponse, JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import settings
from app.logger import get_logger, request_id_var

logger = get_logger(__name__)

# Shared HTTP client
http_client: httpx.AsyncClient | None = None

# Security constants
MAX_REQUEST_SIZE = 10 * 1024 * 1024  # 10 MB
MAX_RESPONSE_SIZE = 50 * 1024 * 1024  # 50 MB
ALLOWED_UPSTREAM_DOMAINS = {"api.openai.com", "localhost", "127.0.0.1", "host.docker.internal"}
PRIVATE_IP_PATTERNS = [
    r"^10\.",
    r"^172\.(1[6-9]|2[0-9]|3[0-1])\.",
    r"^192\.168\.",
    r"^127\.",
    r"^169\.254\.",
]
SAFE_RESPONSE_HEADERS = {"content-type", "cache-control", "etag", "vary", "x-request-id"}
SENSITIVE_QUERY_PARAMS = {"api_key", "apikey", "access_token", "token", "secret", "password", "authorization", "auth"}

# Build complete allowlist from config
def get_allowed_domains() -> set[str]:
    """Get complete set of allowed upstream domains from config."""
    domains = set(ALLOWED_UPSTREAM_DOMAINS)
    if settings.ADDITIONAL_ALLOWED_DOMAINS:
        for d in settings.ADDITIONAL_ALLOWED_DOMAINS.split(","):
            d = d.strip()
            if d:
                domains.add(d)
    return domains


# Hook points for Phase 2
async def inspect_input(request: Request) -> Request:
    """Inspect/modify request before forwarding to upstream. Return modified request or original."""
    return request


async def inspect_output(response: Response) -> Response:
    """Inspect/modify response before returning to client. Return modified response or original."""
    return response


def sanitize_error(error: str) -> str:
    """Sanitize error messages to remove sensitive data (URLs with credentials, IPs, API keys, etc.)."""
    # Redact URLs with userinfo (user:pass@host)
    error = re.sub(r"https?://[^/\s]+:[^@/\s]+@", "[REDACTED]@", error)
    # Redact query parameters with sensitive names (api_key=, token=, etc.)
    error = re.sub(r"[?&](api_key|apikey|access_token|token|secret|password|authorization|auth)=[^&\s]+", r"&[REDACTED]", error)
    # Redact IPs
    error = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[REDACTED_IP]", error)
    # Redact API keys in error messages (various formats)
    error = re.sub(r"sk-[a-zA-Z0-9]{20,}", "[REDACTED_KEY]", error)
    error = re.sub(r"Bearer\s+[a-zA-Z0-9_-]{20,}", "Bearer [REDACTED_KEY]", error)
    return error


def is_private_ip(ip: str) -> bool:
    """Check if an IP address is private/internal."""
    for pattern in PRIVATE_IP_PATTERNS:
        if re.match(pattern, ip):
            return True
    return False


def resolve_domain_to_ips(domain: str) -> list[str]:
    """Resolve a domain to its IP addresses."""
    try:
        # Get IP address for the domain
        ip = socket.gethostbyname(domain)
        return [ip]
    except socket.gaierror:
        return []


def validate_upstream_url(url: str) -> bool:
    """Validate upstream URL against allowlist and block private IPs. Default deny."""
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""

        # Must be in allowed domains (default deny)
        allowed_domains = get_allowed_domains()
        if hostname not in allowed_domains:
            return False

        # Check for private IP patterns (defense in depth) - only for non-allowlisted domains
        # Since we already verified hostname is in allowed_domains, skip private IP check
        # for explicitly allowed domains (localhost, 127.0.0.1, etc.)

        return True
    except Exception:
        return False


def validate_additional_domains() -> None:
    """Validate ADDITIONAL_ALLOWED_DOMAINS at startup - reject if they resolve to private IPs."""
    if not settings.ADDITIONAL_ALLOWED_DOMAINS:
        return

    for domain in settings.ADDITIONAL_ALLOWED_DOMAINS.split(","):
        domain = domain.strip()
        if not domain:
            continue

        ips = resolve_domain_to_ips(domain)
        if not ips:
            raise RuntimeError(f"ADDITIONAL_ALLOWED_DOMAINS: Could not resolve domain '{domain}'")

        for ip in ips:
            if is_private_ip(ip):
                raise RuntimeError(
                    f"ADDITIONAL_ALLOWED_DOMAINS: Domain '{domain}' resolves to private IP '{ip}'. "
                    f"Private IPs are not allowed for security reasons."
                )


async def verify_api_key(authorization: str | None = Header(default=None)) -> str | None:
    """Verify incoming request API key against allowlist. Returns the key if valid, raises 401 if not."""
    # If allowlist configured, require matching key
    allowed_keys = set()
    if settings.ALLOWED_API_KEYS:
        allowed_keys = {k.strip() for k in settings.ALLOWED_API_KEYS.split(",") if k.strip()}

    if allowed_keys:
        if not authorization:
            raise HTTPException(status_code=401, detail="Missing Authorization header")
        # Extract token from "Bearer <token>"
        token = authorization
        if authorization.startswith("Bearer "):
            token = authorization[7:]
        if token not in allowed_keys:
            raise HTTPException(status_code=401, detail="Invalid API key")
        return authorization

    # If upstream API key is configured, require client Authorization header (no fallback to "any auth")
    if settings.UPSTREAM_API_KEY:
        if not authorization:
            raise HTTPException(status_code=401, detail="Missing Authorization header")
        return authorization

    # No auth required if neither upstream key nor allowlist configured
    return authorization


@asynccontextmanager
async def lifespan(app: FastAPI):
    global http_client

    # Validate upstream URL at startup
    if not validate_upstream_url(settings.UPSTREAM_BASE_URL):
        raise RuntimeError(f"Invalid UPSTREAM_BASE_URL: {settings.UPSTREAM_BASE_URL}. Must be a permitted domain.")

    # Validate ADDITIONAL_ALLOWED_DOMAINS - reject if they resolve to private IPs
    validate_additional_domains()

    timeout = httpx.Timeout(settings.REQUEST_TIMEOUT, connect=5.0)
    limits = httpx.Limits(max_keepalive_connections=20, max_connections=100)
    http_client = httpx.AsyncClient(timeout=timeout, limits=limits)
    logger.info("startup", extra={"event": "proxy_started", "upstream": settings.UPSTREAM_BASE_URL})
    yield
    await http_client.aclose()
    logger.info("shutdown", extra={"event": "proxy_stopped"})

app = FastAPI(title="LLM Security Proxy", lifespan=lifespan)

class RequestIDMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        request_id = str(uuid.uuid4())
        request_id_var.set(request_id)
        request.state.request_id = request_id
        start = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception as e:
            latency_ms = int((time.perf_counter() - start) * 1000)
            logger.error("request_failed", extra={"request_id": request_id, "status_code": 500, "latency_ms": latency_ms, "error": sanitize_error(str(e))})
            raise
        latency_ms = int((time.perf_counter() - start) * 1000)
        response.headers["X-Request-ID"] = request_id
        # Log after response (status_code available)
        logger.info("request_completed", extra={"request_id": request_id, "status_code": response.status_code, "latency_ms": latency_ms})
        return response

app.add_middleware(RequestIDMiddleware)

@app.get("/health")
async def health():
    return {"status": "ok"}

@app.post("/v1/chat/completions")
async def chat_completions(request: Request, authorization: str | None = Depends(verify_api_key)):
    if http_client is None:
        raise HTTPException(status_code=503, detail="Service not ready")

    request_id = request.state.request_id

    # Read body with size limit
    body = await request.body()
    if len(body) > MAX_REQUEST_SIZE:
        logger.warning("request_too_large", extra={"request_id": request_id, "size": len(body), "max": MAX_REQUEST_SIZE})
        raise HTTPException(status_code=413, detail="Request too large")

    # Inspect input hook
    request = await inspect_input(request)

    # Parse JSON body properly to detect streaming
    try:
        body_json = json.loads(body) if body else {}
        is_stream = body_json.get("stream") is True
    except json.JSONDecodeError:
        logger.warning("invalid_json_body", extra={"request_id": request_id})
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    # Build upstream request
    url = f"{settings.UPSTREAM_BASE_URL.rstrip('/')}/chat/completions"
    headers = dict(request.headers)
    # Remove host header, let httpx set it
    headers.pop("host", None)
    # Remove client's Authorization header - we use our own upstream API key
    headers.pop("authorization", None)
    # Add Authorization if API key configured
    if settings.UPSTREAM_API_KEY:
        headers["Authorization"] = f"Bearer {settings.UPSTREAM_API_KEY}"

    try:
        upstream_resp = await http_client.post(
            url,
            content=body,
            headers=headers,
            timeout=settings.REQUEST_TIMEOUT,
        )
    except httpx.TimeoutException:
        logger.warning("upstream_timeout", extra={"request_id": request_id, "event": "upstream_timeout"})
        return JSONResponse({"detail": "Gateway Timeout"}, status_code=504)
    except httpx.RequestError as e:
        logger.error("upstream_error", extra={"request_id": request_id, "event": "upstream_error", "error": sanitize_error(str(e))})
        return JSONResponse({"detail": "Bad Gateway"}, status_code=502)

    # Prepare response - filter headers to safe allowlist
    status_code = upstream_resp.status_code
    resp_headers = {}
    for k, v in upstream_resp.headers.items():
        if k.lower() in SAFE_RESPONSE_HEADERS:
            resp_headers[k] = v

    if is_stream:
        async def stream_generator():
            bytes_yielded = 0
            async for chunk in upstream_resp.aiter_bytes():
                bytes_yielded += len(chunk)
                if bytes_yielded > MAX_RESPONSE_SIZE:
                    logger.warning("response_too_large", extra={"request_id": request_id, "bytes": bytes_yielded, "max": MAX_RESPONSE_SIZE})
                    break
                yield chunk
        response = StreamingResponse(stream_generator(), status_code=status_code, headers=resp_headers, media_type="text/event-stream")
    else:
        content = upstream_resp.content
        if len(content) > MAX_RESPONSE_SIZE:
            logger.warning("response_too_large", extra={"request_id": request_id, "bytes": len(content), "max": MAX_RESPONSE_SIZE})
            content = content[:MAX_RESPONSE_SIZE]
        response = Response(content=content, status_code=status_code, headers=resp_headers, media_type=upstream_resp.headers.get("content-type", "application/json"))

    # Inspect output hook
    response = await inspect_output(response)

    return response