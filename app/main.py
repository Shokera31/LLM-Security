import uuid
import time
from contextlib import asynccontextmanager
from typing import Callable, Awaitable

import httpx
from fastapi import FastAPI, Request, Response, HTTPException
from fastapi.responses import StreamingResponse, JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import settings
from app.logger import get_logger, request_id_var

logger = get_logger(__name__)

# Shared HTTP client
http_client: httpx.AsyncClient | None = None

# Hook points for Phase 2
async def inspect_input(request: Request) -> Request:
    """Inspect/modify request before forwarding to upstream. Return modified request or original."""
    return request

async def inspect_output(response: Response) -> Response:
    """Inspect/modify response before returning to client. Return modified response or original."""
    return response

@asynccontextmanager
async def lifespan(app: FastAPI):
    global http_client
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
            logger.error("request_failed", extra={"request_id": request_id, "status_code": 500, "latency_ms": latency_ms, "error": str(e)})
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
async def chat_completions(request: Request):
    if http_client is None:
        raise HTTPException(status_code=503, detail="Service not ready")

    request_id = request.state.request_id
    body = await request.body()

    # Inspect input hook
    request = await inspect_input(request)

    # Build upstream request
    url = f"{settings.UPSTREAM_BASE_URL.rstrip('/')}/chat/completions"
    headers = dict(request.headers)
    # Remove host header, let httpx set it
    headers.pop("host", None)
    # Add Authorization if API key configured
    if settings.UPSTREAM_API_KEY:
        headers["Authorization"] = f"Bearer {settings.UPSTREAM_API_KEY}"

    # Check if streaming
    is_stream = b'"stream":true' in body.replace(b" ", b"").lower() or b'"stream": true' in body.lower()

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
        logger.error("upstream_error", extra={"request_id": request_id, "event": "upstream_error", "error": str(e)})
        return JSONResponse({"detail": "Bad Gateway"}, status_code=502)

    # Prepare response
    status_code = upstream_resp.status_code
    resp_headers = dict(upstream_resp.headers)
    # Remove headers we shouldn't forward
    resp_headers.pop("content-length", None)
    resp_headers.pop("transfer-encoding", None)

    if is_stream:
        async def stream_generator():
            async for chunk in upstream_resp.aiter_bytes():
                yield chunk
        response = StreamingResponse(stream_generator(), status_code=status_code, headers=resp_headers, media_type="text/event-stream")
    else:
        response = Response(content=upstream_resp.content, status_code=status_code, headers=resp_headers, media_type=upstream_resp.headers.get("content-type", "application/json"))

    # Inspect output hook
    response = await inspect_output(response)

    return response