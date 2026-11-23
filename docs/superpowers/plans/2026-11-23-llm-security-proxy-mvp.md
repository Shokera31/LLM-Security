# LLM Security Reverse Proxy MVP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a transparent reverse proxy for LLM chat completions that forwards requests to an upstream provider (OpenAI/Ollama) with structured logging, request IDs, streaming support, and hook points for future security features.

**Architecture:** FastAPI application with lifespan-managed httpx.AsyncClient. Single proxy endpoint forwards JSON/SSE transparently. pydantic-settings for config. Standard logging with JSON formatter for SIEM readiness. Placeholder hook functions for Phase 2 security guards.

**Tech Stack:** FastAPI, httpx, pydantic-settings, uvicorn, pytest, respx

**Spec:** Pasted user requirements in conversation (Phase 1 Transparent Reverse Proxy)

## Global Constraints

- Python 3.10+
- Config via `.env` with `UPSTREAM_BASE_URL` (default `https://api.openai.com/v1` or `http://localhost:11434/v1`), `UPSTREAM_API_KEY`, `REQUEST_TIMEOUT` (default `30.0`)
- Never log raw API keys or Authorization headers
- Structured JSON logs: `timestamp`, `level`, `event`, `request_id`, `status_code`, `latency_ms`
- `X-Request-ID` UUID in every response header and log
- Graceful error handling: no internal stack traces to client
- Hook points: `inspect_input(request)` before upstream, `inspect_output(response)` before return

## Review Focus

| Input / Condition | Expected Behavior |
|-------------------|-------------------|
| Missing/invalid `UPSTREAM_BASE_URL` | Clear startup error, not silent misconfiguration |
| Upstream returns non-JSON error body | Proxy returns same status, logs error, no crash |
| Client disconnects during streaming | Clean handler shutdown, no resource leak |
| Very large request/response bodies | No OOM; streaming handled incrementally |
| Malformed JSON from client | 400 Bad Request with clean error, not 500 |

---

### Task 1: Project scaffolding and config

**Files:**
- Create: `app/config.py`
- Create: `.env.example`
- Create: `requirements.txt`

**Interfaces:**
- Produces: `Settings` class with `UPSTREAM_BASE_URL`, `UPSTREAM_API_KEY`, `REQUEST_TIMEOUT`

- [ ] **Step 1: Write the failing test**

```python
# tests/test_config.py
def test_settings_loads_from_env(monkeypatch):
    monkeypatch.setenv("UPSTREAM_BASE_URL", "http://test:1234/v1")
    monkeypatch.setenv("UPSTREAM_API_KEY", "sk-test")
    monkeypatch.setenv("REQUEST_TIMEOUT", "45.0")
    from app.config import Settings
    s = Settings()
    assert s.UPSTREAM_BASE_URL == "http://test:1234/v1"
    assert s.UPSTREAM_API_KEY == "sk-test"
    assert s.REQUEST_TIMEOUT == 45.0

def test_settings_defaults(monkeypatch):
    monkeypatch.delenv("UPSTREAM_BASE_URL", raising=False)
    monkeypatch.delenv("UPSTREAM_API_KEY", raising=False)
    monkeypatch.delenv("REQUEST_TIMEOUT", raising=False)
    from app.config import Settings
    s = Settings()
    assert s.UPSTREAM_BASE_URL in ("https://api.openai.com/v1", "http://localhost:11434/v1")
    assert s.UPSTREAM_API_KEY is None
    assert s.REQUEST_TIMEOUT == 30.0
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_config.py -v`
Expected: FAIL (module not found)

- [ ] **Step 3: Implement `app/config.py`**

```python
# app/config.py
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    UPSTREAM_BASE_URL: str = "https://api.openai.com/v1"
    UPSTREAM_API_KEY: str | None = None
    REQUEST_TIMEOUT: float = 30.0

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

settings = Settings()
```

- [ ] **Step 4: Create `.env.example`**

```bash
# .env.example
UPSTREAM_BASE_URL=https://api.openai.com/v1
UPSTREAM_API_KEY=sk-your-key-here
REQUEST_TIMEOUT=30.0
```

- [ ] **Step 5: Create `requirements.txt`**

```text
fastapi>=0.110.0
httpx>=0.27.0
pydantic-settings>=2.1.0
uvicorn>=0.29.0
pytest>=8.0.0
respx>=0.21.0
pytest-asyncio>=0.23.0
```

- [ ] **Step 6: Run test to verify it passes**

Run: `pytest tests/test_config.py -v`
Expected: PASS

- [ ] **Step 7: Commit**

```bash
git add app/config.py .env.example requirements.txt tests/test_config.py
git commit -m "feat: add config management with pydantic-settings"
```

---

### Task 2: Structured JSON logger

**Files:**
- Create: `app/logger.py`
- Test: `tests/test_logger.py`

**Interfaces:**
- Consumes: `Settings` (for log level if needed)
- Produces: `get_logger(name)` returning configured `logging.Logger`, `request_id_var` contextvar

- [ ] **Step 1: Write the failing test**

```python
# tests/test_logger.py
import json
import logging
from io import StringIO
from app.logger import get_logger, request_id_var

def test_logger_outputs_json(capfd):
    logger = get_logger("test")
    logger.info("test event", extra={"request_id": "abc-123", "status_code": 200, "latency_ms": 42})
    out = capfd.readouterr().out
    log = json.loads(out.strip())
    assert log["event"] == "test event"
    assert log["request_id"] == "abc-123"
    assert log["status_code"] == 200
    assert log["latency_ms"] == 42
    assert "timestamp" in log
    assert log["level"] == "INFO"

def test_logger_no_sensitive_data(capfd):
    logger = get_logger("test")
    logger.info("request", extra={"request_id": "x", "authorization": "Bearer sk-secret"})
    out = capfd.readouterr().out
    assert "sk-secret" not in out
    assert "Bearer" not in out
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_logger.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `app/logger.py`**

```python
# app/logger.py
import logging
import json
import sys
from contextvars import ContextVar
from datetime import datetime
from typing import Any

request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)

class JSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        log_data = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "level": record.levelname,
            "event": record.getMessage(),
        }
        # Add extra fields
        for key, value in record.__dict__.items():
            if key not in ("name", "msg", "args", "created", "filename", "funcName",
                           "levelname", "levelno", "lineno", "module", "msecs",
                           "message", "name", "pathname", "process", "processName",
                           "relativeCreated", "thread", "threadName", "exc_info",
                           "exc_text", "stack_info", "getMessage"):
                # Redact sensitive fields
                if key.lower() in ("authorization", "api_key", "apikey", "password", "secret", "token"):
                    value = "[REDACTED]"
                log_data[key] = value
        # Add request_id from contextvar if not in extra
        if "request_id" not in log_data:
            log_data["request_id"] = request_id_var.get()
        return json.dumps(log_data)

def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JSONFormatter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_logger.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add app/logger.py tests/test_logger.py
git commit -m "feat: add structured JSON logger with request_id context"
```

---

### Task 3: FastAPI app with lifespan, health endpoint, and proxy endpoint

**Files:**
- Create: `app/main.py`
- Test: `tests/test_proxy.py`

**Interfaces:**
- Consumes: `Settings` from `app.config`, `get_logger` and `request_id_var` from `app.logger`
- Produces: FastAPI `app` with `/health` and `/v1/chat/completions`, `inspect_input`, `inspect_output` hooks

- [ ] **Step 1: Write the failing test**

```python
# tests/test_proxy.py
import pytest
import respx
import httpx
from fastapi.testclient import TestClient

@pytest.fixture
def client():
    from app.main import app
    return TestClient(app)

def test_health_endpoint(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}

@respx.mock
def test_chat_completions_forwards_request(client):
    route = respx.post("https://api.openai.com/v1/chat/completions").mock(
        return_value=httpx.Response(200, json={"id": "chatcmpl-123", "object": "chat.completion", "choices": [{"message": {"role": "assistant", "content": "Hello!"}}]})
    )
    payload = {"model": "gpt-4", "messages": [{"role": "user", "content": "Hi"}]}
    resp = client.post("/v1/chat/completions", json=payload)
    assert resp.status_code == 200
    assert "X-Request-ID" in resp.headers
    assert route.called
    assert route.calls.last.request.headers["Authorization"] == "Bearer sk-test"

@respx.mock
def test_chat_completions_streaming(client):
    sse_data = 'data: {"choices":[{"delta":{"content":"Hello"}}]}\n\ndata: [DONE]\n\n'
    route = respx.post("https://api.openai.com/v1/chat/completions").mock(
        return_value=httpx.Response(200, text=sse_data, headers={"Content-Type": "text/event-stream"})
    )
    payload = {"model": "gpt-4", "messages": [{"role": "user", "content": "Hi"}], "stream": True}
    resp = client.post("/v1/chat/completions", json=payload)
    assert resp.status_code == 200
    assert resp.headers["Content-Type"] == "text/event-stream"
    assert "Hello" in resp.text
    assert route.called

@respx.mock
def test_upstream_timeout_returns_504(client):
    route = respx.post("https://api.openai.com/v1/chat/completions").mock(side_effect=httpx.TimeoutException("timeout"))
    payload = {"model": "gpt-4", "messages": [{"role": "user", "content": "Hi"}]}
    resp = client.post("/v1/chat/completions", json=payload)
    assert resp.status_code == 504
    assert resp.json()["detail"] == "Gateway Timeout"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_proxy.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `app/main.py`**

```python
# app/main.py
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
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_proxy.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add app/main.py tests/test_proxy.py
git commit -m "feat: add FastAPI proxy with health, chat completions, streaming, and hooks"
```

---

### Task 4: Integration test run and verification

**Files:**
- Test: `tests/test_proxy.py` (existing)

**Interfaces:**
- Consumes: All previous tasks

- [ ] **Step 1: Install dependencies**

Run: `pip install -r requirements.txt`
Expected: Success

- [ ] **Step 2: Run all tests**

Run: `pytest -v`
Expected: All tests PASS

- [ ] **Step 3: Commit**

```bash
git add -A
git commit -m "chore: verify all tests pass"
```

---

### Task 5: Manual verification (optional)

**Files:** None

- [ ] **Step 1: Start server**

Run: `uvicorn app.main:app --reload`
Expected: Server starts on http://localhost:8000

- [ ] **Step 2: Test health endpoint**

Run: `curl http://localhost:8000/health`
Expected: `{"status":"ok"}`

- [ ] **Step 3: Test proxy (requires valid UPSTREAM_API_KEY in .env)**

Run: `curl -X POST http://localhost:8000/v1/chat/completions -H "Content-Type: application/json" -d '{"model":"gpt-4","messages":[{"role":"user","content":"Hi"}]}'`
Expected: Upstream response with X-Request-ID header

- [ ] **Step 4: Stop server**

Ctrl+C