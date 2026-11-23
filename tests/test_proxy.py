import pytest
import respx
import httpx
from fastapi.testclient import TestClient
from app.main import app
import os

@pytest.fixture
def client():
    # Set UPSTREAM_API_KEY for testing
    os.environ["UPSTREAM_API_KEY"] = "sk-test"
    # Need to reimport to pick up the new env var
    from importlib import reload
    from app import config
    reload(config)
    from app import main
    reload(main)
    with TestClient(app) as c:
        yield c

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
    resp = client.post("/v1/chat/completions", json=payload, headers={"Authorization": "Bearer sk-client-key"})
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
    resp = client.post("/v1/chat/completions", json=payload, headers={"Authorization": "Bearer sk-client-key"})
    assert resp.status_code == 200
    assert resp.headers["Content-Type"] == "text/event-stream"
    assert "Hello" in resp.text
    assert route.called

@respx.mock
def test_upstream_timeout_returns_504(client):
    route = respx.post("https://api.openai.com/v1/chat/completions").mock(side_effect=httpx.TimeoutException("timeout"))
    payload = {"model": "gpt-4", "messages": [{"role": "user", "content": "Hi"}]}
    resp = client.post("/v1/chat/completions", json=payload, headers={"Authorization": "Bearer sk-client-key"})
    assert resp.status_code == 504
    assert resp.json()["detail"] == "Gateway Timeout"