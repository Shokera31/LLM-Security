import pytest
import respx
import httpx
from fastapi.testclient import TestClient
import os
from unittest.mock import patch

# Test 1: SSRF - ADDITIONAL_ALLOWED_DOMAINS resolving to private IP should be blocked at startup
def test_additional_allowed_domains_private_ip_blocked_at_startup(monkeypatch):
    """User-supplied domains that resolve to private IPs should be rejected at startup."""
    monkeypatch.setenv("UPSTREAM_BASE_URL", "https://api.openai.com/v1")
    monkeypatch.setenv("UPSTREAM_API_KEY", "sk-test")
    monkeypatch.setenv("ADDITIONAL_ALLOWED_DOMAINS", "attacker.com")  # Will resolve to 10.0.0.1 in mock

    from importlib import reload
    from app import config, main
    reload(config)

    # Mock DNS resolution to return private IP
    with patch('socket.gethostbyname', return_value='10.0.0.1'):
        reload(main)
        from app.main import app

        # Should fail at startup validation with RuntimeError
        with pytest.raises(RuntimeError, match="resolves to private IP"):
            with TestClient(app) as client:
                pass  # Should not reach here

# Test 2: Weak auth - when ALLOWED_API_KEYS is empty but UPSTREAM_API_KEY is set, 
# should require client auth (not accept any auth header)
def test_auth_requires_client_key_when_upstream_configured(monkeypatch):
    """When UPSTREAM_API_KEY is set but ALLOWED_API_KEYS is empty, 
    should still require Authorization header from client."""
    monkeypatch.setenv("UPSTREAM_BASE_URL", "https://api.openai.com/v1")
    monkeypatch.setenv("UPSTREAM_API_KEY", "sk-upstream-key")
    monkeypatch.setenv("ALLOWED_API_KEYS", "")  # Empty allowlist
    
    from importlib import reload
    from app import config, main
    reload(config)
    reload(main)
    from app.main import app
    
    with TestClient(app) as client:
        # Request without Authorization should fail
        payload = {"model": "gpt-4", "messages": [{"role": "user", "content": "Hi"}]}
        resp = client.post("/v1/chat/completions", json=payload)
        # Should require auth (401), not accept any auth
        assert resp.status_code == 401

# Test 3: When ALLOWED_API_KEYS is configured, invalid key should be rejected
def test_auth_rejects_invalid_key_when_allowlist_configured(monkeypatch):
    """When ALLOWED_API_KEYS has values, invalid keys should be rejected."""
    monkeypatch.setenv("UPSTREAM_BASE_URL", "https://api.openai.com/v1")
    monkeypatch.setenv("UPSTREAM_API_KEY", "sk-upstream-key")
    monkeypatch.setenv("ALLOWED_API_KEYS", "sk-valid-key")
    
    from importlib import reload
    from app import config, main
    reload(config)
    reload(main)
    from app.main import app
    
    with TestClient(app) as client:
        payload = {"model": "gpt-4", "messages": [{"role": "user", "content": "Hi"}]}
        
        # Invalid key
        resp = client.post("/v1/chat/completions", json=payload, headers={"Authorization": "Bearer sk-invalid-key"})
        assert resp.status_code == 401
        
        # Valid key
        @respx.mock
        def test_valid():
            route = respx.post("https://api.openai.com/v1/chat/completions").mock(
                return_value=httpx.Response(200, json={"id": "test", "choices": [{"message": {"role": "assistant", "content": "Hi"}}]})
            )
            resp = client.post("/v1/chat/completions", json=payload, headers={"Authorization": "Bearer sk-valid-key"})
            assert resp.status_code == 200
        test_valid()

# Test 4: Valid ADDITIONAL_ALLOWED_DOMAINS (public IP) should work
def test_additional_allowed_domains_public_ip_allowed(monkeypatch):
    """User-supplied domains that resolve to public IPs should be allowed."""
    monkeypatch.setenv("UPSTREAM_BASE_URL", "https://api.openai.com/v1")
    monkeypatch.setenv("UPSTREAM_API_KEY", "sk-test")
    monkeypatch.setenv("ADDITIONAL_ALLOWED_DOMAINS", "valid.example.com")
    
    from importlib import reload
    from app import config, main
    reload(config)
    
    # Mock DNS resolution to return public IP
    with patch('socket.gethostbyname', return_value='8.8.8.8'):
        reload(main)
        from app.main import app
        
        # Should start successfully
        with TestClient(app) as client:
            resp = client.get("/health")
            assert resp.status_code == 200
