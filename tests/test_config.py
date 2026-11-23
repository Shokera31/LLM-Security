import pytest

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