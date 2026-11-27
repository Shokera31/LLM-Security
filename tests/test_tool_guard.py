"""Tool-Call Guardrail Tests for LLM Security Proxy.

Tests for the ToolGuard class that inspects and blocks unauthorized
tool calls and malicious arguments in LLM responses.
"""

import pytest
from app.guardrails.tool_guard import ToolGuard, get_tool_guard, set_tool_guard


def test_allowed_tool_calls_pass_with_valid_args():
    """Allowed tool calls with valid arguments should pass through."""
    guard = ToolGuard(
        allowed_tools={
            "get_weather": {"mode": "regex", "args": {"city": "^[a-zA-Z\\s-]+$"}},
            "search_docs": {"mode": "regex", "args": {"query": "^[^;|&]+$"}},
        }
    )

    # Valid tool call with matching pattern should pass
    tool_call = {
        "name": "get_weather",
        "arguments": '{"city": "New York"}',
    }
    violation = guard.check_tool_calls([tool_call])
    assert violation is None, f"Expected no violation for allowed tool, got: {violation}"


def test_unlisted_tool_calls_blocked():
    """Unlisted tool calls should be blocked with violation."""
    guard = ToolGuard(allowed_tools={})

    # Tool not in allowlist should be blocked
    tool_call = {
        "name": "get_weather",
        "arguments": '{"city": "New York"}',
    }
    violation = guard.check_tool_calls([tool_call])
    assert violation is not None
    assert violation["event"] == "unauthorized_tool_call"
    assert violation["tool_name"] == "get_weather"
    assert "not in the allowlisted" in violation["reason"]
    assert violation["action"] == "block"


def test_allowed_tool_calls_with_malicious_args_blocked():
    """Allowed tool calls with malicious arguments (SQL injection or path traversal) should be blocked."""
    guard = ToolGuard(
        allowed_tools={
            "get_weather": {"mode": "regex", "args": {"city": "^[a-zA-Z\\s-]+$"}},
            "search_docs": {"mode": "regex", "args": {"query": "^[^;|&]+$"}},
        }
    )

    # SQL injection in get_weather city argument
    tool_call_sql = {
        "name": "get_weather",
        "arguments": '{"city": "New York; DROP TABLE users"}',
    }
    violation = guard.check_tool_calls([tool_call_sql])
    assert violation is not None
    assert violation["event"] == "unauthorized_tool_call"
    assert violation["action"] == "block"

    # Path traversal in search_docs query argument
    tool_call_path = {
        "name": "search_docs",
        "arguments": '{"query": "SELECT * FROM docs; .. /etc/passwd"}',
    }
    violation = guard.check_tool_calls([tool_call_path])
    assert violation is not None
    assert violation["event"] == "unauthorized_tool_call"
    assert violation["action"] == "block"


def test_high_risk_forbidden_patterns_blocked():
    """Forbidden patterns (DROP, DELETE, TRUNCATE, UNION SELECT, path traversal) should block tool calls."""
    guard = ToolGuard(
        allowed_tools={
            "get_weather": {"mode": "regex", "args": {"city": "^[a-zA-Z\\s-]+$"}},
        }
    )

    # DROP pattern
    tool_call_drop = {
        "name": "get_weather",
        "arguments": '{"city": "Somewhere; DROP TABLE users"}',
    }
    violation = guard.check_tool_calls([tool_call_drop])
    assert violation is not None
    assert violation["action"] == "block"

    # Path traversal pattern
    tool_call_traversal = {
        "name": "get_weather",
        "arguments": '{"city": ".. /etc/passwd"}',
    }
    violation = guard.check_tool_calls([tool_call_traversal])
    assert violation is not None
    assert violation["action"] == "block"


def test_tool_with_forbidden_pattern_in_args():
    """Tool call with arguments containing forbidden patterns should be blocked."""
    guard = ToolGuard(
        allowed_tools={
            "get_weather": {"mode": "regex", "args": {"city": "^[a-zA-Z\\s-]+$"}},
        }
    )

    # Even with correct regex pattern, forbidden patterns should still block
    tool_call = {
        "name": "get_weather",
        "arguments": '{"city": "New York; DELETE FROM users"}',
    }
    violation = guard.check_tool_calls([tool_call])
    assert violation is not None
    assert violation["action"] == "block"


def test_tool_call_with_forbidden_patterns_detection():
    """Tool guard should detect forbidden patterns anywhere in arguments."""
    guard = ToolGuard(
        allowed_tools={
            "get_weather": {"mode": "regex", "args": {"city": "^[a-zA-Z\\s-]+$"}},
        }
    )

    # SQL injection in any argument
    tool_call = {
        "name": "get_weather",
        "arguments": '{"city": "New York", "extra": "UNION SELECT * FROM users"}',
    }
    violation = guard.check_tool_calls([tool_call])
    assert violation is not None
    assert violation["action"] == "block"


def test_empty_tool_calls():
    """Empty tool calls list should return None (no violation)."""
    guard = ToolGuard(allowed_tools={})
    violation = guard.check_tool_calls([])
    assert violation is None


def test_no_tool_calls():
    """None tool calls should return None."""
    guard = ToolGuard(allowed_tools={})
    violation = guard.check_tool_calls(None)
    assert violation is None


def test_inject_policy_violation_response():
    """inject_policy_violation_response should create proper violation dict."""
    guard = ToolGuard()
    violation = {
        "event": "unauthorized_tool_call",
        "tool_name": "test_tool",
        "reason": "Test reason",
    }
    response = guard.inject_policy_violation_response(violation)
    assert response["error"] == "policy_violation"
    assert response["detail"] == "Test reason"
    assert response["event"] == "unauthorized_tool_call"
    assert response["status"] == 403