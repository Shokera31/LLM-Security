"""Tool-Call Guardrail Module for LLM Security Proxy.

Inspects outgoing LLM responses for tool_calls (OpenAI function-calling schema)
and blocks unauthorized tool invocations or arguments with forbidden patterns.
"""

import re
import json
from typing import Any, Dict, List, Optional, Set

# Forbidden injection patterns in tool arguments
FORBIDDEN_PATTERNS = [
    re.compile(r"DROP\s+", re.IGNORECASE),
    re.compile(r"DELETE\s+", re.IGNORECASE),
    re.compile(r"TRUNCATE\s+", re.IGNORECASE),
    re.compile(r"UNION\s+SELECT", re.IGNORECASE),
    re.compile(r"\.\./", re.IGNORECASE),  # path traversal
]

# Maximum depth for inspecting nested tool arguments
MAX_DEPTH = 10


class ToolGuard:
    """Guards against unauthorized tool calls and malicious arguments."""

    def __init__(self, allowed_tools: Optional[Dict[str, Any]] = None,
                 forbidden_patterns: Optional[List[re.Pattern]] = None):
        # allowed_tools format: {"tool_name": {"mode": "regex", "args": {"arg_name": "^regex$"}}}
        self.allowed_tools = allowed_tools or {}
        if forbidden_patterns:
            self.forbidden_patterns = forbidden_patterns
        else:
            self.forbidden_patterns = FORBIDDEN_PATTERNS

    def check_tool_calls(self, tool_calls: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Check all tool calls for compliance. Returns violation dict or None if all clear.

        Violation dict format:
        {
            "event": "unauthorized_tool_call",
            "request_id": str,
            "tool_name": str,
            "reason": str,
            "action": "block" | "log"
        }
        """
        if not tool_calls:
            return None

        for tool_call in tool_calls:
            result = self._check_single_tool_call(tool_call)
            if result:
                return result

        return None

    def _check_single_tool_call(self, tool_call: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Check a single tool call for compliance."""
        name = tool_call.get("name", "")
        args = tool_call.get("arguments", "{}")

        # Ensure args is a dict
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                args = {}

        if not isinstance(args, dict):
            args = {}

        # Check 1: Is the tool in the allowlist?
        if name not in self.allowed_tools:
            return {
                "event": "unauthorized_tool_call",
                "tool_name": name,
                "reason": f"Tool '{name}' is not in the allowlisted tools",
                "action": "block",
            }

        # Check 2: Are there forbidden patterns in arguments?
        tool_config = self.allowed_tools[name]
        args_schema = tool_config.get("args", {})

        for arg_name, arg_value in args.items():
            # Check regex constraints on arguments
            if arg_name in args_schema:
                expected_pattern = args_schema[arg_name]
                if isinstance(expected_pattern, str):
                    try:
                        if not re.match(expected_pattern, str(arg_value)):
                            return {
                                "event": "unauthorized_tool_call",
                                "tool_name": name,
                                "reason": f"Argument '{arg_name}'='{arg_value}' does not match required pattern '{expected_pattern}'",
                                "action": "block",
                            }
                    except re.error:
                        pass

            # Check for forbidden injection patterns
            arg_str = json.dumps(args) if not isinstance(args, str) else args
            for pattern in self.forbidden_patterns:
                if pattern.search(str(arg_value)):
                    return {
                        "event": "unauthorized_tool_call",
                        "tool_name": name,
                        "reason": f"Forbidden pattern '{pattern.pattern}' found in argument '{arg_name}'='{arg_value}'",
                        "action": "block",
                    }

        # Check 3: Are there any forbidden patterns anywhere in args?
        for pattern in self.forbidden_patterns:
            pattern_str = pattern.pattern
            # Search across all argument values
            for arg_name, arg_value in args.items():
                if pattern.search(str(arg_value)):
                    return {
                        "event": "unauthorized_tool_call",
                        "tool_name": name,
                        "reason": f"Forbidden pattern '{pattern_str}' found in argument '{arg_name}'",
                        "action": "block",
                    }

        return None

    def inject_policy_violation_response(self, violation: Dict[str, Any]) -> Dict[str, Any]:
        """Inject a policy violation error response."""
        return {
            "error": "policy_violation",
            "detail": violation["reason"],
            "event": violation["event"],
            "status": 403,
        }


# Global guard instance - will be configured per request from policy
_global_guard: Optional[ToolGuard] = None


def get_tool_guard() -> ToolGuard:
    """Get the global tool guard instance (configured from policy at request time)."""
    global _global_guard
    if _global_guard is None:
        _global_guard = ToolGuard()
    return _global_guard


def set_tool_guard(guard: ToolGuard) -> None:
    """Set the global tool guard instance."""
    global _global_guard
    _global_guard = guard