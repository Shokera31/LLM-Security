"""Reversible PII Tokenization for LLM Security Proxy.

Refactors existing PII redaction into a dedicated module with:
- Indexed placeholders (<EMAIL_1>, <AWS_KEY_1>, etc.)
- Per-request ephemeral mapping in memory (request_state)
- Automatic unmasking of safe placeholders when reversible_redaction is enabled
- Permanent redaction of high-risk secrets (API keys, private keys)
- Never persists mapping to disk or logs
"""

import re
from typing import Any, Dict, Optional, Tuple

# High-risk entity types that should never be unmasked
HIGH_RISK_TYPES = {"api_key", "apikey", "API_KEY", "access_token", "secret", "private_key"}

# Pattern to match indexed placeholders
PLACEHOLDER_PATTERN = re.compile(r"<([A-Z_]+)_(\d+)>")


class PIIRedactor:
    """Handles reversible PII tokenization with per-request ephemeral mapping."""

    def __init__(self, reversible_redaction: bool = True):
        self.reversible_redaction = reversible_redaction
        # Per-request mapping: placeholder -> original value
        self.request_mapping: Dict[str, str] = {}
        # Counter per entity type
        self._counters: Dict[str, int] = {}

    def tokenize(self, value: str, entity_type: str) -> str:
        """Replace a sensitive value with an indexed placeholder.

        Returns the placeholder key, and stores the mapping internally.
        """
        # Generate indexed placeholder
        if entity_type not in self._counters:
            self._counters[entity_type] = 0
        self._counters[entity_type] += 1

        placeholder = f"<{entity_type}_{self._counters[entity_type]}>"
        self.request_mapping[placeholder] = value
        return placeholder

    def tokenize_dict(self, obj: Any) -> Any:
        """Walk a dict/list structure and replace all PII string values with placeholders."""
        if isinstance(obj, str):
            # Tokenize string values that are PII
            entity_type = self._get_entity_type_from_value(obj)
            if entity_type and self._is_sensitive(obj, entity_type):
                return self.tokenize(obj, entity_type)
            return obj
        elif isinstance(obj, dict):
            result = {}
            for k, v in obj.items():
                result[k] = self.tokenize_dict(v)
            return result
        elif isinstance(obj, list):
            return [self.tokenize_dict(item) for item in obj]
        else:
            return obj

    def _get_entity_type(self, field_name: str) -> Optional[str]:
        """Determine the PII entity type from a field name."""
        field_lower = field_name.lower()
        entity_map = {
            "email": "EMAIL",
            "ssn": "SSN",
            "social_security": "SSN",
            "credit_card": "CREDIT_CARD",
            "cc": "CREDIT_CARD",
            "aws_key": "AWS_KEY",
            # nosec B105: github_token is an intentional entity mapping key for PII detection,
            # not a real credential or password. Used to identify GitHub API tokens in request
            # bodies for reversible tokenization.
            "github_token": "GITHUB_TOKEN",
            "private_key": "PRIVATE_KEY",
            "api_key": "API_KEY",
        }
        for key, entity in entity_map.items():
            if key in field_lower:
                return entity
        # Default: if it looks like a key/token, treat as AWS_KEY
        if any(kw in field_lower for kw in ["key", "token", "secret"]):
            return "AWS_KEY"
        return None

    def _get_entity_type_from_value(self, value: str) -> Optional[str]:
        """Determine the PII entity type from the value content."""
        # Check for email patterns
        if re.match(r".+@.+\..+", value):
            return "EMAIL"
        # Check for SSN pattern (digits with dashes)
        if re.match(r"\d{3}-\d{2}-\d{4}", value):
            return "SSN"
        # Check for credit card pattern (digits with dashes in groups of 4)
        if re.match(r"\d{4}-\d{4}-\d{4}-\d{4}", value):
            return "CREDIT_CARD"
        # Check for AWS key pattern (starts with AKIA or A3T)
        if re.match(r"AKIA[A-Z0-9]{16}", value) or re.match(r"A3T[AQ0-9]{13}", value):
            return "AWS_KEY"
        # Check for GitHub token pattern
        if re.match(r"gh[pousr]?[a-zA-Z0-9]{36,}", value):
            return "GITHUB_TOKEN"
        # Check for API key pattern (starts with sk-, pk-, or openai-)
        if re.match(r"sk-[a-z0-9]{20,}", value) or re.match(r"pk-[a-zA-Z0-9]{20,}", value) or re.match(r"openai-[a-z0-9]{20,}", value):
            return "API_KEY"
        # Check for private key patterns (PEM headers)
        if value.startswith("-----BEGIN") or "PRIVATE KEY" in value.upper():
            return "PRIVATE_KEY"
        return None

    def _is_sensitive(self, value: str, entity_type: str) -> bool:
        """Check if a value is sensitive based on entity type.

        Returns True for all entity types (PII should be tokenized).
        High-risk check is done separately via _permanent_redact.
        """
        # All entity types are considered sensitive and should be tokenized
        # High-risk types (api_key, private_key, access_token) have special handling in _permanent_redact
        return True

    def unmask(self, obj: Any) -> Any:
        """Replace placeholders with original values. If reversible_redaction is disabled,
        replace all placeholders with [REDACTED_SECRET]."""
        if isinstance(obj, dict):
            result = {}
            for k, v in obj.items():
                result[k] = self.unmask(v)
            return result
        elif isinstance(obj, list):
            return [self.unmask(item) for item in obj]
        elif isinstance(obj, str):
            return self._unmask_string(obj)
        else:
            return obj

    def _unmask_string(self, s: str) -> str:
        """Replace placeholders in a string with original values."""
        def replace_placeholder(match):
            entity_type = match.group(1)
            index = int(match.group(2))
            # Find the matching placeholder in request_mapping using the regex groups
            # The placeholder format is <ENTITY_INDEX> where INDEX is captured by the regex
            for placeholder, original in self.request_mapping.items():
                # Reconstruct expected placeholder: <ENTITY_INDEX>
                expected_placeholder = f"<{entity_type}_{index}>"
                if placeholder == expected_placeholder:
                    # For high-risk types, always redact
                    if entity_type in HIGH_RISK_TYPES:
                        return "[REDACTED_SECRET]"
                    return original
            # If not found in mapping or high-risk, redact
            if any(entity_type in s for entity_type in HIGH_RISK_TYPES):
                return "[REDACTED_SECRET]"
            return s

        return PLACEHOLDER_PATTERN.sub(replace_placeholder, s)

    def protect(self, obj: Any) -> Tuple[Any, Dict[str, str]]:
        """Tokenize PII in object and return (anonymized_object, mapping).

        The mapping can be used to unmask later if reversible_redaction is enabled.
        If reversible_redaction is disabled, high-risk secrets are permanently redacted.
        """
        if not self.reversible_redaction:
            # Permanently redact high-risk secrets first, then tokenize remaining PII
            # so they don't end up in the mapping
            redacted = self._permanent_redact(obj)
            tokenized = self.tokenize_dict(redacted)
        else:
            # Tokenize all PII first, then unmask later if needed
            tokenized = self.tokenize_dict(obj)

        return tokenized, self.request_mapping

    def _permanent_redact(self, obj: Any) -> Any:
        """Permanently redact high-risk secrets from object."""
        if isinstance(obj, dict):
            result = {}
            for k, v in obj.items():
                if isinstance(v, str):
                    entity_type = self._get_entity_type(k)
                    if entity_type in HIGH_RISK_TYPES:
                        result[k] = "[REDACTED_SECRET]"
                    else:
                        result[k] = self._permanent_redact(v)
                elif isinstance(v, (dict, list)):
                    result[k] = self._permanent_redact(v)
                else:
                    result[k] = v
            return result
        elif isinstance(obj, list):
            return [self._permanent_redact(item) for item in obj]
        else:
            return obj

    def unmask_response(self, obj: Any) -> Any:
        """Unmask safe placeholders back to original values in response.

        This is called when the upstream LLM responds (non-streaming).
        Safe placeholders (non-high-risk) are unmasked; high-risk stay redacted.
        """
        if isinstance(obj, dict):
            result = {}
            for k, v in obj.items():
                result[k] = self.unmask_response(v)
            return result
        elif isinstance(obj, list):
            return [self.unmask_response(item) for item in obj]
        elif isinstance(obj, str):
            return self._unmask_safe_strings(obj)
        else:
            return obj

    def _unmask_safe_strings(self, s: str) -> str:
        """Replace placeholders with original values, but keep high-risk secrets redacted."""
        def replace_placeholder(match):
            entity_type = match.group(1)
            index = int(match.group(2))
            # Find the matching placeholder in request_mapping using the regex groups
            # The placeholder format is <ENTITY_INDEX> where INDEX is captured by the regex
            for placeholder, original in self.request_mapping.items():
                # Reconstruct expected placeholder: <ENTITY_INDEX>
                expected_placeholder = f"<{entity_type}_{index}>"
                if placeholder == expected_placeholder:
                    if entity_type in HIGH_RISK_TYPES:
                        return "[REDACTED_SECRET]"
                    return original
            # Not found in mapping - redact high-risk, keep safe as-is
            if entity_type in HIGH_RISK_TYPES:
                return "[REDACTED_SECRET]"
            return s

        return PLACEHOLDER_PATTERN.sub(replace_placeholder, s)