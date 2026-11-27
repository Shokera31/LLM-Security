"""PII Redactor Tests for LLM Security Proxy.

Tests for the PIIRedactor class that handles reversible PII tokenization
with indexed placeholders and permanent redaction of high-risk secrets.
"""

import pytest
from app.guardrails.pii_redactor import PIIRedactor, PLACEHOLDER_PATTERN, HIGH_RISK_TYPES


def test_tokenize_and_unmask_e2e():
    """End-to-end test: tokenize PII and unmask it back to original values."""
    redactor = PIIRedactor(reversible_redaction=True)

    # Tokenize an email
    original = "user@example.com"
    placeholder = redactor.tokenize(original, "EMAIL")
    assert placeholder == "<EMAIL_1>", f"Expected <EMAIL_1>, got {placeholder}"
    assert redactor.request_mapping[placeholder] == original

    # Unmask should restore the original
    unmasked = redactor.unmask_response(placeholder)
    assert unmasked == original, f"Expected '{original}', got '{unmasked}'"


def test_tokenize_and_unmask_multiple_emails():
    """Tokenize multiple emails and unmask them correctly."""
    redactor = PIIRedactor(reversible_redaction=True)

    p1 = redactor.tokenize("alice@example.com", "EMAIL")
    p2 = redactor.tokenize("bob@example.com", "EMAIL")

    assert p1 != p2
    assert redactor.request_mapping[p1] == "alice@example.com"
    assert redactor.request_mapping[p2] == "bob@example.com"

    # Unmask both
    u1 = redactor.unmask_response(p1)
    u2 = redactor.unmask_response(p2)
    assert u1 == "alice@example.com"
    assert u2 == "bob@example.com"


def test_tokenize_dict_structure():
    """Test tokenizing a dict structure with PII fields."""
    redactor = PIIRedactor(reversible_redaction=True)

    obj = {
        "email": "user@example.com",
        "name": "Alice",
        "ssn": "123-45-6789",
    }

    tokenized, mapping = redactor.protect(obj)

    # Email should be replaced with placeholder
    assert "<EMAIL_1>" in tokenized["email"]
    assert tokenized["email"] != "user@example.com"

    # SSN should be replaced with placeholder
    assert "<SSN_1>" in tokenized["ssn"]
    assert tokenized["ssn"] != "123-45-6789"

    # Name should remain unchanged
    assert tokenized["name"] == "Alice"

    # Mapping should contain both placeholders
    assert len(mapping) == 2


def test_high_risk_secrets_permanently_redacted_when_disabled():
    """When reversible_redaction is disabled, high-risk secrets should be permanently [REDACTED_SECRET]."""
    redactor = PIIRedactor(reversible_redaction=False)

    # API key should be permanently redacted
    obj = {"api_key": "sk-abc123def456ghi789", "name": "Alice"}
    tokenized, mapping = redactor.protect(obj)

    assert tokenized["api_key"] == "[REDACTED_SECRET]"
    # API key should not be in mapping (permanently redacted, not tokenized)
    assert "sk-abc123def456ghi789" not in mapping.values()

    # Name should still be preserved (not high-risk)
    assert tokenized["name"] == "Alice"


def test_placeholders_not_leaked_into_logs():
    """Test that placeholders are properly formatted and wouldn't leak secrets."""
    redactor = PIIRedactor(reversible_redaction=True)

    # Tokenize various PII types
    email_ph = redactor.tokenize("user@example.com", "EMAIL")
    aws_ph = redactor.tokenize("AKIA12345EXAMPLE", "AWS_KEY")
    cc_ph = redactor.tokenize("4532-1234-5678-9012", "CREDIT_CARD")

    # All placeholders should follow the <ENTITY_INDEX> pattern
    assert PLACEHOLDER_PATTERN.match(email_ph) is not None
    assert PLACEHOLDER_PATTERN.match(aws_ph) is not None
    assert PLACEHOLDER_PATTERN.match(cc_ph) is not None

    # Placeholders should be distinct
    assert email_ph != aws_ph


def test_high_risk_types_constant():
    """Test that HIGH_RISK_TYPES contains expected entity types."""
    assert "api_key" in HIGH_RISK_TYPES
    assert "access_token" in HIGH_RISK_TYPES
    assert "private_key" in HIGH_RISK_TYPES
    assert "EMAIL" not in HIGH_RISK_TYPES  # EMAIL is safe to unmask
    assert "SSN" not in HIGH_RISK_TYPES  # SSN is safe to unmask


def test_unmask_keeps_high_risk_redacted():
    """When unmasking, high-risk secrets should stay as [REDACTED_SECRET]."""
    redactor = PIIRedactor(reversible_redaction=True)

    # Tokenize an API key and an email
    api_ph = redactor.tokenize("sk-abc123def456", "API_KEY")
    email_ph = redactor.tokenize("user@example.com", "EMAIL")

    # Create an object with both
    obj = {"api_key": api_ph, "email": email_ph}

    # Unmask - API key should stay redacted, email should be restored
    unmasked = redactor.unmask_response(obj)

    assert unmasked["api_key"] == "[REDACTED_SECRET]", \
        f"Expected [REDACTED_SECRET] for API key, got {unmasked['api_key']}"
    assert unmasked["email"] == "user@example.com", \
        f"Expected 'user@example.com' for email, got {unmasked['email']}"


def test_unmask_string_directly():
    """Test _unmask_safe_strings on a string with mixed placeholders."""
    redactor = PIIRedactor(reversible_redaction=True)

    # Manually add some placeholders to mapping
    redactor.request_mapping["<EMAIL_1>"] = "user@example.com"
    redactor.request_mapping["<AWS_KEY_1>"] = "AKIA12345EXAMPLE"

    # String with placeholders
    s = "Contact: <EMAIL_1>, Key: <AWS_KEY_1>"
    result = redactor._unmask_safe_strings(s)

    assert "user@example.com" in result
    assert "AKIA12345EXAMPLE" in result
    # Both placeholders should be replaced


def test_unmask_string_high_risk_only():
    """Test _unmask_safe_strings keeps high-risk types redacted even in strings."""
    redactor = PIIRedactor(reversible_redaction=True)

    redactor.request_mapping["<API_KEY_1>"] = "sk-abc123"
    redactor.request_mapping["<EMAIL_1>"] = "user@example.com"

    # String with both high-risk and safe placeholders
    s = "Key: <API_KEY_1>, Email: <EMAIL_1>"
    result = redactor._unmask_safe_strings(s)

    assert "[REDACTED_SECRET]" in result, \
        f"Expected [REDACTED_SECRET] for high-risk, got: {result}"
    assert "user@example.com" in result, \
        f"Expected original email, got: {result}"


def test_protect_returns_tuple():
    """Test that protect() returns (tokenized_object, mapping) tuple."""
    redactor = PIIRedactor(reversible_redaction=True)

    obj = {"name": "Alice", "email": "user@example.com"}
    result = redactor.protect(obj)

    assert isinstance(result, tuple)
    assert len(result) == 2
    tokenized, mapping = result
    assert isinstance(tokenized, dict)
    assert isinstance(mapping, dict)


def test_permanent_redact_when_not_reversible():
    """Test _permanent_redact when reversible_redaction is False."""
    redactor = PIIRedactor(reversible_redaction=False)

    obj = {"api_key": "sk-abc123", "name": "Alice", "email": "user@example.com"}
    result = redactor._permanent_redact(obj)

    assert result["api_key"] == "[REDACTED_SECRET]"
    assert result["name"] == "Alice"
    assert result["email"] == "user@example.com"


def test_empty_object():
    """Test with empty objects."""
    redactor = PIIRedactor(reversible_redaction=True)

    # Empty dict
    result = redactor.protect({})
    assert result[0] == {}
    assert result[1] == {}

    # Empty string
    assert redactor.unmask_response("") == ""


def test_nested_structures():
    """Test tokenizing/unmasking nested dicts and lists."""
    redactor = PIIRedactor(reversible_redaction=True)

    obj = {
        "user": {
            "email": "user@example.com",
            "name": "Alice",
        },
        "emails": ["a@example.com", "b@example.com"],
    }

    tokenized, mapping = redactor.protect(obj)

    # Nested email should be tokenized
    assert "<EMAIL_1>" in tokenized["user"]["email"]
    assert "<EMAIL_2>" in tokenized["emails"][0]

    # Unmask should restore
    unmasked = redactor.unmask_response(tokenized)
    assert unmasked["user"]["email"] == "user@example.com"
    assert unmasked["emails"][0] == "a@example.com"