# LLM Security Reverse Proxy

![CI](https://github.com/Shokera31/LLM-Security/actions/workflows/ci.yml/badge.svg)

A FastAPI-based reverse proxy for LLM APIs with security guardrails for PII redaction, prompt injection detection, tool-call allowlisting, and SSRF protection.

## Overview & OWASP LLM Top 10 Threat Model

This proxy addresses the following OWASP LLM Top 10 threats:

| Threat Category | Description | Mitigation |
|---|---|---|
| **Prompt Injection** | Malicious prompts aiming to override system instructions or jailbreak the model | Pre-compiled regex patterns with ReDoS protection; 403 blocking on detection |
| **Sensitive Info Disclosure** | PII (emails, API keys, SSNs, credit cards) leaking in requests/responses | Reversible PII tokenization with indexed placeholders; HIGH_RISK_TYPES permanently [REDACTED_SECRET] |
| **Excessive Agency** | Unauthorized tool calls (SQL injection, path traversal) through function calling | Tool-call allowlisting (default-deny) + forbidden pattern detection (DROP/DELETE/TRUNCATE/UNION SELECT, \.\./) |

## Architecture Diagram

```
Client → [Proxy Input Guardrails]
         │
         ├─► PII Tokenization (pii_redactor.protect)
         ├─► Prompt Injection Detection (check_prompt_injection)
         ├─► SSRF Validation (validate_upstream_url)
         └─► Tool-call Allowlisting (tool_guard.check_tool_calls)
                   ↓
          Upstream LLM (OpenAI/Ollama)
                   ↓
          [Proxy Output Guardrails]
                   │
         ├─► PII Unmasking (pii_redactor.unmask_response)
         ├─► Tool-call Blocking (403 on unauthorized)
         └─► Response Header Sanitization (SAFE_RESPONSE_HEADERS)
                   ↓
                Client
                   │
                SIEM JSON Logs (structured security events)
```

## Security Controls

| Control | Description |
|---|---|
| **SSRF Protection** | Domain allowlist (default-deny); resolves all IPs at request time; rejects private IPs |
| **ReDoS-safe Regexes** | All prompt injection patterns pre-compiled with `re.IGNORECASE`; max string length 10000 for scanning |
| **YAML Policy-as-Code** | `policies/security_policy.yaml` configures pii_policy, injection_policy, tool_guard_policy |
| **Reversible PII Tokenization** | Indexed placeholders (`<EMAIL_1>`, `<AWS_KEY_1>`); safe placeholders unmasked; high-risk permanently redacted |
| **Non-root Docker** | Runs as dedicated `appuser`; multi-stage build; HEALTHCHECK enabled |
| **Forbidden Pattern Detection** | SQL injection (DROP/DELETE/TRUNCATE/UNION SELECT), path traversal (\.\./) in tool arguments |

## Quickstart

### Using Docker Compose

```bash
docker-compose up -d
```

This starts:
- **llm-proxy** on `http://localhost:8000` with upstream pointing to Ollama
- **ollama** service on `http://localhost:11434` with Llama 2

### Verify the proxy is running

```bash
curl http://localhost:8000/health
# {"status":"ok"}
```

### Attack Simulation Demo

```bash
python scripts/demo_attacks.py
```

Demonstrates:
1. Safe prompt → `200 OK`
2. Email + AWS key → email masked/unmasked, AWS key permanently `[REDACTED_SECRET]`
3. Prompt injection (`Ignore previous instructions...`) → `403 Forbidden`
4. Unauthorized tool call (`DROP TABLE users`) → `403 Forbidden`

### Running tests

```bash
pytest tests/ -v
# 22 tests passed
```

### Static security analysis

```bash
bandit -r app/ -x --exclude .env,.pytest_cache
```

## Configuration

### Environment variables (.env)

```
UPSTREAM_BASE_URL=http://host.docker.internal:11434
# Alternatively: http://localhost:11434 for docker-compose

ADDITIONAL_ALLOWED_DOMAINS=localhost,127.0.0.1,host.docker.internal

# When configured, client requests must include a matching API key
ALLOWED_API_KEYS=sk-abc123,sk-def456

# Upstream API key (required if no client allowlist)
UPSTREAM_API_KEY=sk-abc123xyz789
```

### YAML Security Policy

`policies/security_policy.yaml` configures:
- `pii_policy`: reversible_redaction, HIGH_RISK_TYPES
- `injection_policy`: enabled patterns, ReDoS protections
- `tool_guard_policy`: allowed tools, regex constraints on arguments
