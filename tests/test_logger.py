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