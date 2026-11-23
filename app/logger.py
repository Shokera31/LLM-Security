import logging
import json
import sys
from contextvars import ContextVar
from datetime import datetime, UTC
from typing import Any

request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)

class JSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        log_data = {
            "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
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