from __future__ import annotations

from functools import wraps
from time import perf_counter
from typing import Any, Callable

from server.logging import get_logger

logger = get_logger("mcp.aegis.audit")

def audit_tool_call(tool_name: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Log completion metadata only, never inputs, results or exception text."""
    def record(outcome: str, started: float, error_type: str | None = None) -> None:
        event = f"tool_call_{outcome}"
        metadata = {"event": event, "tool": tool_name, "outcome": outcome,
                    "duration_ms": int((perf_counter() - started) * 1000)}
        if error_type is not None:
            metadata["error_type"] = error_type
        log = logger.error if error_type is not None else logger.info
        log(event, extra={"extra_payload": metadata})

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            started = perf_counter()
            try:
                result = func(*args, **kwargs)
            except Exception as exc:
                record("failed", started, type(exc).__name__)
                raise
            record("succeeded", started)
            return result

        return wrapper

    return decorator
