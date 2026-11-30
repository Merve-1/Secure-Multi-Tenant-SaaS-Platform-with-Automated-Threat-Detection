"""Per-request context (request ID, method, path).

The middleware sets it once per request. Audit records read it, so no call site
has to pass the request around. It holds IDs and the URL path only: never
headers, tokens, query strings or request bodies.
"""
from contextvars import ContextVar

_EMPTY: dict = {}
_request: ContextVar[dict] = ContextVar("request_context", default=_EMPTY)


def set_request_context(request_id: str | None, method: str, path: str) -> None:
    _request.set({"request_id": request_id, "method": method, "path": path})


def request_context() -> dict:
    return dict(_request.get())