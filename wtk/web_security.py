"""Pure-ASGI request guard with sliding-window rate limiting (`wtk/web_security.py`).

Deliberately framework-free (no Starlette/FastAPI imports) so it keeps working across framework
upgrades and can be unit-tested with a fake ASGI app. For every HTTP request it:

1. Rejects an unexpected ``Host`` header (DNS-rebinding defence)            -> 400
2. Enforces per-client sliding-window rate limits on ``/api/*``             -> 429
3. Rejects cross-site browser requests on state-changing methods
   (``Origin`` / ``Sec-Fetch-Site`` check)                                  -> 403
4. Requires ``application/json`` for requests that carry a body             -> 415
5. Enforces session + CSRF tokens on ``/api/*`` when authentication is on   -> 401
6. Adds a strict set of security headers to every response.

The guard reads the *raw* ``Host`` header and never ``request.url`` (see CVE-2026-48710 / -54282).
"""

from __future__ import annotations

from collections import deque
import json
import threading
import time
from typing import Any, Awaitable, Callable, Iterable

from .security import LocalSessionManager, is_allowed_host, is_same_origin

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# (method, path) pairs reachable without a session even when enforcement is on. The two auth
# endpoints perform their own policy checks (bootstrap secret / existing session) in the handler.
PUBLIC_ENDPOINTS = frozenset({
    ("GET", "/api/status"),
    ("POST", "/api/auth/session"),
    ("POST", "/api/auth/policy"),
})
PUBLIC_PREFIXES = ("/api/i18n/",)

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; "
    "media-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)

SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"content-security-policy", CSP.encode()),
    (b"x-frame-options", b"DENY"),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
)

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by client IP."""

    def __init__(self, max_requests: int = 240, window_seconds: float = 60.0) -> None:
        self.max_requests = max(0, int(max_requests))
        self.window_seconds = max(1.0, float(window_seconds))
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, client_key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds). max_requests == 0 disables limiting."""
        if self.max_requests == 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._buckets.setdefault(client_key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                return False, retry
            bucket.append(now)
            # Evict stale idle keys periodically to prevent unbounded memory growth
            if len(self._buckets) > 1024:
                stale = [k for k, q in self._buckets.items() if not q or q[-1] <= cutoff]
                for k in stale:
                    del self._buckets[k]
            return True, 0


def _headers(scope: Scope) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw_key, raw_val in scope.get("headers", []):
        out.setdefault(raw_key.decode("latin-1").lower(), raw_val.decode("latin-1"))
    return out


def _is_public(method: str, path: str) -> bool:
    return (method, path) in PUBLIC_ENDPOINTS or any(path.startswith(pfx) for pfx in PUBLIC_PREFIXES)


class LocalGuardMiddleware:
    def __init__(
        self,
        app: Callable[[Scope, Receive, Send], Awaitable[None]],
        *,
        allowed_hosts: Iterable[str],
        session_manager: LocalSessionManager,
        extra_origins: Iterable[str] = (),
        token_header: str = "x-wre-token",
        csrf_header: str = "x-csrf-token",
        rate_limit_per_minute: int = 240,
    ) -> None:
        self.app = app
        self.allowed_hosts = frozenset(allowed_hosts)
        self.sessions = session_manager
        self.extra_origins = frozenset(extra_origins)
        self.token_header = token_header
        self.csrf_header = csrf_header
        self.rate_limiter = SlidingWindowRateLimiter(max_requests=rate_limit_per_minute, window_seconds=60.0)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            if scope["type"] == "websocket":  # the dashboard has no websocket endpoints
                await send({"type": "websocket.close", "code": 1008})
            else:
                await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET").upper()
        path = scope.get("path", "")
        hdr = _headers(scope)
        client = scope.get("client")
        client_key = str(client[0]) if isinstance(client, (tuple, list)) and client else "local"

        deny = self._evaluate(method, path, hdr, client_key=client_key)
        if deny is not None:
            status, detail, extra_headers = deny
            await self._respond(send, status, detail, extra_headers=extra_headers)
            return

        async def send_with_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {k.lower() for k, _ in headers}
                for key, value in SECURITY_HEADERS:
                    if key not in present:
                        headers.append((key, value))
                if path.startswith("/api/") and b"cache-control" not in present:
                    headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)

    # ------------------------------------------------------------------------------------------
    def _evaluate(
        self,
        method: str,
        path: str,
        hdr: dict[str, str],
        *,
        client_key: str = "local",
    ) -> tuple[int, str, list[tuple[bytes, bytes]]] | None:
        host = hdr.get("host")
        if not is_allowed_host(host, self.allowed_hosts):
            return 400, "Invalid Host header", []

        if path.startswith("/api/"):
            allowed, retry_after = self.rate_limiter.allow(client_key)
            if not allowed:
                return (
                    429,
                    "Rate limit exceeded; please retry shortly.",
                    [(b"retry-after", str(retry_after).encode())],
                )

        unsafe = method in UNSAFE_METHODS
        if unsafe:
            if hdr.get("sec-fetch-site", "").lower() == "cross-site":
                return 403, "Cross-site requests are not permitted", []
            if not is_same_origin(hdr.get("origin"), host, self.extra_origins):
                return 403, "Cross-origin requests are not permitted", []
            content_type = hdr.get("content-type", "").split(";", 1)[0].strip().lower()
            has_body = hdr.get("content-length", "0") not in ("", "0") or "transfer-encoding" in hdr
            if has_body and content_type != "application/json":
                return 415, "Content-Type must be application/json", []

        if path.startswith("/api/") and not _is_public(method, path):
            token = hdr.get(self.token_header)
            csrf = hdr.get(self.csrf_header)
            if not self.sessions.verify_request(token=token, csrf_token=csrf, require_csrf=unsafe):
                return 401, "Valid local session token required", []
        return None

    @staticmethod
    async def _respond(
        send: Send,
        status: int,
        detail: str,
        *,
        extra_headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
        body = json.dumps({"detail": detail}).encode()
        headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
        headers.extend(SECURITY_HEADERS)
        headers.append((b"cache-control", b"no-store"))
        if extra_headers:
            headers.extend(extra_headers)
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})
