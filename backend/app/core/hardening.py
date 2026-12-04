import time
from collections import defaultdict, deque

from fastapi import Request, Response, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; object-src 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
}


class SlidingWindowRateLimiter:
    """In-process sliding-window rate limiter for high-cost / ingest endpoints (DOC-14).
    shortcut: process-local deque window for single-instance/PoC; swap to Redis INCR/EXPIRE lua script in multi-replica K8s.
    """

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        q = self._hits[key]
        cutoff = now - self.window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= self.max_requests:
            return False
        q.append(now)
        return True

    def reset(self) -> None:
        self._hits.clear()


rate_limiter = SlidingWindowRateLimiter(max_requests=60, window_seconds=60)


class SecurityHardeningMiddleware(BaseHTTPMiddleware):
    RATE_LIMITED_PREFIXES = ("/api/v1/ingest", "/api/v1/ai/investigations")

    async def dispatch(self, request: Request, call_next) -> Response:
        start = time.perf_counter()
        path = request.url.path

        if any(path.startswith(p) for p in self.RATE_LIMITED_PREFIXES):
            auth_hdr = request.headers.get("authorization") or (request.client.host if request.client else "anon")
            bucket_key = f"{auth_hdr}:{path}"
            if not rate_limiter.allow(bucket_key):
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={"detail": "Rate limit exceeded for protected endpoint (DOC-14)"},
                    headers=SECURITY_HEADERS,
                )

        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        for hdr, val in SECURITY_HEADERS.items():
            response.headers.setdefault(hdr, val)
        response.headers["X-Request-Duration-Ms"] = f"{elapsed_ms:.2f}"
        return response
