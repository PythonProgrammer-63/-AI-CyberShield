"""Optional FastAPI backend adapter for AI CyberShield with auth and rate limiting."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from backend.services.app_context import AppContext


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self._max = max(1, max_requests)
        self._window = max(1, window_seconds)
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            dq = self._buckets[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self._max:
                return False
            dq.append(now)
            return True


def create_fastapi_app(ctx: AppContext):
    """Build FastAPI app when fastapi is installed; raises ImportError cleanly otherwise."""
    from fastapi import Depends, FastAPI, Header, HTTPException, Request  # type: ignore
    from pydantic import BaseModel  # type: ignore

    app = FastAPI(title="AI CyberShield API", version=ctx.config.app_version)
    limiter = SlidingWindowRateLimiter(max_requests=ctx.config.api_rate_limit_per_min, window_seconds=60)

    class LoginBody(BaseModel):
        identifier: str
        password: str

    class TextBody(BaseModel):
        text: str
        source: str = "api"

    def _auth_user(request: Request, authorization: str | None = Header(default=None)):
        client_key = request.client.host if request.client else "unknown"
        if not limiter.allow(client_key):
            raise HTTPException(status_code=429, detail="Rate limit exceeded. Please try again later.")
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Missing bearer token.")
        token = authorization[7:].strip()
        try:
            return ctx.auth.validate_session(token)
        except Exception as exc:
            raise HTTPException(status_code=401, detail="Invalid or expired session.") from exc

    @app.get("/health")
    def health():
        return {"status": "ok", "version": ctx.config.app_version}

    @app.post("/auth/login")
    def login(body: LoginBody, request: Request):
        client_key = request.client.host if request.client else "unknown"
        if not limiter.allow(f"login:{client_key}"):
            raise HTTPException(status_code=429, detail="Too many login attempts.")
        try:
            res = ctx.auth.login(body.identifier, body.password)
            return {"token": res.raw_token, "username": res.user.username, "expires_at": res.session.expires_at}
        except Exception as exc:
            raise HTTPException(status_code=401, detail=getattr(exc, "user_message", "Login failed.")) from exc

    @app.get("/dashboard")
    def dashboard(auth=Depends(_auth_user)):
        snap = ctx.dashboard.build_snapshot(auth.user, auth.settings)
        return {
            "username": snap.user.username,
            "posture_score": snap.posture_score,
            "active_sessions": snap.active_sessions,
            "summary_counts": snap.module_counts,
        }

    @app.post("/threats/analyze")
    def analyze_threat(body: TextBody, auth=Depends(_auth_user)):
        return ctx.threats.analyze_logs(auth.user.id, body.text, source=body.source)

    @app.post("/phishing/analyze")
    def analyze_phishing(body: TextBody, auth=Depends(_auth_user)):
        return ctx.phishing.analyze(auth.user.id, body.text)

    @app.post("/assistant/ask")
    def ask_assistant(body: TextBody, auth=Depends(_auth_user)):
        res = ctx.assistant.ask(auth.user.id, body.text)
        return {
            "reply": res.reply,
            "backend": res.backend_used,
            "prompt_injection_flagged": res.prompt_injection_flagged,
        }

    return app
