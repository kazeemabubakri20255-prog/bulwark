"""Lab web target: an HTML login and a JSON token API.

Every login attempt is written as one AuthEvent-shaped JSON line, which
the collector ships to Bulwark. Passwords are never logged.
LAB ONLY: fake users, no real secrets.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import json
import os
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

TARGET_HOST = os.environ.get("TARGET_HOST", "target-web")
LOG_PATH = Path(os.environ.get("AUTH_LOG", "/var/log/bulwark/web/auth.jsonl"))
# Only this peer may set X-Real-IP / X-Real-Port (the nginx container).
TRUSTED_PROXIES = {
    p.strip() for p in os.environ.get("TRUSTED_PROXIES", "").split(",") if p.strip()
}

_SALT = secrets.token_bytes(16)
_DUMMY_HASH = b""


def _hash(password: str) -> bytes:
    return hashlib.scrypt(password.encode(), salt=_SALT, n=2**12, r=8, p=1)


def load_users(spec: str) -> dict[str, bytes]:
    """LAB_USERS="alice:pass1,bob:pass2" -> {username: scrypt hash}."""
    users: dict[str, bytes] = {}
    for pair in filter(None, (p.strip() for p in spec.split(","))):
        name, _, password = pair.partition(":")
        if name and password:
            users[name] = _hash(password)
    return users


def extra_users(count: int) -> str:
    """LAB_EXTRA_USERS=20 adds user01..user20 with password Office-NN! (stuffing and NAT scenarios)."""
    return ",".join(f"user{n:02d}:Office-{n:02d}!" for n in range(1, count + 1))


USERS = load_users(
    os.environ.get("LAB_USERS", "") + "," + extra_users(int(os.environ.get("LAB_EXTRA_USERS", "0")))
)
_DUMMY_HASH = _hash(secrets.token_hex(8))
_log_lock = threading.Lock()

app = FastAPI(title="Bulwark lab web target", docs_url=None, redoc_url=None)


def check_password(username: str, password: str) -> tuple[bool, bool]:
    """Returns (user_exists, password_ok). Same work whether or not the user exists."""
    stored = USERS.get(username)
    candidate = _hash(password)
    if stored is None:
        hmac.compare_digest(candidate, _DUMMY_HASH)
        return False, False
    return True, hmac.compare_digest(candidate, stored)


def client_address(request: Request) -> tuple[str, int | None]:
    peer = request.client.host if request.client else "0.0.0.0"
    peer_port = request.client.port if request.client else None
    if peer in TRUSTED_PROXIES:
        real_ip = request.headers.get("x-real-ip", "")
        try:
            ipaddress.ip_address(real_ip)
        except ValueError:
            return peer, peer_port
        port_header = request.headers.get("x-real-port", "")
        return real_ip, int(port_header) if port_header.isdigit() else None
    return peer, peer_port


def log_attempt(
    request: Request, surface: str, username: str, user_exists: bool, ok: bool
) -> None:
    ip, port = client_address(request)
    event = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "surface": surface,
        "src_ip": ip,
        "src_port": port,
        "username": username[:128],
        "user_exists": user_exists,
        "outcome": "success" if ok else ("failure" if user_exists else "invalid_user"),
        "method": "password",
        "user_agent": (request.headers.get("user-agent") or "")[:256] or None,
        "target_host": TARGET_HOST,
        "path": request.url.path,
    }
    line = json.dumps(event, separators=(",", ":"))
    with _log_lock:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")


LOGIN_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign in</title></head>
<body>
<h1>Sign in</h1>
{message}
<form method="post" action="/login">
  <label>Username <input name="username" autocomplete="username"></label>
  <label>Password <input name="password" type="password" autocomplete="current-password"></label>
  <button type="submit">Sign in</button>
</form>
</body></html>"""


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/login", response_class=HTMLResponse)
def login_form() -> str:
    return LOGIN_PAGE.format(message="")


@app.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request, username: str = Form(""), password: str = Form("")
) -> HTMLResponse:
    exists, ok = check_password(username, password)
    log_attempt(request, "web", username, exists, ok)
    if ok:
        return HTMLResponse(f"<h1>Welcome, {html.escape(username)}</h1>", status_code=200)
    return HTMLResponse(
        LOGIN_PAGE.format(message="<p>Invalid username or password.</p>"),
        status_code=401,
    )


class TokenRequest(BaseModel):
    username: str = ""
    password: str = ""


@app.post("/api/v1/auth/token")
def issue_token(request: Request, body: TokenRequest) -> JSONResponse:
    exists, ok = check_password(body.username, body.password)
    log_attempt(request, "api", body.username, exists, ok)
    if ok:
        return JSONResponse(
            {"access_token": secrets.token_urlsafe(32), "token_type": "bearer", "expires_in": 3600}
        )
    return JSONResponse({"detail": "invalid credentials"}, status_code=401)
