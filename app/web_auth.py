"""Anmeldung im Web-Layer: Middleware (Auth, CSRF, Sicherheits-Header), Login-Seite und /api/auth/*.

Modi (AUTH_MODE):
- local: eigene Benutzer. Browser → Session-Cookie (HttpOnly, SameSite=Strict) + CSRF-Token im Header
  X-CSRF-Token bei schreibenden Anfragen. Skripte → `Authorization: Bearer osr_…` (API-Token).
- proxy: Ein vorgeschalteter Auth-Proxy (Authelia, Authentik, oauth2-proxy …) setzt den Benutzernamen in
  AUTH_PROXY_HEADER. Dem Header wird nur von AUTH_TRUSTED_PROXIES geglaubt.
- none: keine Anmeldung. Nur für Bind auf 127.0.0.1 oder hinter einem Proxy, der selbst authentifiziert.
In allen Modi werden schreibende Anfragen mit fremdem Origin abgewiesen.
"""
from __future__ import annotations

import hmac
import logging
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from .config import settings
from .core.auth import AuthError, AuthStore, LoginLimiter, Principal, ip_trusted, parse_networks

log = logging.getLogger("osint.auth")

MODES = ("local", "proxy", "none")
COOKIE = "osint_session"
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
PUBLIC_PATHS = {"/login", "/api/auth/login", "/api/auth/status"}
PUBLIC_PREFIXES = ("/static/",)
DOCS_PATHS = {"/docs", "/redoc", "/docs/oauth2-redirect"}
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")

router = APIRouter(prefix="/api/auth", tags=["auth"])


# ---- Einrichtung -------------------------------------------------------------
def setup(app, static_dir) -> None:
    """Beim Start (lifespan) aufrufen: Auth-Store, Drossel, Initialbenutzer."""
    if settings.auth_mode not in MODES:
        raise RuntimeError(f"AUTH_MODE={settings.auth_mode!r} ungültig – erlaubt: {', '.join(MODES)}")
    app.state.auth = AuthStore(settings.db_path)
    app.state.login_limiter = LoginLimiter(settings.login_max_failures, settings.login_window_minutes * 60)
    app.state.trusted_proxies = parse_networks(settings.trusted_proxies)
    app.state.static_dir = static_dir
    app.state.auth.purge_sessions(_idle())
    if settings.auth_mode == "local":
        if not app.state.auth.has_users():
            if settings.admin_user and settings.admin_password:
                app.state.auth.create_user(settings.admin_user, settings.admin_password)
                log.warning("Initialbenutzer „%s“ angelegt – OSINT_ADMIN_PASSWORD jetzt aus der .env entfernen.",
                            settings.admin_user)
            else:
                log.warning("Noch kein Benutzer angelegt. Anlegen mit: python -m app.cli user add <name> "
                            "(oder OSINT_ADMIN_USER/OSINT_ADMIN_PASSWORD setzen)")
    elif settings.auth_mode == "none":
        log.warning("AUTH_MODE=none – GUI und API ohne Anmeldung. Nur auf 127.0.0.1 oder hinter Auth-Proxy betreiben!")


def teardown(app) -> None:
    auth = getattr(app.state, "auth", None)
    if auth:
        auth.close()


def _ttl() -> float:
    return settings.session_hours * 3600


def _idle() -> float:
    return settings.session_idle_minutes * 60


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


# ---- Middleware ----------------------------------------------------------------
def resolve_principal(request: Request) -> Principal | None:
    mode = settings.auth_mode
    if mode == "none":
        return Principal("local", "none")
    state = request.app.state
    authz = request.headers.get("authorization", "")
    if authz.lower().startswith("bearer "):
        # Ein ungültiges Token führt nie zu einem Rückfall auf Cookie/Proxy-Header.
        return state.auth.get_token(authz[7:].strip())
    if mode == "local":
        return state.auth.get_session(request.cookies.get(COOKIE, ""), _idle())
    # proxy
    user = request.headers.get(settings.proxy_user_header, "").strip()
    if user and ip_trusted(_client_ip(request), state.trusted_proxies):
        return Principal(user[:128], "proxy")
    return None


def _origin_ok(request: Request) -> bool:
    """Schreibende Browser-Anfragen müssen vom eigenen Host kommen (zusätzlicher CSRF-Schutz)."""
    origin = request.headers.get("origin") or request.headers.get("referer")
    if not origin:
        return True          # kein Browser (curl, Skripte)
    host = request.headers.get("host", "")
    return origin != "null" and urlparse(origin).netloc.lower() == host.lower()


def _deny(request: Request, status: int, detail: str) -> Response:
    path = request.url.path
    if status == 401 and request.method in SAFE_METHODS and not path.startswith("/api/") \
            and path != "/openapi.json":
        return RedirectResponse("/login", status_code=303)
    return JSONResponse({"detail": detail}, status_code=status)


def _security_headers(request: Request, response: Response) -> Response:
    h = response.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "same-origin")
    if request.url.path not in DOCS_PATHS:      # Swagger-UI lädt Skripte vom CDN
        h.setdefault("Content-Security-Policy", CSP)
    if request.url.path.startswith("/api/"):
        h.setdefault("Cache-Control", "no-store")
    return response


async def auth_middleware(request: Request, call_next):
    path = request.url.path
    public = path in PUBLIC_PATHS or path.startswith(PUBLIC_PREFIXES)
    principal = resolve_principal(request)
    request.state.principal = principal
    if request.method not in SAFE_METHODS and not _origin_ok(request):
        return _security_headers(request, _deny(request, 403, "Anfrage von fremder Herkunft abgelehnt"))
    if not public:
        if principal is None:
            return _security_headers(request, _deny(request, 401, "Anmeldung erforderlich"))
        if request.method not in SAFE_METHODS and principal.via == "session":
            sent = request.headers.get(CSRF_HEADER, "")
            if not sent or not hmac.compare_digest(sent, principal.csrf or ""):
                return _security_headers(request, _deny(request, 403, "CSRF-Token fehlt oder ist ungültig"))
    return _security_headers(request, await call_next(request))


# ---- Login-Seite ----------------------------------------------------------------
async def login_page(request: Request):
    if settings.auth_mode != "local" or request.state.principal is not None:
        return RedirectResponse("/", status_code=303)
    return FileResponse(request.app.state.static_dir / "login.html")


# ---- API ----------------------------------------------------------------------------
class LoginBody(BaseModel):
    username: str = Field(..., max_length=64)
    password: str = Field(..., max_length=1024)


class PasswordBody(BaseModel):
    current: str = Field(..., max_length=1024)
    new: str = Field(..., max_length=1024)


class TokenBody(BaseModel):
    name: str = Field("", max_length=80)


def _require_local() -> None:
    if settings.auth_mode != "local":
        raise HTTPException(400, f"Nicht verfügbar bei AUTH_MODE={settings.auth_mode}")


def _principal(request: Request) -> Principal:
    p = request.state.principal
    if p is None:
        raise HTTPException(401, "Anmeldung erforderlich")
    return p


def _set_cookie(request: Request, response: Response, token: str) -> None:
    secure = settings.cookie_secure in {"1", "true", "yes", "on"} or \
        (settings.cookie_secure == "auto" and request.url.scheme == "https")
    response.set_cookie(COOKIE, token, max_age=int(_ttl()), httponly=True, samesite="strict",
                        secure=secure, path="/")


@router.get("/status")
async def status(request: Request):
    """Öffentlich: was die Login-Seite wissen muss."""
    return {"mode": settings.auth_mode,
            "setup_required": settings.auth_mode == "local" and not request.app.state.auth.has_users()}


@router.post("/login")
async def login(body: LoginBody, request: Request, response: Response):
    _require_local()
    state = request.app.state
    keys = (f"ip:{_client_ip(request)}", f"user:{body.username.strip().lower()}")
    wait = state.login_limiter.retry_after(*keys)
    if wait:
        raise HTTPException(429, f"Zu viele Fehlversuche – bitte in {wait // 60 + 1} Minuten erneut versuchen.",
                            headers={"Retry-After": str(wait)})
    username = body.username.strip()
    if not await run_in_threadpool(state.auth.authenticate, username, body.password):
        state.login_limiter.failed(*keys)
        log.warning("Fehlgeschlagener Login für „%s“ von %s", username[:64], _client_ip(request))
        raise HTTPException(401, "Benutzername oder Passwort falsch")
    state.login_limiter.reset(keys[1])
    old = request.cookies.get(COOKIE)
    if old:                                   # keine Session-Fixation
        state.auth.delete_session(old)
    token, csrf = state.auth.create_session(username, _ttl(), _client_ip(request),
                                            request.headers.get("user-agent", ""))
    _set_cookie(request, response, token)
    log.info("Login „%s“ von %s", username, _client_ip(request))
    return {"user": username, "csrf": csrf}


@router.post("/logout")
async def logout(request: Request, response: Response):
    token = request.cookies.get(COOKIE)
    if token:
        request.app.state.auth.delete_session(token)
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
async def me(request: Request):
    p = _principal(request)
    return {"user": p.username, "via": p.via, "mode": settings.auth_mode, "csrf": p.csrf}


@router.post("/password")
async def change_password(body: PasswordBody, request: Request):
    _require_local()
    p = _principal(request)
    if p.via != "session":
        raise HTTPException(403, "Passwortänderung nur nach Anmeldung im Browser")
    auth = request.app.state.auth
    if not await run_in_threadpool(auth.authenticate, p.username, body.current):
        raise HTTPException(400, "Aktuelles Passwort ist falsch")
    try:
        await run_in_threadpool(auth.set_password, p.username, body.new, request.cookies.get(COOKIE))
    except AuthError as e:
        raise HTTPException(400, str(e)) from None
    return {"ok": True}


@router.get("/tokens")
async def list_tokens(request: Request):
    _require_local()
    return request.app.state.auth.list_tokens(_principal(request).username)


@router.post("/tokens")
async def create_token(body: TokenBody, request: Request):
    _require_local()
    p = _principal(request)
    if p.via != "session":
        raise HTTPException(403, "API-Tokens nur nach Anmeldung im Browser anlegen")
    try:
        tid, token = request.app.state.auth.create_token(p.username, body.name)
    except AuthError as e:
        raise HTTPException(400, str(e)) from None
    return {"id": tid, "name": body.name, "token": token}


@router.delete("/tokens/{tid}")
async def delete_token(tid: str, request: Request):
    _require_local()
    if not request.app.state.auth.delete_token(tid, _principal(request).username):
        raise HTTPException(404, "Token nicht gefunden")
    return {"deleted": True}
