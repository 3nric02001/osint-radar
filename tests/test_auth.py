"""Anmeldung: Passwort-Hashing, Sessions, CSRF, Login-Drossel, API-Tokens, Proxy-Modus, CLI."""
import io
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from app import cli, main
from app.config import settings as app_settings
from app.core import auth as auth_mod
from app.core.auth import AuthError, AuthStore, LoginLimiter, hash_password, verify_password

PW = "korrekt-pferd-batterie"


# ---- Bausteine ----------------------------------------------------------------
def test_hash_roundtrip_and_format():
    h = hash_password(PW)
    assert h.startswith("scrypt$1024$8$1$") and PW not in h
    assert verify_password(PW, h)
    assert not verify_password(PW + "x", h)
    assert hash_password(PW) != h                          # Salt
    assert not verify_password(PW, "kaputt") and not verify_password(PW, "md5$1$2$3$4$5")


def test_hash_keeps_parameters(monkeypatch):
    old = hash_password(PW)
    monkeypatch.setattr(auth_mod, "SCRYPT_N", 2**11)       # spätere Erhöhung bricht alte Hashes nicht
    assert verify_password(PW, old)


@pytest.fixture
def astore(tmp_path):
    s = AuthStore(str(tmp_path / "auth.db"))
    s.create_user("alice", PW)
    yield s
    s.close()


@pytest.mark.parametrize("name,pw,msg", [
    ("bob", "zu-kurz", "mindestens"),
    ("bob mit leer", PW, "Ungültiger Benutzername"),
    ("", PW, "Ungültiger Benutzername"),
    ("langername123", "LangerName123", "Benutzernamen"),
    ("alice", PW, "existiert bereits"),
])
def test_create_user_rejects(astore, name, pw, msg):
    with pytest.raises(AuthError, match=msg):
        astore.create_user(name, pw)


def test_authenticate(astore):
    assert astore.authenticate("alice", PW)
    assert not astore.authenticate("alice", "falsch-falsch-falsch")
    assert not astore.authenticate("niemand", PW)
    assert astore.list_users()[0]["last_login"]


def test_session_lifecycle(astore, monkeypatch):
    token, csrf = astore.create_session("alice", ttl=3600)
    p = astore.get_session(token, idle=600)
    assert p.username == "alice" and p.via == "session" and p.csrf == csrf
    assert astore.get_session("falsch", idle=600) is None and astore.get_session("", idle=600) is None
    # Nur der Hash liegt in der DB
    rows = astore._q("SELECT token_hash FROM auth_sessions")
    assert token not in {r[0] for r in rows}
    # Leerlauf-Timeout
    now = time.time()
    monkeypatch.setattr(auth_mod.time, "time", lambda: now + 601)
    assert astore.get_session(token, idle=600) is None
    assert not astore._q("SELECT 1 FROM auth_sessions")


def test_session_absolute_expiry(astore, monkeypatch):
    token, _ = astore.create_session("alice", ttl=10)
    now = time.time()
    monkeypatch.setattr(auth_mod.time, "time", lambda: now + 11)
    assert astore.get_session(token, idle=3600) is None


def test_password_change_revokes_other_sessions(astore):
    keep, _ = astore.create_session("alice", 3600)
    other, _ = astore.create_session("alice", 3600)
    astore.set_password("alice", "neues-langes-passwort", keep_token=keep)
    assert astore.get_session(keep, 600) and astore.get_session(other, 600) is None
    assert astore.authenticate("alice", "neues-langes-passwort") and not astore.authenticate("alice", PW)
    astore.set_password("alice", "noch-ein-passwort!")
    assert astore.get_session(keep, 600) is None


def test_tokens(astore):
    tid, token = astore.create_token("alice", "Nightly")
    assert token.startswith("osr_")
    assert astore.get_token(token).username == "alice"
    assert astore.get_token("osr_falsch") is None and astore.get_token("ohne-prefix") is None
    assert [t["name"] for t in astore.list_tokens("alice")] == ["Nightly"]
    assert token not in str([dict(r) for r in astore._q("SELECT * FROM auth_tokens")])
    assert not astore.delete_token(tid, "bob")              # fremdes Token
    assert astore.delete_token(tid, "alice") and astore.get_token(token) is None
    with pytest.raises(AuthError):
        astore.create_token("niemand", "x")


def test_delete_user_removes_sessions_and_tokens(astore):
    s, _ = astore.create_session("alice", 3600)
    _, t = astore.create_token("alice", "x")
    astore.delete_user("alice")
    assert astore.get_session(s, 600) is None and astore.get_token(t) is None
    assert not astore.has_users()
    with pytest.raises(AuthError):
        astore.delete_user("alice")


def test_login_limiter(monkeypatch):
    lim = LoginLimiter(max_failures=3, window=60)
    now = 1000.0
    monkeypatch.setattr(auth_mod.time, "time", lambda: now)
    for _ in range(3):
        assert lim.retry_after("ip:1", "user:a") == 0
        lim.failed("ip:1", "user:a")
    assert 0 < lim.retry_after("ip:1") <= 61
    assert lim.retry_after("user:a") > 0 and lim.retry_after("ip:2", "user:b") == 0
    now = 1061.0
    assert lim.retry_after("ip:1", "user:a") == 0           # Fenster abgelaufen


# ---- Web: lokaler Modus ------------------------------------------------------------
@pytest.fixture
def web_app(tmp_path, monkeypatch):
    monkeypatch.setattr(app_settings, "db_path", str(tmp_path / "web.db"))
    monkeypatch.setattr(app_settings, "auth_mode", "local")
    monkeypatch.setattr(app_settings, "admin_user", "admin")
    monkeypatch.setattr(app_settings, "admin_password", PW)
    monkeypatch.setattr(app_settings, "login_max_failures", 3)
    monkeypatch.setattr(app_settings, "cookie_secure", "auto")
    return main.app


@pytest.fixture
def anon(web_app):
    with TestClient(web_app, follow_redirects=False) as c:
        yield c


def login(c, user="admin", pw=PW):
    r = c.post("/api/auth/login", json={"username": user, "password": pw})
    return r


@pytest.fixture
def user(anon):
    r = login(anon)
    assert r.status_code == 200, r.text
    anon.headers["X-CSRF-Token"] = r.json()["csrf"]
    return anon


def test_bootstrap_admin_from_env(anon):
    assert anon.get("/api/auth/status").json() == {"mode": "local", "setup_required": False}
    assert [u["username"] for u in main.app.state.auth.list_users()] == ["admin"]


def test_setup_required_without_users(tmp_path, monkeypatch):
    monkeypatch.setattr(app_settings, "db_path", str(tmp_path / "leer.db"))
    monkeypatch.setattr(app_settings, "auth_mode", "local")
    monkeypatch.setattr(app_settings, "admin_user", "")
    with TestClient(main.app) as c:
        assert c.get("/api/auth/status").json()["setup_required"] is True
        assert login(c).status_code == 401


def test_invalid_mode_fails_startup(tmp_path, monkeypatch):
    monkeypatch.setattr(app_settings, "db_path", str(tmp_path / "x.db"))
    monkeypatch.setattr(app_settings, "auth_mode", "aus")
    with pytest.raises(RuntimeError, match="AUTH_MODE"):
        with TestClient(main.app):
            pass


@pytest.mark.parametrize("path", ["/api/scans", "/api/modules", "/api/meta", "/api/auth/me",
                                  "/api/schedules", "/api/schedules/x", "/api/scans/x/diff",
                                  "/api/scans/x/export.json", "/openapi.json"])
def test_api_requires_login(anon, path):
    r = anon.get(path)
    assert r.status_code == 401 and r.json()["detail"] == "Anmeldung erforderlich"


def test_pages_redirect_to_login(anon):
    for path in ("/", "/docs"):
        r = anon.get(path)
        assert r.status_code == 303 and r.headers["location"] == "/login", path
    assert anon.get("/login").status_code == 200
    assert anon.get("/static/style.css").status_code == 200
    assert anon.get("/static/login.js").status_code == 200


def test_login_sets_hardened_cookie(anon):
    r = login(anon)
    assert r.status_code == 200 and r.json()["user"] == "admin"
    cookie = r.headers["set-cookie"].lower()
    assert "osint_session=" in cookie and "httponly" in cookie and "samesite=strict" in cookie
    assert "secure" not in cookie                            # http → kein Secure bei auto
    me = anon.get("/api/auth/me").json()
    assert me["user"] == "admin" and me["via"] == "session" and me["csrf"] == r.json()["csrf"]
    assert anon.get("/").status_code == 200
    assert anon.get("/login").status_code == 303            # schon angemeldet


def test_cookie_secure_over_https(web_app):
    with TestClient(web_app, base_url="https://radar.lan") as c:
        assert "secure" in login(c).headers["set-cookie"].lower()


def test_wrong_password(anon):
    r = login(anon, pw="falsch-falsch-falsch")
    assert r.status_code == 401 and "falsch" in r.json()["detail"]
    assert login(anon, user="niemand").status_code == 401
    assert "set-cookie" not in r.headers


def test_login_rate_limit(anon):
    for _ in range(3):
        assert login(anon, pw="falsch-falsch-falsch").status_code == 401
    r = login(anon)                                          # auch korrektes Passwort wird gesperrt
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0


def test_schedule_writes_need_login_and_csrf(anon):
    body = {"target": "example.de", "purpose": "Wöchentlicher Lauf", "authorized": True, "interval_hours": 24}
    assert anon.post("/api/schedules", json=body).status_code == 401
    assert anon.delete("/api/schedules/x").status_code == 401
    assert login(anon).status_code == 200
    assert anon.post("/api/schedules", json=body).status_code == 403          # ohne CSRF


def test_csrf_required_for_session_writes(user):
    csrf = user.headers.pop("X-CSRF-Token")
    assert user.post("/api/scans/nope/cancel").status_code == 403
    assert user.post("/api/scans/nope/cancel", headers={"X-CSRF-Token": "falsch"}).status_code == 403
    assert user.post("/api/scans/nope/cancel", headers={"X-CSRF-Token": csrf}).status_code == 404
    assert user.get("/api/scans").status_code == 200        # lesend ohne CSRF


def test_foreign_origin_rejected(user):
    r = user.post("/api/scans/nope/cancel", headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and "Herkunft" in r.json()["detail"]
    assert user.post("/api/scans/nope/cancel", headers={"Origin": "null"}).status_code == 403
    assert user.post("/api/scans/nope/cancel", headers={"Origin": "http://testserver"}).status_code == 404
    r = user.post("/api/auth/login", json={"username": "admin", "password": PW},
                  headers={"Origin": "https://evil.example"})
    assert r.status_code == 403                              # Login-CSRF


def test_logout_invalidates_session(user):
    cookie = user.cookies.get("osint_session")
    assert user.post("/api/auth/logout").status_code == 200
    assert user.get("/api/scans").status_code == 401
    user.cookies.set("osint_session", cookie)                # altes Cookie wiederverwenden
    assert user.get("/api/scans").status_code == 401


def test_relogin_replaces_old_session(user):
    old = user.cookies.get("osint_session")
    assert login(user).status_code == 200
    assert user.cookies.get("osint_session") != old
    assert main.app.state.auth.get_session(old, 600) is None


def test_change_password(user):
    r = user.post("/api/auth/password", json={"current": "falsch", "new": "neues-langes-passwort"})
    assert r.status_code == 400
    r = user.post("/api/auth/password", json={"current": PW, "new": "kurz"})
    assert r.status_code == 400 and "mindestens" in r.json()["detail"]
    assert user.post("/api/auth/password", json={"current": PW, "new": "neues-langes-passwort"}).status_code == 200
    assert user.get("/api/scans").status_code == 200        # eigene Session bleibt
    user.post("/api/auth/logout")
    assert login(user).status_code == 401
    assert login(user, pw="neues-langes-passwort").status_code == 200


def test_api_token_flow(user, web_app):
    r = user.post("/api/auth/tokens", json={"name": "Nightly"})
    assert r.status_code == 200
    tid, token = r.json()["id"], r.json()["token"]
    assert [t["id"] for t in user.get("/api/auth/tokens").json()] == [tid]

    bot = TestClient(web_app)          # zweiter Client ohne Cookies, gleiche laufende App
    h = {"Authorization": f"Bearer {token}"}
    assert bot.get("/api/scans", headers=h).status_code == 200
    assert bot.post("/api/scans/nope/cancel", headers=h).status_code == 404   # kein CSRF nötig
    assert bot.get("/api/auth/me", headers=h).json()["via"] == "token"
    assert bot.post("/api/auth/tokens", json={"name": "x"}, headers=h).status_code == 403
    assert bot.get("/api/scans", headers={"Authorization": "Bearer osr_falsch"}).status_code == 401

    # Ungültiges Token fällt nicht auf das gültige Cookie zurück
    assert user.get("/api/scans", headers={"Authorization": "Bearer osr_falsch"}).status_code == 401
    assert user.delete(f"/api/auth/tokens/{tid}").status_code == 200
    assert user.delete(f"/api/auth/tokens/{tid}").status_code == 404
    assert bot.get("/api/scans", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_security_headers(user):
    r = user.get("/")
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY" and r.headers["x-content-type-options"] == "nosniff"
    assert user.get("/api/scans").headers["cache-control"] == "no-store"
    assert "content-security-policy" not in user.get("/docs").headers      # Swagger-UI vom CDN


def test_full_scan_with_login(user):
    """Die GUI-Abläufe funktionieren mit Session + CSRF wie ohne Anmeldung."""
    r = user.post("/api/scans", json={"target": "example.de", "purpose": "Exposure-Review",
                                      "authorized": True, "modules": ["email_security"]})
    assert r.status_code == 200
    sid = r.json()["id"]
    main.app.state.engine.cancel(sid)
    assert user.delete(f"/api/scans/{sid}").json() == {"deleted": True}


# ---- Web: Proxy- und offener Modus ---------------------------------------------------
@pytest.fixture
def proxy_app(tmp_path, monkeypatch):
    monkeypatch.setattr(app_settings, "db_path", str(tmp_path / "p.db"))
    monkeypatch.setattr(app_settings, "auth_mode", "proxy")
    monkeypatch.setattr(app_settings, "proxy_user_header", "Remote-User")
    monkeypatch.setattr(app_settings, "trusted_proxies", "10.0.0.0/8")
    return main.app


def test_proxy_mode_trusts_only_configured_proxies(proxy_app):
    with TestClient(proxy_app, client=("10.1.2.3", 4000), follow_redirects=False) as c:
        me = c.get("/api/auth/me", headers={"Remote-User": "carol"}).json()
        assert me == {"user": "carol", "via": "proxy", "mode": "proxy", "csrf": None}
        assert c.post("/api/scans/nope/cancel", headers={"Remote-User": "carol"}).status_code == 404
        assert c.get("/api/scans").status_code == 401        # Header fehlt
        assert c.get("/login").status_code == 303
        assert login(c).status_code == 400
    with TestClient(proxy_app, client=("192.168.1.50", 4000)) as c:
        assert c.get("/api/scans", headers={"Remote-User": "carol"}).status_code == 401   # gefälscht


def test_none_mode_still_blocks_foreign_origin(tmp_path, monkeypatch):
    monkeypatch.setattr(app_settings, "db_path", str(tmp_path / "n.db"))
    monkeypatch.setattr(app_settings, "auth_mode", "none")
    with TestClient(main.app) as c:
        assert c.get("/api/scans").status_code == 200
        assert c.post("/api/scans/nope/cancel", headers={"Origin": "http://evil.example"}).status_code == 403
        assert c.post("/api/scans/nope/cancel").status_code == 404


# ---- CLI --------------------------------------------------------------------------------
def test_cli_user_and_token(tmp_path, monkeypatch, capsys):
    db = str(tmp_path / "cli.db")
    monkeypatch.setattr("sys.stdin", io.StringIO(PW + "\n"))
    assert cli.main(["--db", db, "user", "add", "dora", "--password-stdin"]) == 0
    assert cli.main(["--db", db, "user", "list"]) == 0
    assert "dora" in capsys.readouterr().out

    monkeypatch.setattr("sys.stdin", io.StringIO("kurz\n"))
    assert cli.main(["--db", db, "user", "passwd", "dora", "--password-stdin"]) == 1
    assert "mindestens" in capsys.readouterr().err

    assert cli.main(["--db", db, "token", "add", "dora", "--label", "CI"]) == 0
    out = capsys.readouterr().out
    token = out.strip().splitlines()[-1]
    assert token.startswith("osr_")
    tid = sqlite3.connect(db).execute("SELECT id FROM auth_tokens").fetchone()[0]
    assert cli.main(["--db", db, "token", "list"]) == 0 and tid in capsys.readouterr().out
    assert cli.main(["--db", db, "token", "del", tid]) == 0
    assert cli.main(["--db", db, "token", "del", tid]) == 1
    assert cli.main(["--db", db, "user", "del", "dora"]) == 0
    assert cli.main(["--db", db, "user", "del", "dora"]) == 1
