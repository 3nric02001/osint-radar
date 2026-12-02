"""Anmeldung für GUI und API: lokale Benutzer, Sessions, API-Tokens, Login-Drosselung.

Bewusst ohne Zusatzabhängigkeiten:
- Passwörter: scrypt aus der Standardbibliothek (speicherhart), Parameter stehen im Hash.
- Sessions und API-Tokens: Zufallswerte (secrets), in der DB nur als SHA-256 gespeichert –
  ein Abzug der Datenbank liefert also keine gültigen Tokens.
- Eigene Tabellen in derselben SQLite-Datei, eigene Verbindung (unabhängig von store.py).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass

SCHEMA = """
CREATE TABLE IF NOT EXISTS auth_users (
    username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, created REAL, last_login REAL
);
CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, csrf TEXT NOT NULL,
    created REAL, last_seen REAL, expires REAL, ip TEXT, user_agent TEXT
);
CREATE TABLE IF NOT EXISTS auth_tokens (
    id TEXT PRIMARY KEY, username TEXT NOT NULL, name TEXT, token_hash TEXT UNIQUE NOT NULL,
    created REAL, last_used REAL
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(username);
"""

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
MIN_PASSWORD_LEN = 12
TOKEN_PREFIX = "osr_"

# scrypt: N=2^15, r=8, p=1 ≈ 32 MiB und einige zehn ms pro Prüfung. Tests setzen SCRYPT_N herunter.
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1


class AuthError(ValueError):
    """Ungültige Eingabe (Benutzername, Passwort, unbekannter Benutzer …)."""


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=32,
                          maxmem=128 * r * n + 16 * 1024 * 1024)


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, dk = stored.split("$")
        if algo != "scrypt":
            return False
        return hmac.compare_digest(_scrypt(password, _unb64(salt), int(n), int(r), int(p)), _unb64(dk))
    except (ValueError, TypeError):
        return False


def _sha(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def check_new_password(password: str, username: str = "") -> None:
    if len(password) < MIN_PASSWORD_LEN:
        raise AuthError(f"Passwort muss mindestens {MIN_PASSWORD_LEN} Zeichen lang sein.")
    if username and password.lower() == username.lower():
        raise AuthError("Passwort darf nicht dem Benutzernamen entsprechen.")


@dataclass
class Principal:
    username: str
    via: str                  # session | token | proxy | none
    csrf: str | None = None   # nur bei Session-Login


class AuthStore:
    def __init__(self, path: str):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.lock = threading.Lock()
        with self.lock:
            self.conn.executescript(SCHEMA)
        # Für Logins mit unbekanntem Benutzernamen: gleiche Rechenzeit wie bei echtem Benutzer.
        self._dummy_hash = hash_password(secrets.token_hex(16))

    def _x(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self.lock:
            cur = self.conn.execute(sql, args)
            self.conn.commit()
            return cur

    def _q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self.lock:
            return self.conn.execute(sql, args).fetchall()

    def close(self) -> None:
        self.conn.close()

    # ---- Benutzer ------------------------------------------------------------
    def has_users(self) -> bool:
        return bool(self._q("SELECT 1 FROM auth_users LIMIT 1"))

    def list_users(self) -> list[dict]:
        return [dict(r) for r in self._q("SELECT username, created, last_login FROM auth_users ORDER BY username")]

    def create_user(self, username: str, password: str) -> None:
        if not USERNAME_RE.match(username or ""):
            raise AuthError("Ungültiger Benutzername (1–64 Zeichen: Buchstaben, Ziffern, _ . @ -).")
        check_new_password(password, username)
        try:
            self._x("INSERT INTO auth_users VALUES (?,?,?,NULL)", (username, hash_password(password), time.time()))
        except sqlite3.IntegrityError:
            raise AuthError(f"Benutzer „{username}“ existiert bereits.") from None

    def set_password(self, username: str, password: str, keep_token: str | None = None) -> None:
        """Setzt das Passwort und beendet alle anderen Sessions des Benutzers."""
        check_new_password(password, username)
        if not self._x("UPDATE auth_users SET pw_hash=? WHERE username=?",
                       (hash_password(password), username)).rowcount:
            raise AuthError(f"Benutzer „{username}“ nicht gefunden.")
        self.revoke_sessions(username, keep_token)

    def delete_user(self, username: str) -> None:
        if not self._x("DELETE FROM auth_users WHERE username=?", (username,)).rowcount:
            raise AuthError(f"Benutzer „{username}“ nicht gefunden.")
        self.revoke_sessions(username)
        self._x("DELETE FROM auth_tokens WHERE username=?", (username,))

    def authenticate(self, username: str, password: str) -> bool:
        row = self._q("SELECT pw_hash FROM auth_users WHERE username=?", (username,))
        ok = verify_password(password, row[0]["pw_hash"] if row else self._dummy_hash)
        if ok and row:
            self._x("UPDATE auth_users SET last_login=? WHERE username=?", (time.time(), username))
            return True
        return False

    # ---- Sessions ------------------------------------------------------------
    def create_session(self, username: str, ttl: float, ip: str = "", user_agent: str = "") -> tuple[str, str]:
        token, csrf, now = secrets.token_urlsafe(32), secrets.token_urlsafe(32), time.time()
        self._x("INSERT INTO auth_sessions VALUES (?,?,?,?,?,?,?,?)",
                (_sha(token), username, csrf, now, now, now + ttl, ip, user_agent[:200]))
        return token, csrf

    def get_session(self, token: str, idle: float) -> Principal | None:
        if not token:
            return None
        h, now = _sha(token), time.time()
        row = self._q("SELECT s.username, s.csrf, s.expires, s.last_seen FROM auth_sessions s "
                      "JOIN auth_users u ON u.username = s.username WHERE s.token_hash=?", (h,))
        if not row:
            return None
        r = row[0]
        if now > r["expires"] or now - r["last_seen"] > idle:
            self._x("DELETE FROM auth_sessions WHERE token_hash=?", (h,))
            return None
        if now - r["last_seen"] > 60:    # nicht bei jedem Request schreiben
            self._x("UPDATE auth_sessions SET last_seen=? WHERE token_hash=?", (now, h))
        return Principal(r["username"], "session", r["csrf"])

    def delete_session(self, token: str) -> None:
        self._x("DELETE FROM auth_sessions WHERE token_hash=?", (_sha(token),))

    def revoke_sessions(self, username: str, keep_token: str | None = None) -> None:
        self._x("DELETE FROM auth_sessions WHERE username=? AND token_hash<>?",
                (username, _sha(keep_token) if keep_token else ""))

    def purge_sessions(self, idle: float) -> int:
        now = time.time()
        return self._x("DELETE FROM auth_sessions WHERE expires<? OR last_seen<?", (now, now - idle)).rowcount

    # ---- API-Tokens ------------------------------------------------------------
    def create_token(self, username: str, name: str) -> tuple[str, str]:
        if not self._q("SELECT 1 FROM auth_users WHERE username=?", (username,)):
            raise AuthError(f"Benutzer „{username}“ nicht gefunden.")
        tid, token = secrets.token_hex(4), TOKEN_PREFIX + secrets.token_urlsafe(32)
        self._x("INSERT INTO auth_tokens VALUES (?,?,?,?,?,NULL)",
                (tid, username, (name or "").strip()[:80], _sha(token), time.time()))
        return tid, token

    def list_tokens(self, username: str | None = None) -> list[dict]:
        sql = "SELECT id, username, name, created, last_used FROM auth_tokens"
        rows = self._q(sql + " WHERE username=? ORDER BY created", (username,)) if username \
            else self._q(sql + " ORDER BY username, created")
        return [dict(r) for r in rows]

    def delete_token(self, tid: str, username: str | None = None) -> bool:
        if username:
            return bool(self._x("DELETE FROM auth_tokens WHERE id=? AND username=?", (tid, username)).rowcount)
        return bool(self._x("DELETE FROM auth_tokens WHERE id=?", (tid,)).rowcount)

    def get_token(self, token: str) -> Principal | None:
        if not token.startswith(TOKEN_PREFIX):
            return None
        h = _sha(token)
        row = self._q("SELECT t.username, t.last_used FROM auth_tokens t "
                      "JOIN auth_users u ON u.username = t.username WHERE t.token_hash=?", (h,))
        if not row:
            return None
        if not row[0]["last_used"] or time.time() - row[0]["last_used"] > 60:
            self._x("UPDATE auth_tokens SET last_used=? WHERE token_hash=?", (time.time(), h))
        return Principal(row[0]["username"], "token")


class LoginLimiter:
    """Drosselt Fehlversuche pro Client-IP und pro Benutzername (gleitendes Fenster, im Speicher)."""

    def __init__(self, max_failures: int = 5, window: float = 900.0):
        self.max, self.window = max_failures, window
        self.fails: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque:
        q = self.fails[key]
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def retry_after(self, *keys: str) -> int:
        """Sekunden bis zum nächsten erlaubten Versuch; 0 = erlaubt."""
        now, wait = time.time(), 0.0
        with self.lock:
            for k in keys:
                q = self._prune(k, now)
                if len(q) >= self.max:
                    wait = max(wait, q[0] + self.window - now)
        return int(wait) + 1 if wait > 0 else 0

    def failed(self, *keys: str) -> None:
        now = time.time()
        with self.lock:
            for k in keys:
                self._prune(k, now).append(now)

    def reset(self, *keys: str) -> None:
        with self.lock:
            for k in keys:
                self.fails.pop(k, None)


def ip_trusted(host: str | None, networks: list) -> bool:
    if not host:
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(addr in n for n in networks)


def parse_networks(spec: str) -> list:
    nets = []
    for part in (spec or "").split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets
