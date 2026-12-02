"""Gemeinsame Fixtures: temporäre DB, gemocktes HTTP (httpx.MockTransport) und gemocktes DNS.

Kein Test darf echte Netzwerkzugriffe machen: HTTP läuft über einen MockTransport, der bei
unbekannten URLs einen Fehler wirft, und dnspython wird auf eine Tabelle umgebogen.
"""
from __future__ import annotations

import socket
from types import SimpleNamespace
from typing import Any, Callable

import dns.asyncresolver
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import httpx
import pytest

from app.core import http as http_mod
from app.core.engine import Engine, ModuleContext, ScanRun
from app.core.http import Http
from app.core.store import Store


# --------------------------------------------------------------------------- Settings
def make_settings(**overrides) -> SimpleNamespace:
    base = dict(
        db_path=":memory:", retention_days=30, searxng_url="", brave_api_key="", github_token="",
        urlscan_api_key="", otx_api_key="", hibp_api_key="", store_person_names=False,
        pseudonym_salt="test-salt", max_entities=5000, concurrency=4, http_timeout=5.0,
        user_agent="OSINT-Radar-Test",
    )
    base.update(overrides)
    return SimpleNamespace(**base)


@pytest.fixture
def settings():
    return make_settings()


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "test.db"))
    yield s
    s.conn.close()


# --------------------------------------------------------------------------- HTTP
class MockWeb:
    """Routen: (host, path) → Callable[[httpx.Request], httpx.Response] oder fertige Response-Daten."""

    def __init__(self):
        self.routes: dict[tuple[str, str], Any] = {}
        self.requests: list[httpx.Request] = []

    def add(self, url: str, json: Any = None, text: str | None = None, status: int = 200,
            handler: Callable[[httpx.Request], httpx.Response] | None = None, headers: dict | None = None):
        u = httpx.URL(url)
        if handler is None:
            def handler(_req, _json=json, _text=text, _status=status, _headers=headers or {}):
                if _json is not None:
                    return httpx.Response(_status, json=_json, headers=_headers)
                return httpx.Response(_status, text=_text or "", headers=_headers)
        self.routes[(u.host, u.path)] = handler

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        key = (request.url.host, request.url.path)
        if key not in self.routes:
            raise AssertionError(f"Unerwarteter HTTP-Request (kein Mock): {request.method} {request.url}")
        return self.routes[key](request)

    def calls(self, host: str) -> list[httpx.Request]:
        return [r for r in self.requests if r.url.host == host]


@pytest.fixture
def web(monkeypatch):
    monkeypatch.setattr(http_mod, "HOST_INTERVAL", {})
    monkeypatch.setattr(http_mod, "DEFAULT_INTERVAL", 0.0)
    return MockWeb()


@pytest.fixture
async def http(web):
    h = Http("OSINT-Radar-Test", 5.0)
    await h.client.aclose()
    h.client = httpx.AsyncClient(transport=httpx.MockTransport(web), follow_redirects=True)
    sleeps: list[float] = []

    async def fake_sleep(sec):
        sleeps.append(sec)

    h._sleep = fake_sleep
    h.sleeps = sleeps
    yield h
    await h.close()


# --------------------------------------------------------------------------- DNS
class FakeDNS:
    """Tabelle (name, rdtype) → Liste von Record-Strings oder Exception-Klasse.

    Unbekannte Namen → NXDOMAIN, bekannte Namen ohne den Typ → NoAnswer.
    """

    def __init__(self):
        self.records: dict[tuple[str, str], Any] = {}
        self.queries: list[tuple[str, str]] = []

    def set(self, name: str, rdtype: str, values):
        self.records[(name.lower().rstrip("."), rdtype.upper())] = values

    def txt(self, name: str, *values: str):
        self.set(name, "TXT", ['"' + v.replace('"', '\\"') + '"' for v in values])

    async def resolve(self, qname, rdtype="A", *args, **kw):
        name = str(qname).lower().rstrip(".")
        rdtype = rdtype if isinstance(rdtype, str) else dns.rdatatype.to_text(rdtype)
        self.queries.append((name, rdtype))
        val = self.records.get((name, rdtype))
        if isinstance(val, type) and issubclass(val, Exception):
            raise val()
        if val is None:
            if any(n == name for n, _ in self.records):
                raise dns.resolver.NoAnswer()
            raise dns.resolver.NXDOMAIN()
        return [dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rdtype), v) for v in val]


@pytest.fixture
def fake_dns(monkeypatch):
    fd = FakeDNS()

    async def resolve(self, qname, rdtype="A", *args, **kw):
        return await fd.resolve(qname, rdtype, *args, **kw)

    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", resolve)
    return fd


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Sicherheitsnetz: jeder echte Verbindungsaufbau ins Netz lässt den Test scheitern."""
    real_connect = socket.socket.connect

    def guarded(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6):
            raise AssertionError(f"Echter Netzwerkzugriff im Test: {address}")
        return real_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", guarded)


@pytest.fixture(autouse=True)
def no_real_dns(monkeypatch, request):
    """Sicherheitsnetz: ohne fake_dns-Fixture schlägt jeder DNS-Lookup sofort fehl."""
    if "fake_dns" in request.fixturenames:
        return

    async def forbidden(self, qname, *a, **kw):
        raise AssertionError(f"Echter DNS-Lookup im Test: {qname}")

    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", forbidden)


# --------------------------------------------------------------------------- Engine-Helfer
class DummyHttp:
    async def close(self):
        pass


def make_run(store, settings, root="example.de", org="", modules=None, max_depth=4, http=None,
             scan_id="scan1") -> ScanRun:
    modules = modules or {}
    engine = Engine(store, http or DummyHttp(), settings, modules)
    store.create_scan(scan_id, root, org, "Test", {})
    return ScanRun(engine, scan_id, root, org, list(modules), max_depth)


@pytest.fixture
def module_ctx(store, settings, http):
    """Liefert (ctx, entity) für ein einzelnes Modul gegen die Root-Domain example.de."""

    def factory(module, etype="domain", value="example.de", root="example.de", parent=None, **data):
        run = make_run(store, settings, root=root, http=http)
        if etype == "domain" and value == root:
            ent = run.emit("domain", root, {"root": True}, "seed", None, "eingabe")
        else:
            root_ent = run.emit("domain", root, {"root": True}, "seed", None, "eingabe")
            ent = run.emit(etype, value, data, "test", parent or root_ent, "test")
        return ModuleContext(run, module, ent), ent

    return factory


def findings_by_title(store, scan_id="scan1") -> dict[str, dict]:
    return {f["title"]: f for f in store.get_findings(scan_id)}


def entity_values(store, etype, scan_id="scan1") -> set[str]:
    return {e["value"] for e in store.get_entities(scan_id, etype)}


def root_data(store, root="example.de", scan_id="scan1") -> dict:
    return next(e["data"] for e in store.get_entities(scan_id, "domain") if e["value"] == root)




@pytest.fixture(autouse=True)
def fast_password_hashing(monkeypatch):
    """scrypt mit kleinem N – gleiche Logik, aber Millisekunden statt ~50 ms pro Hash."""
    from app.core import auth
    monkeypatch.setattr(auth, "SCRYPT_N", 2**10)
