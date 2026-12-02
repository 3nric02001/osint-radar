"""Personen-Check: Einwilligung, flüchtige Ergebnisse, Audit ohne Klartext, kein Export."""
import asyncio
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from app import main
from app.config import settings as app_settings
from app.core import person_check as pc_mod
from app.core.person_check import CheckRejected, PersonCheckRunner, mask_email, target_hash, validate
from tests.conftest import make_settings

EMAIL = "erika.muster@example.de"
RECENT = "2026-11-20T10:00:00.000Z"


def pc_settings(**kw):
    base = dict(person_check_ttl_minutes=30, person_check_max_per_hour=20, person_check_timeout=10,
                searxng_url="http://searx.local", intelx_api_key="", hibp_api_key="")
    base.update(kw)
    return make_settings(**base)


def mock_sources(web, *, hits=True):
    if hits:
        web.add(f"https://api.xposedornot.com/v1/check-email/{EMAIL}", json={"breaches": [["Adobe", "LinkedIn"]]})
        web.add("https://leakcheck.io/api/public", json={
            "success": True, "found": 2, "fields": ["username", "password"],
            "sources": [{"name": "Combo.txt", "date": "2023-01"}, {"name": "Adobe", "date": "2013-10"}]})
        web.add(f"{pc_mod.HUDSON}/search-by-email", json={"stealers": [
            {"date_compromised": RECENT, "stealer_family": "RedLine", "computer_name": "PC-ERIKA",
             "ip": "1.2.3.4", "top_passwords": ["Ge***"]}]})
        web.add("http://searx.local/search", json={"results": [
            {"title": "Kontakt", "url": "https://verein.example/kontakt", "content": f"Mail: {EMAIL}"},
            {"title": "Erika Muster – LinkedIn", "url": "https://de.linkedin.com/in/erika", "content": "Erika Muster"},
            {"title": "Anderes", "url": "https://x.example/", "content": "nichts"}]})
    else:
        web.add(f"https://api.xposedornot.com/v1/check-email/{EMAIL}", status=404, json={"Error": "Not found"})
        web.add("https://leakcheck.io/api/public", json={"success": True, "found": 0})
        web.add(f"{pc_mod.HUDSON}/search-by-email", json={"stealers": []})
        web.add("http://searx.local/search", json={"results": []})


async def run_check(runner, **kw):
    args = dict(owner="alice", email=EMAIL, name="", username="", purpose="Selbstauskunft",
                consent=True, consent_ref="Mail vom 02.12.2026")
    args.update(kw)
    c = runner.start(**args)
    await c.task
    return c


# --------------------------------------------------------------------------- Helfer
def test_validate_and_helpers():
    assert validate(" Erika.Muster@Example.DE ", "Erika  Muster", "@erika_m") == (EMAIL, "Erika Muster", "erika_m")
    for bad in ("keine-mail", "a@b", "x@y.z"):
        with pytest.raises(CheckRejected):
            validate(bad)
    with pytest.raises(CheckRejected):
        validate(EMAIL, name="Erika")            # nur ein Wort
    with pytest.raises(CheckRejected):
        validate(EMAIL, username="ung ültig!")
    assert mask_email(EMAIL) == "e***@example.de"
    assert target_hash("salz", EMAIL) == target_hash("salz", EMAIL.upper())
    assert target_hash("salz", EMAIL) != target_hash("anders", EMAIL) and EMAIL not in target_hash("s", EMAIL)


# --------------------------------------------------------------------------- Runner
async def test_check_collects_results_without_secrets(web, http, store):
    mock_sources(web)
    runner = PersonCheckRunner(store, http, pc_settings())
    c = await run_check(runner, name="Erika Muster")
    assert c.status == "done"
    titles = {f["title"]: f for f in c.findings}
    assert titles["Adresse auf 1 mit Infostealer infizierten Rechner(n)"]["severity"] == "critical"
    assert titles["In 2 Leak-Quellen (inkl. Combolisten)"]["severity"] == "high"
    assert "Adresse in 2 bekannten Datenlecks" in titles
    assert {b["name"] for b in c.breaches} == {"Adobe", "LinkedIn", "Combo.txt"}   # dedupliziert
    # Suchindex: nur passende Treffer, Social-Treffer markiert, aber nicht abgerufen
    assert {m["url"] for m in c.mentions} == {"https://verein.example/kontakt", "https://de.linkedin.com/in/erika"}
    assert next(m for m in c.mentions if "linkedin" in m["url"])["social"] is True
    assert not web.calls("de.linkedin.com")
    # Rechnername, IP und Passwort-Fragmente aus Hudson Rock landen nirgends im Ergebnis
    blob = str(c.public())
    assert "PC-ERIKA" not in blob and "1.2.3.4" not in blob and "Ge***" not in blob
    srcs = {s["source"]: s["status"] for s in c.sources}
    assert srcs["Have I Been Pwned"] == "skipped" and srcs["Intelligence X"] == "skipped"
    assert srcs["Hudson Rock (Infostealer)"] == "ok"


async def test_audit_has_only_metadata(web, http, store):
    mock_sources(web)
    runner = PersonCheckRunner(store, http, pc_settings())
    c = await run_check(runner, name="Erika Muster", username="erika_m")
    [row] = store.list_person_check_audit("alice")
    assert row["check_id"] == c.id and row["consent_confirmed"] and row["purpose"] == "Selbstauskunft"
    assert row["consent_ref"] == "Mail vom 02.12.2026" and row["fields"] == ["email", "name", "username"]
    assert row["status"] == "done" and row["hits"] == len(c.findings) and "LeakCheck" in row["sources"]
    assert row["target_hash"] == target_hash("test-salt", EMAIL, "Erika Muster", "erika_m")
    # Zielwerte stehen nirgends in der Datenbank – weder Audit noch Scan-Tabellen
    dump = "\n".join(store.conn.iterdump())
    for secret in (EMAIL, "Erika Muster", "erika_m", "Combo.txt"):
        assert secret not in dump
    assert not store.list_scans()


async def test_no_hits(web, http, store):
    mock_sources(web, hits=False)
    c = await run_check(PersonCheckRunner(store, http, pc_settings()))
    assert c.status == "done" and not c.findings and not c.breaches and not c.mentions


async def test_source_errors_do_not_abort(web, http, store):
    mock_sources(web, hits=False)
    web.add("https://leakcheck.io/api/public", status=500, text="kaputt")
    c = await run_check(PersonCheckRunner(store, http, pc_settings(searxng_url="")))
    srcs = {s["source"]: (s["status"], s["note"]) for s in c.sources}
    assert srcs["LeakCheck"] == ("error", "HTTP 500")
    assert srcs["Suchindex-Erwähnungen"][0] == "skipped" and c.status == "done"


async def test_consent_and_rate_limit(web, http, store):
    mock_sources(web, hits=False)
    runner = PersonCheckRunner(store, http, pc_settings(person_check_max_per_hour=2))
    with pytest.raises(CheckRejected, match="Einwilligung"):
        runner.start(owner="alice", email=EMAIL, name="", username="", purpose="Zweck xy",
                     consent=False, consent_ref="Nachweis")
    with pytest.raises(CheckRejected, match="Einwilligungsnachweis"):
        runner.start(owner="alice", email=EMAIL, name="", username="", purpose="Zweck xy",
                     consent=True, consent_ref=" ")
    assert not store.list_person_check_audit()          # abgelehnte Checks erzeugen keinen Eintrag
    await run_check(runner)
    await run_check(runner)
    with pytest.raises(CheckRejected, match="Limit"):
        await run_check(runner)
    await run_check(runner, owner="bob")                # Limit gilt pro Benutzer


async def test_owner_isolation_ttl_and_discard(web, http, store, monkeypatch):
    mock_sources(web, hits=False)
    runner = PersonCheckRunner(store, http, pc_settings(person_check_ttl_minutes=1))
    c = await run_check(runner)
    assert runner.get(c.id, "alice") is c and runner.get(c.id, "bob") is None
    assert [x.id for x in runner.list("alice")] == [c.id] and runner.list("bob") == []
    now = time.time()
    monkeypatch.setattr(pc_mod.time, "time", lambda: now + 61)
    assert runner.get(c.id, "alice") is None and not runner.checks
    assert c.email == "" and c.findings == []           # Daten im Objekt geleert
    monkeypatch.setattr(pc_mod.time, "time", lambda: now)
    c2 = await run_check(runner)
    assert runner.discard(c2.id) and not runner.discard(c2.id)
    assert len(store.list_person_check_audit("alice")) == 2   # Protokoll bleibt


async def test_discard_cancels_running_check(web, http, store):
    gate = asyncio.Event()
    mock_sources(web, hits=False)
    runner = PersonCheckRunner(store, http, pc_settings())

    async def hang(c):
        await gate.wait()
        return "ok"

    runner._hudson = hang
    c = runner.start(owner="alice", email=EMAIL, name="", username="", purpose="Zweck xy",
                     consent=True, consent_ref="Nachweis 1")
    await asyncio.sleep(0)
    assert runner.discard(c.id)
    with pytest.raises(asyncio.CancelledError):
        await c.task


# --------------------------------------------------------------------------- API
class FakeHttp:
    """Alle Quellen ohne Treffer – für API-Tests ohne Netzwerk."""

    async def get(self, url, **kw):
        return httpx.Response(404, json={})

    async def request(self, method, url, **kw):
        return httpx.Response(404, json={})

    async def close(self):
        pass


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(app_settings, "db_path", str(tmp_path / "pc.db"))
    monkeypatch.setattr(app_settings, "auth_mode", "none")
    monkeypatch.setattr(app_settings, "person_check_allow_no_auth", True)
    monkeypatch.setattr(app_settings, "searxng_url", "")
    monkeypatch.setattr(app_settings, "brave_api_key", "")
    with TestClient(main.app) as c:
        main.app.state.person_checks.http = FakeHttp()
        yield c


BODY = {"email": EMAIL, "name": "Erika Muster", "purpose": "Selbstauskunft",
        "consent": True, "consent_ref": "Mail vom 02.12.2026"}


def wait_done(client, cid, timeout=5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        d = client.get(f"/api/person-checks/{cid}").json()
        if d["status"] != "running":
            return d
        time.sleep(0.02)
    raise AssertionError("Personen-Check hängt")


def test_api_flow(client):
    assert client.get("/api/person-checks/config").json()["available"] is True
    r = client.post("/api/person-checks", json=BODY)
    assert r.status_code == 200, r.text
    created = r.json()
    assert created["email_masked"] == "e***@example.de" and "email" not in created
    d = wait_done(client, created["id"])
    assert d["status"] == "done" and d["email"] == EMAIL
    assert [x["id"] for x in client.get("/api/person-checks").json()] == [created["id"]]
    [audit] = client.get("/api/person-checks/audit").json()
    assert EMAIL not in str(audit) and "Erika" not in str(audit)
    # Kein Scan, kein Export
    assert client.get("/api/scans").json() == []
    assert client.get(f"/api/scans/{created['id']}").status_code == 404
    assert client.get(f"/api/scans/{created['id']}/export.json").status_code == 404
    assert client.get(f"/api/person-checks/{created['id']}/export.json").status_code in (404, 405)
    assert client.delete(f"/api/person-checks/{created['id']}").json() == {"discarded": True}
    assert client.get(f"/api/person-checks/{created['id']}").status_code == 404


def test_api_validation(client):
    assert client.post("/api/person-checks", json={**BODY, "consent": False}).status_code == 400
    assert client.post("/api/person-checks", json={**BODY, "email": "kaputt"}).status_code == 400
    assert client.post("/api/person-checks", json={**BODY, "consent_ref": ""}).status_code == 422
    assert client.get("/api/person-checks/audit").json() == []


def test_api_requires_login_without_override(client, monkeypatch):
    monkeypatch.setattr(app_settings, "person_check_allow_no_auth", False)
    cfg = client.get("/api/person-checks/config").json()
    assert cfg["available"] is False and "angemeldete" in cfg["reason"]
    assert client.post("/api/person-checks", json=BODY).status_code == 403
    monkeypatch.setattr(app_settings, "person_check_enabled", False)
    assert client.get("/api/person-checks").status_code == 403


def test_api_local_auth_needs_session(tmp_path, monkeypatch):
    monkeypatch.setattr(app_settings, "db_path", str(tmp_path / "pc2.db"))
    monkeypatch.setattr(app_settings, "auth_mode", "local")
    monkeypatch.setattr(app_settings, "admin_user", "")
    with TestClient(main.app) as c:
        assert c.post("/api/person-checks", json=BODY).status_code == 401
        assert c.get("/api/person-checks/audit").status_code == 401


async def test_mentions_are_scored_for_identity(web, http, store):
    """Gleiche Logik wie im Scan: Namensvettern bleiben unbestätigt, Firmenbezug macht den Treffer belastbar."""
    mock_sources(web, hits=False)
    web.add("http://searx.local/search", json={"results": [
        {"title": "Erika Muster – CFO – Example AG | LinkedIn", "url": "https://de.linkedin.com/in/em1", "content": ""},
        {"title": "Erika Muster – Lehrerin – Grundschule Kiel | LinkedIn", "url": "https://de.linkedin.com/in/em2",
         "content": "Erfahrung: Land Schleswig-Holstein"},
        {"title": "Erika Muster – Vertrieb – Andere GmbH | XING", "url": "https://www.xing.com/profile/em3", "content": ""},
        {"title": "Kontakt", "url": "https://verein.example/kontakt", "content": f"Mail: {EMAIL}"}]})
    c = await run_check(PersonCheckRunner(store, http, pc_settings()), name="Erika Muster", org="Example AG")
    by_url = {m["url"]: m for m in c.mentions}
    assert by_url["https://de.linkedin.com/in/em1"]["verdict"] == "confirmed"
    assert by_url["https://de.linkedin.com/in/em2"]["verdict"] == "unconfirmed"
    assert "other_employer" in by_url["https://www.xing.com/profile/em3"]["flags"]
    assert by_url["https://verein.example/kontakt"]["confidence"] >= 70
    assert c.mentions[0]["confidence"] >= c.mentions[-1]["confidence"]   # sortiert
    assert all(m["reasons"] for m in c.mentions)
    assert any(f["title"].endswith("mit belastbarem Bezug zur Person") for f in c.findings)
    # Firma landet im Audit nur als Feldname, nie als Wert
    (row,) = store.list_person_check_audit("alice")
    assert "org" in row["fields"] and "Example AG" not in str(row)
