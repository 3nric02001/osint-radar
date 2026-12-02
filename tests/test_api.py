"""API-Smoketests über FastAPI TestClient – Module werden durch Fakes ohne Netzwerk ersetzt."""
import asyncio
import time

import pytest
from fastapi.testclient import TestClient

from app import main
from app.config import settings as app_settings
from app.core.module import Module


class FakeSub(Module):
    name, title, category, consumes = "fake_sub", "Fake Subdomains", "Subdomains", ("domain",)

    async def run(self, ent, ctx):
        h = ctx.emit("hostname", "www." + ent.value, rel="ct_log")
        ctx.emit("ip", "93.184.216.34", rel="resolves_to", parent=h)
        ctx.finding("high", "Kein DMARC-Record", "Test; mit Semikolon", category="E-Mail-Sicherheit")


class FakeSlow(Module):
    name, title, category, consumes = "fake_slow", "Fake langsam", "Test", ("domain",)
    default_enabled = False

    async def run(self, ent, ctx):
        await asyncio.sleep(30)


class FakeKeyed(Module):
    name, title, category, consumes = "fake_keyed", "Braucht Key", "Test", ("domain",)
    requires_any = ("github_token",)


@pytest.fixture(autouse=True)
def no_auth(monkeypatch):
    """Diese Tests prüfen die Fachlogik; Anmeldung wird in test_auth.py getestet."""
    monkeypatch.setattr(app_settings, "auth_mode", "none")


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(app_settings, "db_path", str(tmp_path / "api.db"))
    monkeypatch.setattr(app_settings, "github_token", "")
    with TestClient(main.app) as c:
        fakes = {m.name: m for m in (FakeSub(), FakeSlow(), FakeKeyed())}
        main.app.state.modules = fakes
        main.app.state.engine.modules = fakes
        yield c


def wait_status(client, scan_id, statuses=("done", "error", "cancelled"), timeout=5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan_id}").json()
        if s["status"] in statuses:
            return s
        time.sleep(0.02)
    raise AssertionError(f"Scan {scan_id} hängt in Status {s['status']}")


SCAN = {"target": "https://Example.DE/pfad", "purpose": "Jährliche Exposure-Analyse", "authorized": True}


def test_index_meta_modules(client):
    assert client.get("/").status_code == 200
    meta = client.get("/api/meta").json()
    assert meta["store_person_names"] is False and "hostname" in meta["entity_types"]
    mods = {m["name"]: m for m in client.get("/api/modules").json()}
    assert mods["fake_sub"]["default_enabled"] is True
    assert mods["fake_slow"]["default_enabled"] is False
    assert mods["fake_keyed"]["available"] is False


def test_real_module_registry_loads_at_startup(tmp_path, monkeypatch):
    monkeypatch.setattr(app_settings, "db_path", str(tmp_path / "api.db"))
    with TestClient(main.app) as c:
        from tests.test_registry import EXPECTED
        assert len(c.get("/api/modules").json()) == len(EXPECTED)


@pytest.mark.parametrize("body,detail", [
    ({**SCAN, "authorized": False}, "Berechtigung"),
    ({**SCAN, "target": "kein domain"}, "Ungültige Domain"),
    ({**SCAN, "modules": ["fake_keyed", "gibtsnicht"]}, "Keine verfügbaren Module"),
])
def test_create_scan_rejects(client, body, detail):
    r = client.post("/api/scans", json=body)
    assert r.status_code == 400 and detail in r.json()["detail"]


def test_create_scan_validation(client):
    assert client.post("/api/scans", json={**SCAN, "purpose": "x"}).status_code == 422
    assert client.post("/api/scans", json={**SCAN, "max_depth": 9}).status_code == 422
    assert client.post("/api/scans", json={"target": "example.de"}).status_code == 422


def test_full_scan_flow(client):
    r = client.post("/api/scans", json={**SCAN, "org": " Beispiel GmbH "})
    assert r.status_code == 200
    body = r.json()
    assert body["target"] == "example.de" and body["modules"] == ["fake_sub"]   # nur default_enabled
    sid = body["id"]
    scan = wait_status(client, sid)
    assert scan["status"] == "done" and scan["org"] == "Beispiel GmbH"
    assert scan["counts"] == {"domain": 1, "hostname": 1, "ip": 1, "organization": 1}
    assert scan["summary"]["severity"]["high"] == 1 and scan["summary"]["score"] == 8

    assert [s["id"] for s in client.get("/api/scans").json()] == [sid]
    assert len(client.get(f"/api/scans/{sid}/findings").json()) == 1
    assert [e["value"] for e in client.get(f"/api/scans/{sid}/entities", params={"type": "ip"}).json()] \
        == ["93.184.216.34"]
    logs = client.get(f"/api/scans/{sid}/logs").json()
    assert "Scan abgeschlossen" in logs[-1]["msg"]
    assert client.get(f"/api/scans/{sid}/logs", params={"since": logs[-1]["seq"]}).json() == []

    g = client.get(f"/api/scans/{sid}/graph").json()
    assert {n["id"] for n in g["nodes"]} == {"domain:example.de", "hostname:www.example.de",
                                             "ip:93.184.216.34", "organization:Beispiel GmbH"}
    assert {(e["source"], e["target"]) for e in g["edges"]} >= {
        ("domain:example.de", "hostname:www.example.de"), ("hostname:www.example.de", "ip:93.184.216.34")}

    ej = client.get(f"/api/scans/{sid}/export.json")
    assert "attachment" in ej.headers["content-disposition"]
    assert set(ej.json()) == {"scan", "summary", "entities", "relations", "findings"}

    csv_f = client.get(f"/api/scans/{sid}/export.csv")
    assert csv_f.headers["content-type"].startswith("text/csv")
    text = csv_f.content.decode("utf-8")
    assert text.startswith("﻿schweregrad;")
    assert '"Test; mit Semikolon"' in text
    csv_e = client.get(f"/api/scans/{sid}/export.csv", params={"what": "entities"}).content.decode()
    assert "hostname;www.example.de;True" in csv_e


def test_unknown_scan_404(client):
    for path in ("", "/findings", "/entities", "/graph", "/logs", "/export.json", "/export.csv"):
        assert client.get(f"/api/scans/nope{path}").status_code == 404, path
    assert client.delete("/api/scans/nope").status_code == 404
    assert client.post("/api/scans/nope/cancel").status_code == 404


def test_cancel_running_scan(client):
    sid = client.post("/api/scans", json={**SCAN, "modules": ["fake_slow"]}).json()["id"]
    wait_status(client, sid, statuses=("running",))
    assert client.post(f"/api/scans/{sid}/cancel").json() == {"cancelled": True}
    assert wait_status(client, sid)["status"] == "cancelled"
    assert client.post(f"/api/scans/{sid}/cancel").json() == {"cancelled": False}


def test_delete_running_scan_leaves_no_orphans(client):
    """Bugfix: Nach DELETE schrieb der abgebrochene Scan noch Logs zur gelöschten ID."""
    sid = client.post("/api/scans", json={**SCAN, "modules": ["fake_slow"]}).json()["id"]
    wait_status(client, sid, statuses=("running",))
    assert client.delete(f"/api/scans/{sid}").json() == {"deleted": True}
    time.sleep(0.1)
    store = main.app.state.store
    assert store.get_scan(sid) is None
    assert store.get_logs(sid) == []
