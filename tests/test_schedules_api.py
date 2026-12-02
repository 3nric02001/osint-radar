"""API für Zeitpläne und Scan-Vergleich (TestClient, Fake-Module, Scheduler-Tick manuell)."""
import pytest
from fastapi.testclient import TestClient

from app import main
from app.config import settings as app_settings
from app.core.module import Module

from .test_api import SCAN, FakeKeyed, wait_status


class Grow(Module):
    """Jeder Lauf findet einen Host mehr."""
    name, title, category, consumes = "grow", "Wachsend", "Test", ("domain",)
    runs = 0

    async def run(self, ent, ctx):
        Grow.runs += 1
        for i in range(Grow.runs):
            ctx.emit("hostname", f"h{i}.{ent.value}")
        if Grow.runs > 1:
            ctx.finding("high", f"Neu in Lauf {Grow.runs}", category="Test")


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(app_settings, "db_path", str(tmp_path / "api.db"))
    monkeypatch.setattr(app_settings, "scheduler_enabled", False)
    monkeypatch.setattr(app_settings, "auth_mode", "none")      # Anmeldung: siehe test_auth.py
    monkeypatch.setattr(app_settings, "notify_webhook_url", "")
    monkeypatch.setattr(app_settings, "github_token", "")
    Grow.runs = 0
    with TestClient(main.app) as c:
        fakes = {m.name: m for m in (Grow(), FakeKeyed())}
        main.app.state.modules = fakes
        main.app.state.engine.modules = fakes
        yield c


SCHED = {**SCAN, "interval_hours": 24, "name": "Wöchentlich"}


def tick(client):
    client.portal.call(main.app.state.scheduler.tick)


def test_create_schedule_runs_now_and_lists(client):
    r = client.post("/api/schedules", json={**SCHED, "webhook_url": "https://hooks.example.net/T0/geheim"})
    assert r.status_code == 200, r.text
    s = r.json()
    assert s["target"] == "example.de" and s["enabled"] and s["scan"]["id"]
    assert s["webhook"] == "hooks.example.net/…" and "webhook_url" not in s      # Token nicht ausliefern
    wait_status(client, s["scan"]["id"])
    tick(client)
    lst = client.get("/api/schedules").json()
    assert len(lst) == 1 and lst[0]["last"]["processed"] and lst[0]["last"]["stats"]["new_hosts"] == 1
    detail = client.get(f"/api/schedules/{s['id']}").json()
    assert [r["scan_id"] for r in detail["runs"]] == [s["scan"]["id"]]


@pytest.mark.parametrize("body,code,detail", [
    ({**SCHED, "authorized": False}, 400, "Berechtigung"),
    ({**SCHED, "target": "kein domain"}, 400, "Ungültige Domain"),
    ({**SCHED, "modules": ["fake_keyed"]}, 400, "Keine verfügbaren Module"),
    ({**SCHED, "interval_hours": 24 * 60}, 400, "Aufbewahrungsfrist"),
    ({**SCHED, "webhook_url": "ftp://x"}, 400, "Webhook-URL"),
    ({**SCHED, "interval_hours": 0.5}, 422, None),
    ({**SCHED, "notify_on": "sometimes"}, 422, None),
])
def test_create_schedule_rejects(client, body, code, detail):
    r = client.post("/api/schedules", json=body)
    assert r.status_code == code
    if detail:
        assert detail in r.json()["detail"]


def test_run_now_diff_and_conflict(client):
    s = client.post("/api/schedules", json=SCHED).json()
    first = s["scan"]["id"]
    wait_status(client, first)
    r = client.post(f"/api/schedules/{s['id']}/run")
    assert r.status_code == 200
    second = r.json()["id"]
    wait_status(client, second)
    tick(client)

    d = client.get(f"/api/scans/{second}/diff").json()
    assert d["base_scan_id"] == first and not d["first_run"]
    assert d["assets"]["hostname"]["added"] == ["h1.example.de"]
    assert [f["title"] for f in d["findings"]["new"]] == ["Neu in Lauf 2"]
    assert {c["id"] for c in d["candidates"]} == {first}
    # umgekehrte Richtung explizit
    back = client.get(f"/api/scans/{first}/diff", params={"base": second}).json()
    assert back["assets"]["hostname"]["removed"] == ["h1.example.de"]
    assert client.get(f"/api/scans/{first}/diff").json()["first_run"] is True
    payload = client.get(f"/api/scans/{second}/diff/payload").json()
    assert payload["schedule"]["name"] == "Wöchentlich" and payload["stats"]["new_hosts"] == 1


def test_diff_for_manual_scans_and_errors(client):
    a = client.post("/api/scans", json=SCAN).json()["id"]
    wait_status(client, a)
    b = client.post("/api/scans", json=SCAN).json()["id"]
    wait_status(client, b)
    assert client.get(f"/api/scans/{b}/diff").json()["base_scan_id"] == a
    other = client.post("/api/scans", json={**SCAN, "target": "other.de"}).json()["id"]
    wait_status(client, other)
    assert client.get(f"/api/scans/{b}/diff", params={"base": other}).status_code == 400
    assert client.get(f"/api/scans/{b}/diff", params={"base": "nope"}).status_code == 404
    assert client.get("/api/scans/nope/diff").status_code == 404


def test_update_disable_delete(client):
    s = client.post("/api/schedules", json={**SCHED, "run_now": False}).json()
    assert s["scan"] is None and s["next_run"] <= s["created"] + 1      # erster Lauf beim nächsten Tick
    r = client.patch(f"/api/schedules/{s['id']}", json={"enabled": False, "interval_hours": 48,
                                                        "notify_on": "always", "name": "Neu"})
    u = r.json()
    assert not u["enabled"] and u["interval_hours"] == 48 and u["notify_on"] == "always" and u["name"] == "Neu"
    tick(client)                                                         # deaktiviert → kein Lauf
    assert client.get(f"/api/schedules/{s['id']}").json()["runs"] == []
    assert client.patch(f"/api/schedules/{s['id']}", json={"modules": ["fake_keyed"]}).status_code == 400
    assert client.post(f"/api/schedules/{s['id']}/test-webhook").status_code == 400   # kein Webhook gesetzt
    assert client.delete(f"/api/schedules/{s['id']}").json()["deleted"]
    for method, path in (("get", ""), ("patch", ""), ("delete", ""), ("post", "/run")):
        kw = {"json": {}} if method == "patch" else {}
        assert getattr(client, method)(f"/api/schedules/{s['id']}{path}", **kw).status_code == 404


def test_due_schedule_started_by_tick(client):
    s = client.post("/api/schedules", json={**SCHED, "run_now": False}).json()
    tick(client)
    runs = client.get(f"/api/schedules/{s['id']}").json()["runs"]
    assert len(runs) == 1
    scan = wait_status(client, runs[0]["scan_id"])
    assert scan["options"]["schedule_id"] == s["id"]
