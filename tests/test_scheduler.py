"""Scheduler: Fälligkeit, ein Lauf pro Zeitplan, Diff-Auswertung, Webhook, Aufbewahrung."""
import asyncio
import json
import time

import pytest

from app.core.engine import Engine
from app.core.launch import ScanRejected
from app.core.module import Module
from app.core.scheduler import Scheduler, build_payload

from .conftest import make_settings

HOUR = 3600


class Hosts(Module):
    """Liefert pro Lauf die Hosts/Findings aus `plan` (Liste, wird abgearbeitet)."""
    name, title, category, consumes = "hosts", "Hosts", "Test", ("domain",)

    def __init__(self):
        self.plan = []
        self.block = None

    async def run(self, ent, ctx):
        if self.block:
            await self.block.wait()
        hosts, findings = self.plan.pop(0) if self.plan else ([], [])
        for h in hosts:
            ctx.emit("hostname", f"{h}.{ent.value}")
        for sev, title in findings:
            ctx.finding(sev, title, category="Test")


class Clock:
    def __init__(self):
        self.t = time.time()   # Scans bekommen echte Zeitstempel, die Uhr startet daher „jetzt“

    def __call__(self):
        return self.t


@pytest.fixture
def env(store, http, web):
    settings = make_settings(notify_webhook_url="")
    mod = Hosts()
    engine = Engine(store, http, settings, {"hosts": mod})
    clock = Clock()
    sch = Scheduler(store, engine, settings, http, clock=clock)
    return sch, mod, clock, web


async def drain(sch):
    """Laufende Scans + Webhooks abwarten, dann auswerten."""
    while sch.engine.running:
        await asyncio.gather(*list(sch.engine.running.values()), return_exceptions=True)
    await sch.tick()
    if sch.notify_tasks:
        await asyncio.gather(*list(sch.notify_tasks))


def new_schedule(sch, clock, **kw):
    data = dict(target="example.de", purpose="Wöchentliche Exposure-Analyse", max_depth=2,
                interval_hours=24, modules=[], notify_on="changes", webhook_url="", org="")
    data.update(kw)
    return sch.schedules.create(data, clock(), first_run=clock())


async def test_due_schedule_runs_and_diff_is_recorded(env):
    sch, mod, clock, web = env
    mod.plan = [(["www"], [("high", "Kein DMARC")]), (["www", "dev"], [("critical", "RDP offen")])]
    s = new_schedule(sch, clock)

    await sch.tick()                                   # fällig → erster Lauf
    first = sch.schedules.get(s["id"])
    assert first["last_scan_id"] and first["next_run"] == clock() + 24 * HOUR
    await drain(sch)
    runs = sch.schedules.runs(s["id"])
    assert runs[0]["processed"] and runs[0]["base_scan_id"] is None and runs[0]["notified"] == "kein Webhook"
    assert runs[0]["status"] == "done"

    await sch.tick()                                   # nicht fällig → nichts passiert
    assert len(sch.schedules.runs(s["id"])) == 1

    clock.t += 24 * HOUR
    await sch.tick()
    await drain(sch)
    runs = sch.schedules.runs(s["id"])
    assert len(runs) == 2
    latest = runs[0]
    assert latest["base_scan_id"] == runs[1]["scan_id"]
    st = latest["stats"]
    assert (st["new_hosts"], st["new_findings"], st["resolved_findings"], st["new_findings_high"]) == (1, 1, 1, 1)
    scan = sch.store.get_scan(latest["scan_id"])
    assert scan["options"]["schedule_id"] == s["id"] and scan["purpose"] == "Wöchentliche Exposure-Analyse"


async def test_missed_runs_are_not_replayed(env):
    sch, mod, clock, _ = env
    s = new_schedule(sch, clock, interval_hours=1)
    clock.t += 10.5 * HOUR                              # App war offline
    await sch.tick()
    await drain(sch)
    assert len(sch.schedules.runs(s["id"])) == 1
    nxt = sch.schedules.get(s["id"])["next_run"]
    assert clock() < nxt <= clock() + HOUR


async def test_only_one_run_per_schedule_and_disabled(env):
    sch, mod, clock, _ = env
    mod.block = asyncio.Event()
    s = new_schedule(sch, clock, interval_hours=1)
    off = new_schedule(sch, clock, enabled=False)
    await sch.tick()
    with pytest.raises(ScanRejected, match="läuft bereits"):
        sch.run_now(s["id"])
    clock.t += 2 * HOUR
    await sch.tick()                                   # fällig, aber vorheriger Lauf läuft noch
    assert len(sch.schedules.runs(s["id"])) == 1
    assert sch.schedules.runs(off["id"]) == []
    mod.block.set()
    await drain(sch)
    assert sch.schedules.runs(s["id"])[0]["processed"]


async def test_webhook_on_changes(env):
    sch, mod, clock, web = env
    got = []

    def hook(req):
        import httpx
        got.append(json.loads(req.content))
        return httpx.Response(200)

    web.add("https://chat.example.net/hooks/abc", handler=hook)
    mod.plan = [(["www"], []), (["www"], []), (["www", "neu"], [("high", "Neues Finding")])]
    s = new_schedule(sch, clock, webhook_url="https://chat.example.net/hooks/abc")
    for _ in range(3):
        await sch.tick()
        await drain(sch)
        clock.t += 24 * HOUR
    # Erstlauf und unveränderter Lauf lösen nichts aus, nur der dritte
    assert len(got) == 1
    p = got[0]
    assert p["event"] == "osint_radar.scan_diff" and p["new_hosts"] == ["neu.example.de"]
    assert p["stats"]["new_findings"] == 1 and "1 neue Hosts" in p["text"] and p["content"] == p["text"]
    notes = [r["notified"] for r in sch.schedules.runs(s["id"])]
    assert notes == ["Webhook gesendet", "keine Benachrichtigung nötig", "keine Benachrichtigung nötig"]
    logs = [l["msg"] for l in sch.store.get_logs(sch.schedules.runs(s["id"])[0]["scan_id"])]
    assert "Webhook: HTTP 200" in logs


async def test_webhook_failure_does_not_break_scheduler(env):
    sch, mod, clock, web = env
    web.add("https://chat.example.net/hooks/x", status=500)
    s = new_schedule(sch, clock, webhook_url="https://chat.example.net/hooks/x", notify_on="always")
    await sch.tick()
    await drain(sch)
    sid = sch.schedules.runs(s["id"])[0]["scan_id"]
    assert any("HTTP 500" in l["msg"] and l["level"] == "warn" for l in sch.store.get_logs(sid))


@pytest.mark.parametrize("mode,first,changed,expect", [
    ("never", False, True, False), ("always", True, False, True), ("changes", True, True, False),
    ("changes", False, True, True), ("changes", False, False, False), ("new_findings", False, True, True),
])
def test_should_notify(mode, first, changed, expect):
    sch = Scheduler.__new__(Scheduler)
    stats = {"new_findings": 1 if changed else 0, "resolved_findings": 0, "severity_changed": 0, "score_delta": 0}
    diff = {"first_run": first, "stats": stats, "assets": {}}
    assert sch.should_notify({"notify_on": mode}, diff) is expect


def test_payload_hides_person_entities():
    diff = {"target": "example.de", "first_run": False, "scan_id": "s", "base_scan_id": "b", "warnings": [],
            "base_score": 1, "severity": {},
            "stats": {"new_hosts": 0, "removed_hosts": 0, "new_services": 0, "removed_services": 0, "new_vulns": 0,
                      "new_findings": 1, "resolved_findings": 0, "new_findings_high": 0, "score": 1},
            "assets": {"hostname": {"added": [], "removed": []}, "service": {"added": []}},
            "findings": {"new": [{"severity": "low", "title": "T", "category": "K",
                                  "entity_id": "person:Max Mustermann"}], "resolved": []}}
    p = build_payload({"id": "x", "name": "n", "target": "example.de", "interval_hours": 24}, diff)
    assert p["new_findings"][0]["entity"] == "person:…"
    assert "Mustermann" not in json.dumps(p)


async def test_interrupted_and_failed_runs(env):
    sch, mod, clock, _ = env
    s = new_schedule(sch, clock)
    await sch.tick()
    await drain(sch)
    # Lauf, dessen Scan nach Neustart nicht mehr in der Engine ist
    sch.store.create_scan("ghost", "example.de", "", "Test", {"modules": ["hosts"], "max_depth": 2})
    sch.store.set_status("ghost", "running")
    sch.schedules.add_run(s["id"], "ghost", clock())
    await sch.tick()
    run = next(r for r in sch.schedules.runs(s["id"]) if r["scan_id"] == "ghost")
    assert run["processed"] and run["status"] == "error" and "kein Vergleich" in run["notified"]


async def test_retention_purge_and_orphans(env):
    sch, mod, clock, _ = env
    s = new_schedule(sch, clock)
    await sch.tick()
    await drain(sch)
    clock.t += 31 * 24 * HOUR
    sch.schedules.update(s["id"], enabled=False)
    await sch.tick()                                   # purge (älter als 30 Tage) + Waisen entfernen
    assert sch.store.list_scans() == []
    assert sch.schedules.runs(s["id"]) == []
    assert sch.schedules.get(s["id"]) is not None     # Zeitplan selbst bleibt


async def test_launch_error_is_recorded(env):
    sch, mod, clock, _ = env
    s = new_schedule(sch, clock, modules=["gibtsnicht"])
    await sch.tick()
    got = sch.schedules.get(s["id"])
    assert "Keine verfügbaren Module" in got["last_error"] and got["next_run"] > clock()
    with pytest.raises(ScanRejected):
        sch.run_now(s["id"])


def test_mark_interrupted(store):
    store.create_scan("r", "example.de", "", "Test", {})
    store.set_status("r", "running")
    store.create_scan("d", "example.de", "", "Test", {})
    store.set_status("d", "done")
    assert store.mark_interrupted() == 1
    assert store.get_scan("r")["status"] == "error" and store.get_scan("d")["status"] == "done"
    assert "Neustart" in store.get_logs("r")[-1]["msg"]
