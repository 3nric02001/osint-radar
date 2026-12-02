"""Engine: Queue, Scope, Tiefen- und Entitätslimit, Fehlerbehandlung, finalize."""
import asyncio

import pytest

from app.core.module import Module
from tests.conftest import entity_values, make_run, make_settings


class Recorder(Module):
    """Testmodul: Aktion je Eingabe aus einer Tabelle, merkt sich alle Aufrufe."""
    category = "Test"

    def __init__(self, name, consumes, actions=None, finalize_fn=None):
        self.name, self.title, self.consumes = name, name, tuple(consumes)
        self.actions = actions or {}
        self.seen: list[str] = []
        self.finalize_fn = finalize_fn
        self.finalized = 0

    async def run(self, ent, ctx):
        self.seen.append(ent.id)
        action = self.actions.get(ent.value)
        if action:
            res = action(ent, ctx)
            if asyncio.iscoroutine(res):
                await res

    async def finalize(self, ctx):
        self.finalized += 1
        if self.finalize_fn:
            self.finalize_fn(ctx)


def mods(*ms):
    return {m.name: m for m in ms}


async def test_seed_org_and_fanout(store, settings):
    sub = Recorder("sub", ["domain"], {
        "example.de": lambda e, c: [c.emit("hostname", h) for h in ("www.example.de", "mail.example.de")]})
    res = Recorder("res", ["hostname"], {
        "www.example.de": lambda e, c: c.emit("ip", "93.184.216.34", rel="resolves_to")})
    ipmod = Recorder("ipmod", ["ip"])
    run = make_run(store, settings, org="Beispiel GmbH", modules=mods(sub, res, ipmod))
    await run.run()

    assert store.get_scan("scan1")["status"] == "done"
    assert sub.seen == ["domain:example.de"]
    assert sorted(res.seen) == ["hostname:mail.example.de", "hostname:www.example.de"]
    assert ipmod.seen == ["ip:93.184.216.34"]
    assert entity_values(store, "organization") == {"Beispiel GmbH"}
    rels = {(r["src"], r["dst"], r["label"]) for r in store.get_relations("scan1")}
    assert ("domain:example.de", "organization:Beispiel GmbH", "betreibt") in rels
    assert ("hostname:www.example.de", "ip:93.184.216.34", "resolves_to") in rels
    assert all(m.finalized == 1 for m in (sub, res, ipmod))


async def test_root_hostname_is_folded_into_domain(store, settings):
    sub = Recorder("sub", ["domain"], {"example.de": lambda e, c: c.emit("hostname", "EXAMPLE.de.")})
    run = make_run(store, settings, modules=mods(sub))
    await run.run()
    assert entity_values(store, "hostname") == set()
    assert sub.seen == ["domain:example.de"]   # nicht doppelt verarbeitet


async def test_out_of_scope_is_stored_but_not_expanded(store, settings):
    sub = Recorder("sub", ["domain"], {"example.de": lambda e, c: c.emit("hostname", "cdn.fremd.com")})
    hostmod = Recorder("hostmod", ["hostname"])
    run = make_run(store, settings, modules=mods(sub, hostmod))
    await run.run()
    (e,) = store.get_entities("scan1", "hostname")
    assert e["value"] == "cdn.fremd.com" and e["in_scope"] is False
    assert hostmod.seen == []


async def test_ip_inherits_scope_from_parent(store, settings):
    def emit(e, c):
        foreign = c.emit("hostname", "shared.hoster.com")
        c.emit("ip", "185.199.108.10", parent=foreign)       # über fremden Host → out of scope
        c.emit("ip", "10.0.0.5")                           # privat → nie im Scope
    sub = Recorder("sub", ["domain"], {"example.de": emit})
    ipmod = Recorder("ipmod", ["ip"])
    run = make_run(store, settings, modules=mods(sub, ipmod))
    await run.run()
    assert ipmod.seen == []
    scope = {e["value"]: e["in_scope"] for e in store.get_entities("scan1", "ip")}
    assert scope == {"185.199.108.10": False, "10.0.0.5": False}


async def test_entity_promoted_into_scope_gets_expanded(store, settings):
    """Bugfix: IP zuerst über fremden Host gesehen, später über eigene Subdomain → muss trotzdem
    an die IP-Module gehen."""
    def first(e, c):
        foreign = c.emit("hostname", "shared.hoster.com")
        c.emit("ip", "185.199.108.10", parent=foreign)
        c.emit("hostname", "www.example.de")
    sub = Recorder("sub", ["domain"], {"example.de": first})
    res = Recorder("res", ["hostname"], {"www.example.de": lambda e, c: c.emit("ip", "185.199.108.10")})
    ipmod = Recorder("ipmod", ["ip"])
    run = make_run(store, settings, modules=mods(sub, res, ipmod))
    await run.run()
    assert ipmod.seen == ["ip:185.199.108.10"]
    (ip,) = store.get_entities("scan1", "ip")
    assert ip["in_scope"] is True


async def test_max_depth(store, settings):
    # Kette: domain(0) → a(1) → b(2) → c(3) → d(4)
    chain = {"example.de": "a", "a.example.de": "b", "b.example.de": "c", "c.example.de": "d"}

    def step(e, c):
        c.emit("hostname", f"{chain[e.value]}.example.de")
    actions = {k: step for k in chain}
    m = Recorder("chain", ["domain", "hostname"], actions)
    run = make_run(store, settings, modules=mods(m), max_depth=2)
    await run.run()
    assert m.seen == ["domain:example.de", "hostname:a.example.de", "hostname:b.example.de"]
    # c (Tiefe 3) wird gespeichert, aber nicht mehr verarbeitet
    assert "c.example.de" in entity_values(store, "hostname")
    depth = {e["value"]: e["depth"] for e in store.get_entities("scan1", "hostname")}
    assert depth == {"a.example.de": 1, "b.example.de": 2, "c.example.de": 3}


async def test_entity_limit(store):
    settings = make_settings(max_entities=3)

    def many(e, c):
        for i in range(10):
            c.emit("hostname", f"h{i}.example.de")
    sub = Recorder("sub", ["domain"], {"example.de": many})
    hostmod = Recorder("hostmod", ["hostname"])
    run = make_run(store, settings, modules=mods(sub, hostmod))
    await run.run()
    # Root + 2 Hosts = 3 Entitäten dürfen expandiert werden
    assert len(hostmod.seen) == 2
    warns = [l for l in store.get_logs("scan1") if "Entitätslimit" in l["msg"]]
    assert len(warns) == 1 and warns[0]["level"] == "warn"


async def test_each_module_entity_pair_runs_once(store, settings):
    def twice(e, c):
        c.emit("hostname", "www.example.de", {"a": 1})
        c.emit("hostname", "www.example.de", {"b": 2})
    sub = Recorder("sub", ["domain"], {"example.de": twice})
    sub2 = Recorder("sub2", ["domain"], {"example.de": lambda e, c: c.emit("hostname", "www.example.de")})
    hostmod = Recorder("hostmod", ["hostname"])
    run = make_run(store, settings, modules=mods(sub, sub2, hostmod))
    await run.run()
    assert hostmod.seen == ["hostname:www.example.de"]
    (h,) = store.get_entities("scan1", "hostname")
    assert h["data"] == {"a": 1, "b": 2}


async def test_module_error_and_timeout_are_logged(store, settings):
    def boom(e, c):
        raise ValueError("kaputt")

    async def hang(e, c):
        await asyncio.sleep(10)
    bad = Recorder("bad", ["domain"], {"example.de": boom})
    slow = Recorder("slow", ["domain"], {"example.de": hang})
    slow.timeout = 0.05
    ok = Recorder("ok", ["domain"])
    run = make_run(store, settings, modules=mods(bad, slow, ok))
    await run.run()
    assert store.get_scan("scan1")["status"] == "done"
    logs = {(l["module"], l["level"]): l["msg"] for l in store.get_logs("scan1")}
    assert "ValueError: kaputt" in logs[("bad", "error")]
    assert "Timeout" in logs[("slow", "warn")]
    assert ok.seen == ["domain:example.de"]


async def test_finalize_can_emit_and_report(store, settings):
    def fin(ctx):
        ctx.finding("info", "Abschluss", "x")
        ctx.update(ctx.entity("domain", ctx.root), {"summary": True})
    m = Recorder("corr", [], finalize_fn=fin)
    run = make_run(store, settings, modules=mods(m))
    await run.run()
    (f,) = store.get_findings("scan1")
    assert f["entity_id"] == "domain:example.de" and f["module"] == "corr"
    assert store.get_entities("scan1", "domain")[0]["data"]["summary"] is True


async def test_finalize_error_does_not_fail_scan(store, settings):
    def fin(ctx):
        raise RuntimeError("x")
    run = make_run(store, settings, modules=mods(Recorder("corr", [], finalize_fn=fin)))
    await run.run()
    assert store.get_scan("scan1")["status"] == "done"
    assert any(l["level"] == "error" and l["module"] == "corr" for l in store.get_logs("scan1"))


async def test_cancel_sets_status(store, settings):
    started = asyncio.Event()

    async def hang(e, c):
        started.set()
        await asyncio.sleep(10)
    m = Recorder("slow", ["domain"], {"example.de": hang})
    run = make_run(store, settings, modules=mods(m))
    task = asyncio.create_task(run.run())
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert store.get_scan("scan1")["status"] == "cancelled"


async def test_internal_error_sets_error_status(store, settings, monkeypatch):
    """Bugfix: Ein Fehler außerhalb der Module (z. B. DB voll) ließ den Scan für immer auf 'running'."""
    run = make_run(store, settings, modules=mods(Recorder("sub", ["domain"])))

    def broken(*a, **kw):
        raise OSError("database or disk is full")
    monkeypatch.setattr(store, "upsert_entity", broken)
    await run.run()
    assert store.get_scan("scan1")["status"] == "error"
    assert any("disk is full" in l["msg"] for l in store.get_logs("scan1"))
