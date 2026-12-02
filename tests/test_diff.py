"""Vergleich zweier Scans (app/core/diff.py)."""
from app.core.diff import compute_diff, diff_text, has_changes, previous_scan
from app.core.models import Entity, Finding


def _scan(store, sid, created, hosts=(), ips=(), services=(), findings=(), persons=0, status="done",
          modules=("a",), target="example.de"):
    store.create_scan(sid, target, "", "Test", {"modules": list(modules), "max_depth": 4})
    store._x("UPDATE scans SET created=? WHERE id=?", (created, sid))
    store.set_status(sid, status)
    store.upsert_entity(sid, Entity("domain", target, {"root": True}))
    for h in hosts:
        store.upsert_entity(sid, Entity("hostname", h))
    store.upsert_entity(sid, Entity("hostname", "fremd.example.com", in_scope=False))
    for ip in ips:
        store.upsert_entity(sid, Entity("ip", ip))
    for s in services:
        store.upsert_entity(sid, Entity("service", s))
    for i in range(persons):
        store.upsert_entity(sid, Entity("person", f"P-{i}", {"role_category": "Finanzen"}))
    for sev, title, ent in findings:
        store.add_finding(sid, Finding(sev, title, "", "mod", ent, "Kat"))


def test_diff_assets_findings_score(store):
    _scan(store, "old", 100, hosts=["www.example.de", "vpn.example.de"], ips=["1.1.1.1"],
          services=["1.1.1.1:443"], persons=2,
          findings=[("high", "Kein DMARC", "domain:example.de"), ("low", "Header fehlt", "hostname:www.example.de"),
                    ("medium", "Alt", "hostname:vpn.example.de")])
    _scan(store, "new", 200, hosts=["www.example.de", "dev.example.de"], ips=["1.1.1.1", "2.2.2.2"],
          services=["1.1.1.1:443", "2.2.2.2:3389"], persons=3,
          findings=[("high", "Kein DMARC", "domain:example.de"), ("medium", "Header fehlt", "hostname:www.example.de"),
                    ("critical", "RDP offen", "ip:2.2.2.2")])
    d = compute_diff(store, "new", "old")
    assert d["first_run"] is False and d["base_scan_id"] == "old"
    h = d["assets"]["hostname"]
    assert h["added"] == ["dev.example.de"] and h["removed"] == ["vpn.example.de"] and h["total"] == 2
    assert d["assets"]["ip"]["added"] == ["2.2.2.2"]
    assert d["assets"]["service"]["added"] == ["2.2.2.2:3389"]
    assert [f["title"] for f in d["findings"]["new"]] == ["RDP offen"]
    assert [f["title"] for f in d["findings"]["resolved"]] == ["Alt"]
    ch = d["findings"]["severity_changed"]
    assert len(ch) == 1 and ch[0]["old_severity"] == "low" and ch[0]["severity"] == "medium"
    assert d["people"] == {"total": 3, "delta": 1}
    assert d["score_delta"] == d["score"] - d["base_score"] and d["score_delta"] > 0
    s = d["stats"]
    assert (s["new_hosts"], s["removed_hosts"], s["new_findings"], s["resolved_findings"], s["new_findings_high"]) \
        == (1, 1, 1, 1, 1)
    assert has_changes(d)
    text = diff_text(d)
    assert "1 neue Hosts" in text and "1 kritisch/hoch" in text and "Score" in text
    assert d["warnings"] == []


def test_diff_out_of_scope_and_no_changes(store):
    _scan(store, "a", 100, hosts=["www.example.de"], findings=[("low", "X", "domain:example.de")])
    _scan(store, "b", 200, hosts=["www.example.de"], findings=[("low", "X", "domain:example.de")])
    d = compute_diff(store, "b", "a")
    assert "fremd.example.com" not in d["assets"]["hostname"]["added"]
    assert not has_changes(d)
    assert "keine Änderungen" in diff_text(d)


def test_first_run(store):
    _scan(store, "a", 100, hosts=["www.example.de"])
    d = compute_diff(store, "a", None)
    assert d["first_run"] and d["base_score"] is None and d["score_delta"] is None
    assert d["people"]["delta"] is None
    assert not has_changes(d)
    assert "Erstlauf" in diff_text(d)


def test_warnings_on_different_modules_and_incomplete(store):
    _scan(store, "a", 100, modules=("a", "b"), status="cancelled")
    _scan(store, "b", 200, modules=("a",))
    w = compute_diff(store, "b", "a")["warnings"]
    assert any("Modulauswahl" in x for x in w) and any("nicht vollständig" in x for x in w)


def test_previous_scan_picks_latest_done_same_target(store):
    _scan(store, "a", 100)
    _scan(store, "b", 200)
    _scan(store, "c", 250, status="error")
    _scan(store, "x", 280, target="other.de")
    _scan(store, "d", 300)
    _scan(store, "e", 400)
    assert previous_scan(store, store.get_scan("d"))["id"] == "b"
    assert previous_scan(store, store.get_scan("a")) is None
