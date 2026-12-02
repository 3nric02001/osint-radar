import time

from app.core.models import Entity, Finding
from app.core.store import Store, _merge


def test_merge_lists_dedup_and_nested_dicts():
    old = {"ports": [80, 443], "dns": {"A": ["1.1.1.1"]}, "x": 1}
    new = {"ports": [443, 8080], "dns": {"MX": ["mx"]}, "x": 2}
    assert _merge(old, new) == {"ports": [80, 443, 8080], "dns": {"A": ["1.1.1.1"], "MX": ["mx"]}, "x": 2}


def test_upsert_new_then_merge(store):
    store.create_scan("s", "example.de", "", "Test", {})
    assert store.upsert_entity("s", Entity("ip", "1.2.3.4", {"ports": [80]}, "a", depth=3, in_scope=False))
    assert not store.upsert_entity("s", Entity("ip", "1.2.3.4", {"ports": [443]}, "b", depth=1, in_scope=True))
    (e,) = store.get_entities("s", "ip")
    assert e["data"]["ports"] == [80, 443]
    assert e["depth"] == 1            # kleinste Tiefe gewinnt
    assert e["in_scope"] is True      # einmal im Scope → bleibt im Scope
    assert e["source"] == "a"         # erste Quelle bleibt


def test_update_entity_data_ignores_unknown(store):
    store.create_scan("s", "example.de", "", "Test", {})
    store.update_entity_data("s", "domain:nope.de", {"x": 1})
    assert store.get_entities("s") == []


def test_findings_dedup_by_module_entity_title(store):
    store.create_scan("s", "example.de", "", "Test", {})
    f = Finding("high", "Kein SPF", "a", "email_security", "domain:example.de")
    store.add_finding("s", f)
    store.add_finding("s", Finding("high", "Kein SPF", "b", "email_security", "domain:example.de"))
    (row,) = store.get_findings("s")
    assert row["detail"] == "b"


def test_status_and_finished(store):
    store.create_scan("s", "example.de", "Firma", "Test", {"modules": ["dns"]})
    scan = store.get_scan("s")
    assert scan["status"] == "queued" and scan["finished"] is None and scan["options"] == {"modules": ["dns"]}
    store.set_status("s", "running")
    assert store.get_scan("s")["finished"] is None
    store.set_status("s", "done")
    assert store.get_scan("s")["finished"] is not None


def test_logs_since_and_truncation(store):
    store.create_scan("s", "example.de", "", "Test", {})
    store.add_log("s", "info", "m", "a")
    store.add_log("s", "info", "m", "x" * 5000)
    logs = store.get_logs("s")
    assert len(logs) == 2 and len(logs[1]["msg"]) == 2000
    assert [l["msg"] for l in store.get_logs("s", since=logs[0]["seq"])] == ["x" * 2000]


def test_delete_and_purge(store):
    for sid in ("alt", "neu"):
        store.create_scan(sid, "example.de", "", "Test", {})
        store.upsert_entity(sid, Entity("domain", "example.de"))
        store.add_relation(sid, "a", "b", "rel", "m")
        store.add_finding(sid, Finding("info", "t", "", "m", "domain:example.de"))
        store.add_log(sid, "info", "m", "x")
    store._x("UPDATE scans SET created=? WHERE id='alt'", (time.time() - 40 * 86400,))
    assert store.purge_older_than(30) == 1
    assert store.get_scan("alt") is None
    for t in ("entities", "relations", "findings", "logs"):
        assert store._q(f"SELECT COUNT(*) n FROM {t} WHERE scan_id='alt'")[0]["n"] == 0
    assert store.get_scan("neu") is not None


def test_store_creates_parent_dir(tmp_path):
    s = Store(str(tmp_path / "sub" / "dir" / "x.db"))
    s.create_scan("s", "example.de", "", "Test", {})
    assert s.list_scans()[0]["id"] == "s"
    s.conn.close()
