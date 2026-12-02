from app.core.models import Entity, Finding
from app.core.report import build_summary


def _seed(store):
    store.create_scan("s", "example.de", "", "Test", {})
    store.upsert_entity("s", Entity("domain", "example.de", {
        "root": True, "email_security": {"spf": None}, "mail_provider": "Microsoft 365", "saas": ["Slack"]}))
    return store


def test_empty_scan_scores_zero(store):
    _seed(store)
    s = build_summary(store, "s")
    assert s["score"] == 0
    assert s["severity"] == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert s["mail_provider"] == "Microsoft 365" and s["saas"] == ["Slack"]
    assert s["people"]["total"] == 0 and s["people"]["names_stored"] is False


def test_score_components(store):
    _seed(store)
    # Findings: 1 critical (15) + 1 high (8) + 2 medium (6) + 1 low (1) = 30
    for i, sev in enumerate(["critical", "high", "medium", "medium", "low", "info"]):
        store.add_finding("s", Finding(sev, f"f{i}", "", "m", "domain:example.de"))
    # Riskante Ports: 3389 + 445 auf IP A, 3389 auf IP B = 3 × 4 = 12; out-of-scope zählt nicht
    store.upsert_entity("s", Entity("ip", "1.1.1.1", {"ports": [443, 3389, 445], "vulns": ["CVE-1"]}))
    store.upsert_entity("s", Entity("ip", "1.1.1.2", {"ports": [3389], "vulns": ["CVE-1", "CVE-2"]}))
    store.upsert_entity("s", Entity("ip", "9.9.9.9", {"ports": [23], "vulns": ["CVE-X"]}, in_scope=False))
    # Personen: 3 High-Value (3) + 1 Sonstige
    for i, role in enumerate(["Geschäftsführung", "Finanzen", "IT-Sicherheit", "Vertrieb/Marketing"]):
        store.upsert_entity("s", Entity("person", f"P-{i}", {"role_category": role, "platform": "LinkedIn"}))
    # Geleakte E-Mails: 2 × 2 = 4
    for i in range(2):
        store.upsert_entity("s", Entity("email", f"u{i}@example.de", {"breaches": ["X"]}))
    store.upsert_entity("s", Entity("email", "ok@example.de", {}))

    s = build_summary(store, "s")
    assert s["score"] == 30 + 12 + 3 + 4
    assert s["risky_ports"] == [445, 3389]
    assert s["vulns"] == ["CVE-1", "CVE-2"] and s["vuln_count"] == 2
    assert s["people"]["high_value_targets"] == 3
    assert s["emails"] == {"total": 3, "leaked": 2}
    assert s["top_findings"][0]["severity"] == "critical"
    assert s["top_findings"][-1]["severity"] == "info"


def test_score_caps(store):
    _seed(store)
    for i in range(20):
        store.add_finding("s", Finding("critical", f"f{i}", "", "m", "domain:example.de"))
        store.upsert_entity("s", Entity("ip", f"1.1.1.{i}", {"ports": [3389]}))
        store.upsert_entity("s", Entity("person", f"P-{i}", {"role_category": "Finanzen"}))
        store.upsert_entity("s", Entity("email", f"u{i}@example.de", {"breaches": ["X"]}))
    s = build_summary(store, "s")
    assert s["score"] == 60 + 15 + 15 + 10 == 100


def test_names_stored_flag(store):
    _seed(store)
    store.upsert_entity("s", Entity("person", "Max Mustermann", {"role_category": "Finanzen"}))
    assert build_summary(store, "s")["people"]["names_stored"] is True
