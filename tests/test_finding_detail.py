"""Detailansicht der Findings: Datenmodell (Evidenz, Empfehlung, Referenzen), Migration, Katalog, API."""
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from app import main
from app.config import settings as app_settings
from app.core import remediation
from app.core.models import Entity, Finding
from app.core.module import Module
from app.core.store import Store
from app.modules.email_security import EmailSecurity
from tests.conftest import findings_by_title


# --------------------------------------------------------------------------- Store
def test_finding_roundtrip_with_details(store):
    store.create_scan("s", "example.de", "", "Test", {})
    store.add_finding("s", Finding("high", "Kein SPF", "d", "email_security", "domain:example.de", "E-Mail",
                                   kind="spf_missing", evidence={"Abfrage": "TXT example.de", "Liste": [1, 2]},
                                   recommendation="SPF anlegen",
                                   references=[{"title": "RFC", "url": "https://example.org/rfc"}]))
    (f,) = store.get_findings("s")
    assert f["kind"] == "spf_missing"
    assert f["evidence"] == {"Abfrage": "TXT example.de", "Liste": [1, 2]}
    assert f["recommendation"] == "SPF anlegen"
    assert f["references"] == [{"title": "RFC", "url": "https://example.org/rfc"}]
    assert "refs" not in f
    assert store.get_finding("s", f["fid"]) == f
    assert store.get_finding("s", "nope") is None


def test_update_keeps_first_seen(store):
    store.create_scan("s", "example.de", "", "Test", {})
    store.add_finding("s", Finding("low", "T", "a", "m", "domain:example.de", evidence={"v": 1}))
    first = store.get_findings("s")[0]["created"]
    time.sleep(0.01)
    store.add_finding("s", Finding("high", "T", "b", "m", "domain:example.de", evidence={"v": 2}))
    (f,) = store.get_findings("s")
    assert (f["severity"], f["detail"], f["evidence"]) == ("high", "b", {"v": 2})
    assert f["created"] == first


def test_migrates_old_findings_table(tmp_path):
    path = str(tmp_path / "old.db")
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE findings (scan_id TEXT, fid TEXT, severity TEXT, title TEXT, detail TEXT, "
                "module TEXT, entity_id TEXT, category TEXT, PRIMARY KEY (scan_id, fid))")
    con.execute("INSERT INTO findings VALUES ('s','f1','low','Alt','d','m','domain:x.de','Web')")
    con.commit()
    con.close()
    s = Store(path)
    (f,) = s.get_findings("s")
    assert f["title"] == "Alt" and f["evidence"] == {} and f["references"] == [] and f["recommendation"] == ""
    s.add_finding("s", Finding("info", "Neu", "", "m", "domain:x.de", kind="no_caa"))
    assert {x["title"] for x in s.get_findings("s")} == {"Alt", "Neu"}
    s.conn.close()


def test_neighbors_both_directions(store):
    store.create_scan("s", "example.de", "", "Test", {})
    for e in (Entity("domain", "example.de"), Entity("hostname", "www.example.de"), Entity("ip", "1.2.3.4", in_scope=False)):
        store.upsert_entity("s", e)
    store.add_relation("s", "domain:example.de", "hostname:www.example.de", "subdomain", "x")
    store.add_relation("s", "hostname:www.example.de", "ip:1.2.3.4", "resolves_to", "x")
    n = {r["id"]: r for r in store.get_neighbors("s", "hostname:www.example.de")}
    assert n["domain:example.de"]["direction"] == "in" and n["domain:example.de"]["label"] == "subdomain"
    assert n["ip:1.2.3.4"]["direction"] == "out" and n["ip:1.2.3.4"]["in_scope"] is False
    assert store.get_entity("s", "ip:1.2.3.4")["value"] == "1.2.3.4"
    assert store.get_entity("s", "ip:9.9.9.9") is None


# --------------------------------------------------------------------------- Katalog / Engine
def test_catalog_entries_are_complete():
    for kind, entry in remediation.CATALOG.items():
        assert entry["recommendation"], kind
        for r in entry["references"]:
            assert r["title"] and r["url"].startswith("https://"), (kind, r)


def test_all_module_kinds_in_catalog():
    import pathlib
    import re
    kinds = set()
    for p in pathlib.Path("app/modules").glob("*.py"):
        kinds |= set(re.findall(r'kind="(\w+)"', p.read_text()))
    assert kinds and kinds <= set(remediation.CATALOG)


async def test_ctx_finding_fills_catalog_and_drops_empty_evidence(store, module_ctx):
    class M(Module):
        name = "m"
    ctx, ent = module_ctx(M())
    ctx.finding("low", "Kein CAA-Record", "x", kind="no_caa",
                evidence={"Abfrage": "CAA example.de", "leer": "", "nichts": None, "null": 0, "liste": []},
                references=[{"title": "Eigen", "url": "https://example.org/a"},
                            {"title": "Doppelt", "url": remediation.RFC_CAA["url"]}])
    f = findings_by_title(store)["Kein CAA-Record"]
    assert f["recommendation"] == remediation.CATALOG["no_caa"]["recommendation"]
    assert [r["url"] for r in f["references"]] == ["https://example.org/a", remediation.RFC_CAA["url"]]
    assert f["evidence"] == {"Abfrage": "CAA example.de", "null": 0}
    ctx.finding("low", "Eigene Empfehlung", kind="no_caa", recommendation="anders")
    assert findings_by_title(store)["Eigene Empfehlung"]["recommendation"] == "anders"


async def test_email_security_evidence(fake_dns, store, module_ctx):
    fake_dns.txt("example.de", "v=spf1 a mx +all")
    fake_dns.txt("_dmarc.example.de", "v=DMARC1; p=none")
    ctx, ent = module_ctx(EmailSecurity())
    await EmailSecurity().run(ent, ctx)
    f = findings_by_title(store)
    spf = f["SPF erlaubt alle Absender (+all)"]
    assert spf["kind"] == "spf_all" and spf["evidence"]["SPF-Record"] == "v=spf1 a mx +all"
    assert spf["recommendation"] and any("7208" in r["url"] for r in spf["references"])
    assert f["DMARC nur im Monitoring (p=none)"]["evidence"]["DMARC-Record"] == "v=DMARC1; p=none"


# --------------------------------------------------------------------------- API
class FakeDetail(Module):
    name, title, category, consumes = "fake_detail", "Fake Detail", "Test", ("domain",)
    description = "Testmodul"

    async def run(self, ent, ctx):
        h = ctx.emit("hostname", "www." + ent.value, rel="subdomain")
        ctx.finding("high", "Exponiertes Portal", "Login offen", entity=h, category="Exposure",
                    kind="exposed_portal", evidence={"URL": "https://www.example.de/owa", "CVEs": ["CVE-2024-1234"]})
        ctx.finding("low", "Server-Version sichtbar", "nginx/1.2", entity=h, category="Web", kind="server_banner")


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(app_settings, "auth_mode", "none")
    monkeypatch.setattr(app_settings, "db_path", str(tmp_path / "api.db"))
    with TestClient(main.app) as c:
        fakes = {"fake_detail": FakeDetail()}
        main.app.state.modules = fakes
        main.app.state.engine.modules = fakes
        yield c


def run_scan(client):
    r = client.post("/api/scans", json={"target": "example.de", "purpose": "Detailtest", "authorized": True,
                                        "modules": ["fake_detail"]})
    sid = r.json()["id"]
    deadline = time.time() + 5
    while client.get(f"/api/scans/{sid}").json()["status"] not in ("done", "error"):
        assert time.time() < deadline
        time.sleep(0.02)
    return sid


def test_finding_detail_endpoint(client):
    sid = run_scan(client)
    fs = {f["title"]: f for f in client.get(f"/api/scans/{sid}/findings").json()}
    portal = fs["Exponiertes Portal"]
    assert portal["evidence"]["CVEs"] == ["CVE-2024-1234"] and portal["references"]
    d = client.get(f"/api/scans/{sid}/findings/{portal['fid']}").json()
    assert d["entity"]["value"] == "www.example.de"
    assert d["module_info"] == {"name": "fake_detail", "title": "Fake Detail", "description": "Testmodul",
                                "notes": "", "active": False}
    assert [o["title"] for o in d["same_entity"]] == ["Server-Version sichtbar"]
    assert {r["id"] for r in d["related"]} == {"domain:example.de"}
    assert d["history"] == []
    assert d["recommendation"] == remediation.CATALOG["exposed_portal"]["recommendation"]

    # Zweiter Lauf: Verlauf zeigt den ersten Scan, in dem das Finding schon vorhanden war
    sid2 = run_scan(client)
    d2 = client.get(f"/api/scans/{sid2}/findings/{portal['fid']}").json()
    assert d2["history"][0]["scan_id"] == sid and d2["history"][0]["present"] is True

    assert client.get(f"/api/scans/{sid}/findings/nope").status_code == 404
    assert client.get(f"/api/scans/unknown/findings/{portal['fid']}").status_code == 404


def test_csv_export_has_recommendation(client):
    sid = run_scan(client)
    csv = client.get(f"/api/scans/{sid}/export.csv").content.decode("utf-8-sig")
    header = csv.splitlines()[0].split(";")
    assert header[-4:] == ["empfehlung", "evidenz", "referenzen", "erkannt"]
    assert "CVE-2024-1234" in csv and "MFA erzwingen" in csv


# --------------------------------------------------------------------------- Evidenz weiterer Module
async def test_web_header_evidence(web, store, module_ctx, monkeypatch):
    import app.modules.web as webmod

    async def ok(host):
        return True
    monkeypatch.setattr(webmod, "_host_resolves", ok)
    web.add("https://app.example.de/", text="<title>App</title>",
            headers={"content-type": "text/html", "server": "Apache/2.4.41"})
    ctx, ent = module_ctx(webmod.WebFingerprint(), "hostname", "app.example.de")
    await webmod.WebFingerprint().run(ent, ctx)
    f = findings_by_title(store)
    hsts = f["HSTS fehlt (app.example.de)"]
    assert hsts["evidence"]["Fehlender Header"] == "strict-transport-security"
    assert hsts["evidence"]["Antwort-Header"] == {"server": "Apache/2.4.41"}
    assert "Strict-Transport-Security" in hsts["recommendation"]
    assert any("developer.mozilla.org" in r["url"] for r in hsts["references"])
    assert f["Server-Version sichtbar (app.example.de)"]["evidence"]["Header"] == "Server: Apache/2.4.41"


async def test_tls_evidence_self_signed(store, module_ctx, monkeypatch):
    import asyncio
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    import app.modules.web as webmod

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "intern.local")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(0xABC).not_valid_before(now - dt.timedelta(days=400))
            .not_valid_after(now - dt.timedelta(days=3)).sign(key, hashes.SHA256()))
    der = cert.public_bytes(serialization.Encoding.DER)

    class FakeSsl:
        def getpeercert(self, binary_form=False):
            return der

        def version(self):
            return "TLSv1.2"

    class FakeWriter:
        def get_extra_info(self, k):
            return FakeSsl()

        def close(self):
            pass

    async def fake_open(*a, **kw):
        return None, FakeWriter()

    async def ok(host):
        return True
    monkeypatch.setattr(webmod, "_host_resolves", ok)
    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    ctx, ent = module_ctx(webmod.TlsCert(), "hostname", "vpn.example.de")
    await webmod.TlsCert().run(ent, ctx)
    f = findings_by_title(store)
    expired = f["Zertifikat abgelaufen (vpn.example.de)"]
    assert expired["kind"] == "cert_expired"
    assert expired["evidence"]["Subject"] == "intern.local" and expired["evidence"]["Seriennummer"] == "abc"
    assert expired["evidence"]["Verbindung"] == "vpn.example.de:443 (TLSv1.2)"
    assert f["Selbstsigniertes Zertifikat (vpn.example.de)"]["kind"] == "cert_selfsigned"


async def test_wayback_evidence(web, store, module_ctx):
    from app.modules.archive import Wayback
    web.add("https://web.archive.org/cdx/search/cdx", json=[
        ["original"], ["https://www.example.de/backup.sql"], ["https://www.example.de/doc.pdf"]])
    ctx, ent = module_ctx(Wayback())
    await Wayback().run(ent, ctx)
    f = findings_by_title(store)
    assert f["1 archivierte URLs mit sensiblen Dateiendungen"]["evidence"]["Sensible URLs"] == [
        "https://www.example.de/backup.sql"]
    assert f["1 archivierte Dokumente"]["kind"] == "archive_docs"


async def test_github_evidence_without_code(web, store, module_ctx, settings):
    from app.modules.leaks import GitHubCode
    settings.github_token = "t"
    web.add("https://api.github.com/search/code", json={"items": [{
        "path": "deploy/.env", "html_url": "https://github.com/acme/app/blob/main/deploy/.env",
        "repository": {"full_name": "acme/app", "owner": {"login": "acme"}},
        "text_matches": [{"fragment": "DB_PASSWORD=geheim db.example.de"}]}]})
    ctx, ent = module_ctx(GitHubCode())
    await GitHubCode().run(ent, ctx)
    f = findings_by_title(store)["Domain in sensibler Datei auf GitHub: acme/app/deploy/.env"]
    assert f["evidence"]["Datei"] == "deploy/.env" and f["evidence"]["Treffer-Muster"] == ".env"
    assert "geheim" not in str(f["evidence"])
