import pytest

from app.modules.network_intel import InternetDb, Rdap, RipeStat, cpe_label
from tests.conftest import entity_values, findings_by_title, root_data

IP = "93.184.216.34"


@pytest.mark.parametrize("cpe,label", [
    ("cpe:/a:apache:http_server:2.4.41", "apache http_server 2.4.41"),
    ("cpe:/a:nginx:nginx", "nginx nginx"),                         # Bugfix: vorher kompletter CPE-String
    ("cpe:/o:microsoft:windows", "microsoft windows"),
    ("cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*", "openbsd openssh 8.2p1"),
    ("kein-cpe", "kein-cpe"),
])
def test_cpe_label(cpe, label):
    assert cpe_label(cpe) == label


async def test_internetdb(web, store, module_ctx):
    web.add(f"https://internetdb.shodan.io/{IP}", json={
        "ip": IP, "ports": [22, 443, 3389], "cpes": ["cpe:/a:openbsd:openssh:8.2p1"],
        "hostnames": ["vpn.example.de", "fremd.com"], "tags": ["eol-os", "self-signed"],
        "vulns": [f"CVE-2020-{i:04d}" for i in range(12)],
    })
    ctx, ent = module_ctx(InternetDb(), "ip", IP)
    await InternetDb().run(ent, ctx)

    (ip,) = store.get_entities("scan1", "ip")
    assert ip["data"]["ports"] == [22, 443, 3389]
    assert entity_values(store, "service") == {f"{IP}:22", f"{IP}:443", f"{IP}:3389"}
    assert entity_values(store, "technology") == {"openbsd openssh 8.2p1"}
    assert len(entity_values(store, "vulnerability")) == 12
    hosts = {e["value"]: e["in_scope"] for e in store.get_entities("scan1", "hostname")}
    assert hosts == {"vpn.example.de": True, "fremd.com": False}

    f = findings_by_title(store)
    assert f[f"Kritische Dienste offen auf {IP}"]["severity"] == "high"      # RDP
    assert "3389/RDP" in f[f"Kritische Dienste offen auf {IP}"]["detail"]
    cves = f[f"12 potenzielle CVEs auf {IP}"]
    assert cves["detail"].endswith("…")
    assert f"End-of-Life-Software auf {IP}" in f
    assert f"Selbstsigniertes Zertifikat auf {IP}" in f


async def test_internetdb_medium_ports_only(web, store, module_ctx):
    web.add(f"https://internetdb.shodan.io/{IP}", json={"ports": [21, 3306], "cpes": [], "hostnames": [],
                                                         "tags": [], "vulns": []})
    ctx, ent = module_ctx(InternetDb(), "ip", IP)
    await InternetDb().run(ent, ctx)
    (f,) = store.get_findings("scan1")
    assert f["severity"] == "medium"


async def test_internetdb_unknown_ip_and_ipv6(web, store, module_ctx):
    web.add(f"https://internetdb.shodan.io/{IP}", status=404, json={"detail": "No information available"})
    ctx, ent = module_ctx(InternetDb(), "ip", IP)
    await InternetDb().run(ent, ctx)
    ent6 = ctx.run.emit("ip", "2606:2800:220:1::1", {}, "test", ctx.parent, "test")
    await InternetDb().run(ent6, ctx)   # IPv6: kein Request (MockWeb würde sonst fehlschlagen)
    assert store.get_findings("scan1") == [] and len(web.requests) == 1


async def test_ripestat(web, store, module_ctx):
    web.add("https://stat.ripe.net/data/prefix-overview/data.json", json={"data": {
        "resource": "93.184.216.0/24", "asns": [{"asn": 15133, "holder": "EDGECAST - Edgecast Inc."}]}})
    ctx, ent = module_ctx(RipeStat(), "ip", IP)
    await RipeStat().run(ent, ctx)
    assert entity_values(store, "netblock") == {"93.184.216.0/24"}
    assert entity_values(store, "asn") == {"AS15133"}
    (ip,) = store.get_entities("scan1", "ip")
    assert ip["data"]["holder"] == "EDGECAST - Edgecast Inc."
    rels = {(r["src"], r["dst"]) for r in store.get_relations("scan1")}
    assert ("netblock:93.184.216.0/24", "asn:AS15133") in rels


async def test_rdap(web, store, module_ctx):
    web.add("https://rdap.org/domain/example.de", json={
        "events": [{"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"},
                   {"eventAction": "expiration", "eventDate": "2000-01-01T00:00:00Z"}],
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Registrar AG"]]]}],
        "nameservers": [{"ldhName": "NS1.HOSTER.NET"}],
        "secureDNS": {"delegationSigned": False},
        "status": ["active"],
    })
    ctx, ent = module_ctx(Rdap())
    await Rdap().run(ent, ctx)
    info = root_data(store)["rdap"]
    assert info["registrar"] == "Registrar AG" and info["nameservers"] == ["ns1.hoster.net"]
    f = findings_by_title(store)
    assert "DNSSEC nicht aktiviert" in f
    expired = [t for t in f if t.startswith("Domain läuft in")]
    assert expired and f[expired[0]]["severity"] == "high"


async def test_internetdb_shared_hosting_downgrades(web, store, module_ctx):
    """Echter Lauf: Shared-Hosting-IP des Providers lieferte 'high'-CVEs, die den Hoster betreffen."""
    web.add(f"https://internetdb.shodan.io/{IP}", json={
        "ports": [80, 443], "cpes": [], "hostnames": ["pi-hole.example.de", "kunde-a.de", "www.kunde-b.de"],
        "tags": ["eol-product"], "vulns": ["CVE-2013-0942"]})
    ctx, ent = module_ctx(InternetDb(), "ip", IP)
    await InternetDb().run(ent, ctx)
    f = findings_by_title(store)
    cve = f[f"1 potenzielle CVEs auf {IP}"]
    assert cve["severity"] == "medium" and cve["detail"].startswith("Shared Hosting")
    assert "kunde-a.de" in cve["detail"]
    assert f[f"End-of-Life-Software auf {IP}"]["severity"] == "low"
    (ip,) = store.get_entities("scan1", "ip")
    assert ip["data"]["shared_hosting"] is True and ip["data"]["foreign_hostnames"] == ["kunde-a.de", "www.kunde-b.de"]


async def test_rdap_de_falls_back_to_denic(web, store, module_ctx):
    web.add("https://rdap.org/domain/example.de", status=404)
    web.add("https://rdap.denic.de/domain/example.de", json={
        "ldhName": "example.de", "status": ["active"],
        "nameservers": [{"ldhName": "docks17.rzone.de."}],
        "events": [{"eventAction": "last changed", "eventDate": "2021-04-13T16:27:59+02:00"}], "entities": []})
    ctx, ent = module_ctx(Rdap())
    await Rdap().run(ent, ctx)
    info = root_data(store)["rdap"]
    assert info["nameservers"] == ["docks17.rzone.de"]
    assert info["last_changed"] == "2021-04-13T16:27:59+02:00"
    assert info["dnssec"] is None and findings_by_title(store) == {}   # DENIC liefert kein secureDNS
