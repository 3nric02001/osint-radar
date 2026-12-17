"""Discovery-Quellen wie bei EASM-Werkzeugen: Passive DNS, Cloud, Web-Crawling, Firmenverbund, Netze, Zuordnung."""
import json
from urllib.parse import parse_qs

import httpx
import pytest

from app.core import related
from app.core.engine import ModuleContext
from app.core.related import add_related, looks_related, name_tokens, registrable_domain, score, status
from app.core.report import build_discovery
from app.modules import cloud as cloudmod
from app.modules import web as webmod
from app.modules.cloud import CloudRanges, CloudStorage, RangeIndex
from app.modules.corporate import Gleif, NetblockSweep, OrgNetblocks, Wikidata
from app.modules.passive_dns import ReversePassiveDns, SecurityTrails, VirusTotal
from app.modules.related_domains import CertOrgSearch, M365Tenant, RelatedDomains
from app.modules.web_discovery import TrackingPivot, WebLinks, favicon_hash, murmur3_32, tracking_ids
from tests.conftest import entity_values, findings_by_title, make_run, make_settings, root_data

TENANT = "933ba5e7-b8eb-4442-810e-c4f17682380a"


def ctx_for(store, http, module, root="example.de", org="", settings=None, etype="domain", value=None,
            scan_id="scan1", **data):
    run = make_run(store, settings or make_settings(), root=root, org=org, http=http, scan_id=scan_id)
    root_ent = run.emit("domain", root, {"root": True}, "seed", None, "eingabe")
    ent = root_ent if value is None else run.emit(etype, value, data, "test", root_ent, "test")
    return ModuleContext(run, module, ent), ent


def related_map(store):
    return {e["value"]: e["data"] for e in store.get_entities("scan1", "related_domain")}


# --------------------------------------------------------------------------- Hilfsfunktionen
@pytest.mark.parametrize("host,reg", [
    ("shop.muster.de", "muster.de"), ("a.b.muster.co.uk", "muster.co.uk"), ("muster.com", "muster.com"),
    ("x.muster.com.au", "muster.com.au"),
])
def test_registrable_domain(host, reg):
    assert registrable_domain(host) == reg


def test_name_tokens_and_similarity():
    toks = name_tokens("schueco.com", "Schüco International KG")
    assert "schueco" in toks
    assert looks_related("schueco-teamwork.net", toks)
    assert looks_related("schüco.de".encode("idna").decode(), toks) is False   # Punycode: kein Treffer
    assert not looks_related("fremdfirma.de", toks)
    assert name_tokens("data.de", "Data GmbH") == {"data"}       # nur Label, Name zu allgemein


def test_score_counts_each_reason_once():
    sigs = [{"reason": "Gleiche Tracking-ID: GTM-1", "points": 45}, {"reason": "Gleiche Tracking-ID: UA-2", "points": 45},
            {"reason": "Gleicher Mailserver: x", "points": 20}, {"reason": "Zeigte auf eigene IP: 1.2.3.4", "points": 35}]
    assert score(sigs) == 100
    assert score(sigs[:2]) == 45
    assert status(70) == "wahrscheinlich zugehörig" and status(40) == "möglich" and status(39) == "schwach"


async def test_add_related_filters_scope_and_platforms(store, http):
    ctx, _ = ctx_for(store, http, M365Tenant())
    assert add_related(ctx, "shop.example.de", "x", 10) is None              # eigene Domain
    assert add_related(ctx, "kunde.azurewebsites.net", "x", 10) is None      # Plattform
    ent = add_related(ctx, "www.example-shop.com", "Grund: a", 30)
    add_related(ctx, "example-shop.com", "Anderer Grund: b", 20)
    assert ent and ent.in_scope is False
    data = related_map(store)["example-shop.com"]
    assert [s["points"] for s in data["signals"]] == [30, 20]
    assert data["signals"][0]["host"] == "www.example-shop.com"


# --------------------------------------------------------------------------- Passive DNS
async def test_virustotal_paginates(web, store, http):
    pages = iter([{"data": [{"id": "a.example.de"}, {"id": "b.example.de"}], "meta": {"cursor": "c1"}},
                  {"data": [{"id": "c.example.de"}], "meta": {}}])
    seen = []

    def handler(req):
        seen.append(dict(req.url.params))
        assert req.headers["x-apikey"] == "k"
        return httpx.Response(200, json=next(pages))
    web.add("https://www.virustotal.com/api/v3/domains/example.de/subdomains", handler=handler)
    ctx, ent = ctx_for(store, http, VirusTotal(), settings=make_settings(virustotal_api_key="k"))
    await VirusTotal().run(ent, ctx)
    assert entity_values(store, "hostname") == {"a.example.de", "b.example.de", "c.example.de"}
    assert seen[1]["cursor"] == "c1"


async def test_securitytrails(web, store, http):
    web.add("https://api.securitytrails.com/v1/domain/example.de/subdomains", json={"subdomains": ["vpn", "dev.app"]})
    ctx, ent = ctx_for(store, http, SecurityTrails(), settings=make_settings(securitytrails_api_key="k"))
    await SecurityTrails().run(ent, ctx)
    assert entity_values(store, "hostname") == {"vpn.example.de", "dev.app.example.de"}


async def test_reverse_pdns_own_hosts_and_candidates(web, store, http):
    ip = "93.184.216.34"
    web.add(f"https://api.mnemonic.no/pdns/v3/{ip}", json={"data": [
        {"query": "alt.example.de", "rrtype": "a"}, {"query": "example-shop.com", "rrtype": "a"},
        {"query": "mail.example.de", "rrtype": "cname"}]})
    web.add(f"https://freeapi.robtex.com/pdns/reverse/{ip}", text="\n".join(json.dumps(x) for x in [
        {"rrname": "legacy.example.de", "rrtype": "A"}, {"rrname": "produktmarke.de", "rrtype": "A"}]))
    ctx, ent = ctx_for(store, http, ReversePassiveDns(), etype="ip", value=ip)
    await ReversePassiveDns().run(ent, ctx)
    assert {"alt.example.de", "legacy.example.de"} <= entity_values(store, "hostname")
    cands = related_map(store)
    assert cands["example-shop.com"]["signals"][0]["points"] == 35
    assert cands["produktmarke.de"]["signals"][0]["points"] == 20      # ohne Namensbezug: schwach


async def test_reverse_pdns_shared_hosting_no_candidates(web, store, http):
    ip = "93.184.216.35"
    web.add(f"https://api.mnemonic.no/pdns/v3/{ip}",
            json={"data": [{"query": f"kunde{i}.de", "rrtype": "a"} for i in range(200)]
                  + [{"query": "www.example.de", "rrtype": "a"}]})
    web.add(f"https://freeapi.robtex.com/pdns/reverse/{ip}", status=429, text="")
    ctx, ent = ctx_for(store, http, ReversePassiveDns(), etype="ip", value=ip)
    await ReversePassiveDns().run(ent, ctx)
    assert "www.example.de" in entity_values(store, "hostname")
    assert related_map(store) == {}
    assert store.get_entities("scan1", "ip")[0]["data"]["shared_hosting"] is True


async def test_reverse_pdns_quota_and_error_bodies(web, store, http):
    web.add("https://api.mnemonic.no/pdns/v3/93.184.216.40", status=402, json={"responseCode": 402})
    web.add("https://freeapi.robtex.com/pdns/reverse/93.184.216.40", text='["ratelimited"]\n"x"\n')
    web.add("https://freeapi.robtex.com/pdns/reverse/93.184.216.41", text=json.dumps({"rrname": "b.example.de"}))
    mod = ReversePassiveDns()
    ctx, ent = ctx_for(store, http, mod, etype="ip", value="93.184.216.40")
    await mod.run(ent, ctx)
    ent2 = ctx.run.emit("ip", "93.184.216.41", {}, "test", ctx.parent, "test")
    await mod.run(ent2, ctx)                       # Mnemonic nach 402 pausiert → kein zweiter Request
    assert len(web.calls("api.mnemonic.no")) == 1
    assert "b.example.de" in entity_values(store, "hostname")


async def test_reverse_pdns_cloud_ip_only_similar_names(web, store, http, monkeypatch):
    ip = "52.1.2.3"
    web.add(f"https://api.mnemonic.no/pdns/v3/{ip}", json={"data": [
        {"query": "example-app.com", "rrtype": "a"}, {"query": "fremder-kunde.de", "rrtype": "a"}]})
    web.add(f"https://freeapi.robtex.com/pdns/reverse/{ip}", text="")
    idx = RangeIndex()
    idx.add("52.0.0.0/11", "AWS", "eu-central-1", "EC2")

    async def fake_index(_http, _log):
        return idx
    monkeypatch.setattr(cloudmod, "shared_index", fake_index)
    run = make_run(store, make_settings(), http=http, modules={"cloud_ranges": CloudRanges(),
                                                               "reverse_pdns": ReversePassiveDns()})
    root = run.emit("domain", "example.de", {"root": True}, "seed", None, "eingabe")
    ent = run.emit("ip", ip, {}, "x", root, "x")
    await ReversePassiveDns().run(ent, ModuleContext(run, ReversePassiveDns(), ent))
    assert set(related_map(store)) == {"example-app.com"}


async def test_reverse_pdns_skips_cdn_ip(web, store, http):
    ctx, ent = ctx_for(store, http, ReversePassiveDns(), etype="ip", value="104.16.1.1",
                       cloud={"provider": "Cloudflare"})
    await ReversePassiveDns().run(ent, ctx)    # kein Mock → würde bei einem Request scheitern


# --------------------------------------------------------------------------- Cloud
def test_range_index_longest_prefix():
    idx = RangeIndex()
    idx.add("3.0.0.0/8", "AWS", "", "AMAZON")
    idx.add("3.5.140.0/22", "AWS", "eu-central-1", "S3")
    idx.add("2600:1f00::/24", "AWS", "us-east-1", "EC2")
    assert idx.lookup("3.5.141.7")["service"] == "S3"
    assert idx.lookup("3.9.9.9")["service"] == "AMAZON"
    assert idx.lookup("2600:1f00::1")["region"] == "us-east-1"
    assert idx.lookup("8.8.8.8") is None


async def test_cloud_ranges(web, store, http, monkeypatch):
    monkeypatch.setattr(cloudmod, "_CACHE", {"index": None, "loaded": 0.0, "lock": None})
    web.add("https://ip-ranges.amazonaws.com/ip-ranges.json", json={
        "prefixes": [{"ip_prefix": "52.0.0.0/11", "region": "eu-central-1", "service": "AMAZON"},
                     {"ip_prefix": "52.0.0.0/11", "region": "eu-central-1", "service": "EC2"}],
        "ipv6_prefixes": []})
    web.add("https://www.gstatic.com/ipranges/cloud.json", json={"prefixes": [{"ipv4Prefix": "34.0.0.0/15",
                                                                             "service": "Google Cloud",
                                                                             "scope": "europe-west3"}]})
    web.add("https://www.cloudflare.com/ips-v4", text="104.16.0.0/13\n")
    web.add("https://www.cloudflare.com/ips-v6", text="2606:4700::/32\n")
    web.add("https://api.fastly.com/public-ip-list", json={"addresses": ["151.101.0.0/16"], "ipv6_addresses": []})
    web.add("https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json", status=500, text="")
    web.add(cloudmod.AZURE_PAGE, text='<a href="https://download.microsoft.com/download/7/1/d/x/ServiceTags_Public_20261214.json">')
    web.add("https://download.microsoft.com/download/7/1/d/x/ServiceTags_Public_20261214.json", json={"values": [
        {"name": "AzureCloud", "properties": {"addressPrefixes": ["20.0.0.0/8"]}},
        {"name": "AppService.WestEurope", "properties": {"region": "westeurope", "systemService": "AzureAppService",
                                                         "addressPrefixes": ["20.50.0.0/16"]}}]})
    mod = CloudRanges()
    for i, (ip, provider) in enumerate((("52.1.2.3", "AWS"), ("104.17.1.1", "Cloudflare"),
                                        ("20.50.1.1", "Microsoft Azure"), ("20.1.1.1", None))):
        ctx, ent = ctx_for(store, http, mod, etype="ip", value=ip, scan_id=f"s{i}")
        await mod.run(ent, ctx)
        data = store.get_entities(f"s{i}", "ip")[0]["data"]
        assert (data.get("cloud") or {}).get("provider") == provider, ip
    aws = [r for r in web.requests if r.url.host == "ip-ranges.amazonaws.com"]
    assert len(aws) == 1                                                  # Listen werden zwischengespeichert
    assert any("Oracle" in l["msg"] for l in store.get_logs("s0"))     # Fehler einer Liste blockiert nicht


async def test_cloud_storage_guessed_names(web, store, http, fake_dns):
    def s3(req):
        name = req.url.host.split(".")[0]
        if name == "example-backup":
            return httpx.Response(200, text="<ListBucketResult><Contents><Key>db.sql</Key></Contents></ListBucketResult>")
        if name == "example":
            return httpx.Response(403, text="<Error><Code>AccessDenied</Code></Error>")
        return httpx.Response(404, text="<Error><Code>NoSuchBucket</Code></Error>")
    for name in {f"{b}{s}" for b in ("example", "example-de") for s in cloudmod.SUFFIXES}:
        web.add(f"https://{name}.s3.amazonaws.com/", handler=s3)
    web.add("https://storage.googleapis.com/", status=404)
    gcs = lambda req: httpx.Response(404 if "example-dev" not in req.url.path else 403, json={})  # noqa: E731
    for name in {f"{b}{s}" for b in ("example", "example-de") for s in cloudmod.SUFFIXES}:
        web.add(f"https://storage.googleapis.com/storage/v1/b/{name}/o", handler=gcs)
    fake_dns.set("examplemedia.blob.core.windows.net", "A", ["20.60.1.1"])
    web.add("https://examplemedia.blob.core.windows.net/public", status=404, text="")
    for c in cloudmod.AZURE_CONTAINERS[1:]:
        web.add(f"https://examplemedia.blob.core.windows.net/{c}",
                handler=lambda req: httpx.Response(200 if req.url.path == "/media" else 404,
                                                   text="<EnumerationResults/>" if req.url.path == "/media" else ""))
    ctx, ent = ctx_for(store, http, CloudStorage())
    await CloudStorage().run(ent, ctx)
    buckets = {e["value"]: e["data"]["status"] for e in store.get_entities("scan1", "cloud_bucket")}
    assert buckets["AWS S3:example-backup"] == "öffentlich lesbar"
    assert buckets["AWS S3:example"] == "vorhanden (nicht öffentlich)"
    assert buckets["Google Cloud Storage:example-dev"] == "vorhanden (nicht öffentlich)"
    assert buckets["Azure Blob:examplemedia"] == "öffentlich lesbar"
    f = findings_by_title(store)
    assert f["Öffentlich lesbarer Cloud-Speicher: AWS S3 example-backup"]["severity"] == "medium"


async def test_cloud_storage_cname_bucket_is_high(web, store, http):
    ctx, root = ctx_for(store, http, CloudStorage(), etype="hostname", value="static.example.de")
    ctx.run.emit("hostname", "firma-assets.s3.eu-central-1.amazonaws.com", {}, "cname", root, "dns")
    web.add("https://firma-assets.s3.amazonaws.com/", text="<ListBucketResult></ListBucketResult>")
    await CloudStorage().finalize(ModuleContext(ctx.run, CloudStorage(), None))
    (f,) = store.get_findings("scan1")
    assert f["severity"] == "high" and "CNAME von static.example.de" in json.dumps(f["evidence"], ensure_ascii=False)


# --------------------------------------------------------------------------- Web
def test_murmur3_and_favicon_hash():
    assert murmur3_32(b"") == 0
    assert murmur3_32(b"foo") == -156908512        # Referenzwert mmh3.hash(b"foo")
    assert murmur3_32(b"hello world") == 1586663183
    assert isinstance(favicon_hash(b"\x00\x01icon"), int)


def test_tracking_ids():
    html = ("gtag('config','G-ABCD1234EF'); GTM-K9X7ZQ; ga('create','UA-1234567-1'); "
            "fbq('init', '123456789012345'); data-ad-client=\"ca-pub-1234567890123456\"")
    assert tracking_ids(html) == {"G-ABCD1234EF": "Google Analytics 4", "GTM-K9X7ZQ": "Google Tag Manager",
                                  "UA-1234567-1": "Google Analytics (Universal)",
                                  "123456789012345": "Meta Pixel", "ca-pub-1234567890123456": "Google AdSense"}


async def test_web_links(web, store, http, monkeypatch):
    async def ok(_h):
        return True
    monkeypatch.setattr(webmod, "_host_resolves", ok)
    page = ('<html><head><link rel="icon" href="/fav.png"><script src="/app.js"></script>'
            '<script src="https://cdn.fremd.net/x.js"></script></head><body>'
            '<a href="https://portal.example.de/login">Portal</a> <a href="//example-karriere.de">Jobs</a>'
            '<a href="https://www.linkedin.com/company/x">LI</a> GTM-AB12CD</body></html>')
    web.add("https://example.de/", text=page, headers={"content-type": "text/html; charset=utf-8"})
    web.add("https://example.de/app.js", text='fetch("https://api.example.de/v1");gtag("G-ZZZZ1111")')
    web.add("https://example.de/fav.png", text="PNGDATA")
    ctx, ent = ctx_for(store, http, WebLinks())
    await WebLinks().run(ent, ctx)
    assert {"portal.example.de", "api.example.de"} <= entity_values(store, "hostname")
    assert "cdn.fremd.net" not in entity_values(store, "hostname")
    assert entity_values(store, "tracking_id") == {"GTM-AB12CD", "G-ZZZZ1111"}
    assert set(related_map(store)) == {"example-karriere.de"}
    fav = root_data(store)["favicon"]
    assert fav["mmh3"] == favicon_hash(b"PNGDATA") and "shodan.io" in fav["pivots"]["Shodan"]


async def test_web_links_redirect_to_other_domain(web, store, http, monkeypatch):
    async def ok(_h):
        return True
    monkeypatch.setattr(webmod, "_host_resolves", ok)
    web.add("https://old.example.de/", status=301, headers={"location": "https://neue-marke.com/"})
    web.add("https://neue-marke.com/", text="<html></html>", headers={"content-type": "text/html"})
    ctx, ent = ctx_for(store, http, WebLinks(), etype="hostname", value="old.example.de")
    await WebLinks().run(ent, ctx)
    assert related_map(store)["neue-marke.com"]["signals"][0]["points"] == 50


async def test_tracking_pivot(web, store, http):
    web.add("https://api.hackertarget.com/analyticslookup/", text="example.de\nexample-shop.com\nwww.zweitmarke.de\n")
    ctx, ent = ctx_for(store, http, TrackingPivot(), etype="tracking_id", value="GTM-AB12CD")
    await TrackingPivot().run(ent, ctx)
    assert set(related_map(store)) == {"example-shop.com", "zweitmarke.de"}
    assert add_related(ctx, "login.microsoftonline.com", "Weiterleitung von x", 50) is None   # IdP
    ent2 = ctx.run.emit("tracking_id", "123456789012345", {}, "test", None, "test")
    await TrackingPivot().run(ent2, ctx)          # Meta-Pixel: nicht unterstützt → kein Request
    assert len(web.calls("api.hackertarget.com")) == 1


# --------------------------------------------------------------------------- Firmenverbund
def _lei(lei, name, country="DE"):
    return {"id": lei, "attributes": {"entity": {"legalName": {"name": name}, "status": "ACTIVE",
                                                 "legalAddress": {"country": country, "city": "Bielefeld"}}}}


async def test_gleif(web, store, http):
    def search(req):
        if "filter[entity.legalName]" in req.url.params:
            return httpx.Response(200, json={"data": []})
        return httpx.Response(200, json={"data": [_lei("L-OTHER", "Muster Immobilien GmbH"),
                                                  _lei("L-MAIN", "Muster AG")]})
    web.add("https://api.gleif.org/api/v1/lei-records", handler=search)
    web.add("https://api.gleif.org/api/v1/lei-records/L-MAIN/direct-parent", json={"data": _lei("L-P", "Muster Holding KG")})
    web.add("https://api.gleif.org/api/v1/lei-records/L-MAIN/ultimate-parent", status=404, json={})
    web.add("https://api.gleif.org/api/v1/lei-records/L-MAIN/direct-children",
            json={"data": [_lei("L-C1", "Muster India Pvt Ltd", "IN"), _lei("L-C2", "Muster Polymer KG")]})
    web.add("https://api.gleif.org/api/v1/lei-records/L-MAIN/ultimate-children", json={"data": []})
    run = make_run(store, make_settings(), root="muster.de", org="Muster AG", http=http)
    root = run.emit("domain", "muster.de", {"root": True}, "seed", None, "eingabe")
    org = run.emit("organization", "Muster AG", {"name": "Muster AG"}, "betreibt", root, "eingabe")
    await Gleif().run(org, ModuleContext(run, Gleif(), org))
    orgs = {e["value"]: e["data"] for e in store.get_entities("scan1", "related_org")}
    assert orgs["Muster Holding KG"]["relation"] == "Muttergesellschaft"
    assert orgs["Muster India Pvt Ltd"]["country"] == "IN"
    assert store.get_entities("scan1", "organization")[0]["data"]["lei"] == "L-MAIN"


def _sparql(rows):
    return {"results": {"bindings": rows}}


async def test_wikidata(web, store, http):
    def handler(req):
        q = req.url.params["query"]
        if "wdt:P856 ?w" in q and "VALUES ?w" in q:
            return httpx.Response(200, json=_sparql([{"item": {"value": "http://www.wikidata.org/entity/Q1"}}]))
        return httpx.Response(200, json=_sparql([
            {"rel": {"value": "self"}, "other": {"value": "http://www.wikidata.org/entity/Q1"},
             "site": {"value": "https://www.muster.de/"}},
            {"rel": {"value": "self"}, "other": {"value": "http://www.wikidata.org/entity/Q1"},
             "site": {"value": "https://www.muster.com/"}},
            {"rel": {"value": "Tochtergesellschaft"}, "other": {"value": "http://www.wikidata.org/entity/Q2"},
             "otherLabel": {"value": "Muster Polska"}, "site": {"value": "https://muster.pl/"}},
            {"rel": {"value": "Marke"}, "other": {"value": "http://www.wikidata.org/entity/Q3"},
             "otherLabel": {"value": "Q3"}}]))
    web.add("https://query.wikidata.org/sparql", handler=handler)
    ctx, ent = ctx_for(store, http, Wikidata(), root="muster.de")
    await Wikidata().run(ent, ctx)
    cands = related_map(store)
    assert cands["muster.com"]["signals"][0]["points"] == 60
    assert cands["muster.pl"]["signals"][0]["points"] == 45
    assert entity_values(store, "related_org") == {"Muster Polska"}
    assert root_data(store, "muster.de")["wikidata"] == "Q1"


def _ripe(*docs):
    return {"result": {"docs": [{"doc": {"strs": [{"str": {"name": k, "value": v}} for k, v in d.items()]}}
                                for d in docs]}}


async def test_org_netblocks(web, store, http):
    web.add("https://apps.db.ripe.net/db-web-ui/api/rest/fulltextsearch/select", json=_ripe(
        {"object-type": "inetnum", "lookup-key": "193.0.10.0 - 193.0.11.255", "netname": "SCHUECO-NET",
         "descr": "Schueco International KG", "country": "DE"},
        {"object-type": "inet6num", "lookup-key": "2003:101:101c::/48", "netname": "SCHUECO-POLYMER",
         "descr": "Schueco Polymer Technologies KG"},
        {"object-type": "aut-num", "lookup-key": "AS64500", "as-name": "SCHUECO-AS"},
        {"object-type": "person", "lookup-key": "XY1-RIPE"},
        {"object-type": "inetnum", "lookup-key": "10.0.0.0 - 10.0.0.255", "netname": "ANDERE-FIRMA"}))
    ctx, ent = ctx_for(store, http, OrgNetblocks(), root="schueco.com", org="Schüco International KG")
    await OrgNetblocks().run(ent, ctx)
    nbs = {e["value"]: e["data"] for e in store.get_entities("scan1", "netblock")}
    assert set(nbs) == {"193.0.10.0/23", "2003:101:101c::/48"} and nbs["193.0.10.0/23"]["owner_match"]
    assert entity_values(store, "asn") == {"AS64500"}
    assert "3 Netzblöcke/AS auf die Organisation registriert" in findings_by_title(store)


async def test_org_netblocks_skips_generic_names(store, http):
    ctx, ent = ctx_for(store, http, OrgNetblocks(), root="data.de", org="Data GmbH")
    await OrgNetblocks().run(ent, ctx)      # kein Request: Name zu kurz/allgemein


async def test_netblock_sweep(web, store, http):
    def idb(req):
        ip = req.url.path.strip("/")
        return httpx.Response(200, json={"ports": [443], "hostnames": []}) if ip == "193.0.10.2" \
            else httpx.Response(404, json={"detail": "No information available"})
    for i in range(4):
        web.add(f"https://internetdb.shodan.io/193.0.10.{i}", handler=idb)
    ctx, nb = ctx_for(store, http, NetblockSweep(), etype="netblock", value="193.0.10.0/30", owner_match=True)
    await NetblockSweep().run(nb, ctx)
    assert entity_values(store, "ip") == {"193.0.10.2"}
    assert len(web.calls("internetdb.shodan.io")) == 2          # nur nutzbare Hosts (.1, .2)
    ctx2, nb2 = ctx_for(store, http, NetblockSweep(), etype="netblock", value="8.0.0.0/16", owner_match=True,
                        scan_id="s2")
    await NetblockSweep().run(nb2, ctx2)                        # zu groß → übersprungen


# --------------------------------------------------------------------------- Microsoft 365 / crt.sh O=
def _m365(web, domain, tenant=TENANT, brand="Muster AG", ns="Managed", auth=None):
    web.add(f"https://login.microsoftonline.com/{domain}/.well-known/openid-configuration",
            json={"token_endpoint": f"https://login.microsoftonline.com/{tenant}/oauth2/token"} if tenant else {},
            status=200 if tenant else 400)


def _realm(web, brand="Muster AG", ns="Managed", auth=None):
    body = {"NameSpaceType": ns, "FederationBrandName": brand}
    if auth:
        body["AuthURL"] = auth
    web.add("https://login.microsoftonline.com/getuserrealm.srf", json=body)


async def test_m365_tenant(web, store, http):
    _m365(web, "example.de")
    _realm(web, ns="Federated", auth="https://sts.example.de/adfs/ls/?username=x")
    ctx, ent = ctx_for(store, http, M365Tenant())
    await M365Tenant().run(ent, ctx)
    m = root_data(store)["m365"]
    assert m["tenant_id"] == TENANT and m["namespace"] == "Federated"
    assert "sts.example.de" in entity_values(store, "hostname")


async def test_crtsh_org(web, store, http):
    _m365(web, "example.de")
    _realm(web, brand="Müster AG")
    queries = []

    def crt(req):
        queries.append(req.url.params["O"])
        return httpx.Response(200, json=[{"common_name": "vpn.example.de"}, {"common_name": "*.muster-shop.com"},
                                         {"common_name": "Muster AG"}])
    web.add("https://crt.sh/", handler=crt)
    ctx, ent = ctx_for(store, http, CertOrgSearch(), org="Muster AG")
    await CertOrgSearch().run(ent, ctx)
    assert queries == ["Muster AG", "Müster AG", "Muester AG"]
    assert "vpn.example.de" in entity_values(store, "hostname")
    assert related_map(store)["muster-shop.com"]["signals"][0]["points"] == 50


# --------------------------------------------------------------------------- Zuordnung am Scan-Ende
async def test_related_domains_verification(web, store, http, fake_dns):
    fake_dns.set("example.de", "NS", ["ns1.example-dns.de.", "ns2.example-dns.de."])
    fake_dns.set("example.de", "MX", ["10 mx.example.de."])
    fake_dns.set("muster-shop.com", "NS", ["ns1.example-dns.de."])
    fake_dns.set("muster-shop.com", "MX", ["10 mail.protection.outlook.com."])
    fake_dns.set("zufall.org", "NS", ["a.ns.cloudflare.com."])
    _m365(web, "example.de")
    _m365(web, "muster-shop.com")
    _m365(web, "zufall.org", tenant="11111111-2222-3333-4444-555555555555")
    _realm(web)
    run = make_run(store, make_settings(), root="example.de", http=http)
    root = run.emit("domain", "example.de", {"root": True}, "seed", None, "eingabe")
    host = run.emit("hostname", "www.example.de", {}, "x", root, "x")
    run.emit("hostname", "www.example-alt.de", {}, "tls_san", host, "tls")       # SAN im eigenen Zertifikat
    ctx = ModuleContext(run, RelatedDomains(), root)
    add_related(ctx, "muster-shop.com", "CT-Zertifikat auf die Organisation ausgestellt: O=Muster AG", 50)
    add_related(ctx, "zufall.org", "Zeigte auf eigene IP (ohne Namensbezug): 1.2.3.4", 20)
    add_related(ctx, "weg.de", "Verlinkt von eigener Website: example.de", 20)
    await RelatedDomains().finalize(ModuleContext(run, RelatedDomains(), None))

    c = related_map(store)
    assert c["muster-shop.com"]["status"] == "wahrscheinlich zugehörig"
    reasons = {s["reason"].split(":")[0] for s in c["muster-shop.com"]["signals"]}
    assert {"Gleicher Nameserver-Betreiber", "Gleicher Microsoft-365-Tenant"} <= reasons
    assert c["muster-shop.com"]["confidence"] == 100
    assert c["zufall.org"]["status"] == "schwach" and c["zufall.org"]["m365_tenant"] == "anderer Tenant"
    assert c["weg.de"]["status"] == "nicht registriert"
    assert c["example-alt.de"]["signals"][0]["points"] == 55       # SAN + Namensbezug
    (f,) = [f for f in store.get_findings("scan1") if f["kind"] == "related_domains"]
    assert f["title"].startswith("1 weitere Domains wahrscheinlich")

    d = build_discovery(store.get_entities("scan1"))
    assert d["related_domains"][0]["domain"] == "muster-shop.com"
    assert d["related_candidates"] == 4


async def test_related_domains_respects_verify_limit(web, store, http, fake_dns):
    fake_dns.set("example.de", "NS", ["ns1.example-dns.de."])
    _m365(web, "example.de", tenant=None)
    run = make_run(store, make_settings(related_verify_max=0), root="example.de", http=http)
    root = run.emit("domain", "example.de", {"root": True}, "seed", None, "eingabe")
    add_related(ModuleContext(run, RelatedDomains(), root), "muster-shop.com", "Gleiche Tracking-ID: GTM-1", 45)
    await RelatedDomains().finalize(ModuleContext(run, RelatedDomains(), None))
    c = related_map(store)["muster-shop.com"]
    assert c["verified"] is False and c["status"] == "möglich"


def test_related_domain_is_out_of_scope():
    from app.core.scope import in_scope, normalize
    assert normalize("related_domain", "WWW.Muster.COM.") == "www.muster.com"
    assert in_scope("related_domain", "muster.com", "example.de", True) is False
    assert related.registrable_domain("www.muster.com") == "muster.com"
