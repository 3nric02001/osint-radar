from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.core.report import build_summary
from app.modules import darkweb
from app.modules.darkweb import (AHMIA_ONION, AhmiaSearch, InfostealerDomain, InfostealerEmail, IntelX,
                                 LeakCheckEmail, RansomwareLeaks, TorSearch, mask_email, origin, parse_ahmia,
                                 parse_generic, text_matches)
from tests.conftest import entity_values, findings_by_title, make_settings, root_data

ONION_A = "a" * 56 + ".onion"
ONION_B = "b" * 56 + ".onion"
RECENT = (datetime.now(timezone.utc) - timedelta(days=20)).strftime("%Y-%m-%dT%H:%M:%S.000Z")

AHMIA_HTML = f"""
<form><input type="hidden" name="3a9e8b" value="aba0e8"></form>
<li class="result"><h4><a href="/search/redirect?search_term=x&redirect_url=http://{ONION_A}/thread/42">
 Selling VPN access example.de &amp; more</a></h4><p>Fresh RDP + VPN creds for example.de</p>
 <cite>{ONION_A}</cite><span class="lastSeen" data-timestamp="Nov. 30, 2026, 8:39 a.m.">1 day</span></li>
<li class="result"><h4><a href="/search/redirect?search_term=x&redirect_url=http://{ONION_B}/">Bank Shop</a></h4>
 <p>cards and money</p></li>
"""


def use_settings(ctx, **kw):
    ctx.settings = ctx.run.settings = make_settings(**kw)


# --------------------------------------------------------------------------- Helfer
def test_helpers():
    assert origin("https://sso.example.de/adfs/ls?token=geheim") == "https://sso.example.de"
    assert origin("vpn.example.de/login") == "https://vpn.example.de"
    assert text_matches("example.de", "creds for EXAMPLE.DE")
    assert not text_matches("example.de", "example.com")
    assert not text_matches("st.com", "test.com washingtonpost.com") and text_matches("st.com", "see st.com.")
    assert text_matches("st.com", "login at vpn.st.com")
    assert text_matches("Beispiel GmbH", "Daten der Beispiel Holding") and not text_matches("Beispiel GmbH", "Andere AG")


def test_mask_email(module_ctx):
    ctx, _ = module_ctx(InfostealerEmail())
    assert mask_email("max.mustermann@example.de", ctx) == "m***@example.de"
    use_settings(ctx, store_person_names=True)
    assert mask_email("max.mustermann@example.de", ctx) == "max.mustermann@example.de"


def test_parse_ahmia_and_generic():
    hits = parse_ahmia(AHMIA_HTML)
    assert [h["url"] for h in hits] == [f"http://{ONION_A}/thread/42", f"http://{ONION_B}/"]
    assert hits[0]["title"] == "Selling VPN access example.de & more"
    assert hits[0]["last_seen"].startswith("Nov. 30")
    gen = parse_generic(f'<a href="http://{ONION_A}/x">Leak example.de</a> <p>Dump</p><a href="/local">x</a>')
    assert gen == [{"url": f"http://{ONION_A}/x", "title": "Leak example.de", "snippet": "Dump x",
                    "last_seen": None}]


# --------------------------------------------------------------------------- Infostealer
HUDSON_DOMAIN = {
    "total": 12, "employees": 3, "users": 9, "third_parties": 1,
    "last_employee_compromised": RECENT, "last_user_compromised": "2024-01-05T10:00:00.000Z",
    "data": {"employees_urls": [
        {"occurrence": 5, "type": "Employee", "url": "https://vpn.example.de/remote/login?pw=x"},
        {"occurrence": 2, "type": "Employee", "url": "https://vpn.example.de/"},
        {"occurrence": 1, "type": "Employee", "url": "https://login.microsoftonline.com/"}],
        "clients_urls": [], "all_urls": []},
    "stealerFamilies": {"total": 12, "RedLine": 7, "Lumma": 5},
    "employeePasswords": {"totalPass": 4, "has_stats": True, "too_weak": {"qty": 2, "perc": 50.0},
                          "weak": {"qty": 1, "perc": 25.0}, "medium": {"qty": 1, "perc": 25.0},
                          "strong": {"qty": 0, "perc": 0}},
}


async def test_infostealer_domain(web, store, module_ctx):
    web.add(f"{darkweb.HUDSON}/search-by-domain", json=HUDSON_DOMAIN)
    ctx, ent = module_ctx(InfostealerDomain())
    await InfostealerDomain().run(ent, ctx)
    info = root_data(store)["infostealer"]
    assert info["employees"] == 3 and info["families"] == {"RedLine": 7, "Lumma": 5}
    # Nur Origins, keine Pfade/Parameter aus den Logs
    assert info["employee_login_hosts"] == ["https://vpn.example.de", "https://login.microsoftonline.com"]
    assert "vpn.example.de" in entity_values(store, "hostname")
    assert "login.microsoftonline.com" not in entity_values(store, "hostname")
    f = findings_by_title(store)
    assert f["Mitarbeitenden-Zugangsdaten in Infostealer-Logs (3 Geräte)"]["severity"] == "critical"
    assert f["Kunden-/Nutzerkonten Ihrer Dienste in Infostealer-Logs (9)"]["severity"] == "medium"
    assert "pw=x" not in str(store.get_entities("scan1")) + str(store.get_findings("scan1"))


async def test_infostealer_domain_clean_and_only_root(web, store, module_ctx):
    web.add(f"{darkweb.HUDSON}/search-by-domain", json={"total": 0, "employees": 0, "users": 0, "data": {}})
    ctx, ent = module_ctx(InfostealerDomain())
    await InfostealerDomain().run(ent, ctx)
    assert store.get_findings("scan1") == []
    sub = ctx.run.emit("domain", "other.de", {}, "test", ent, "test")
    await InfostealerDomain().run(sub, ctx)
    assert len(web.requests) == 1


async def test_infostealer_email_discards_secrets(web, store, module_ctx):
    web.add(f"{darkweb.HUDSON}/search-by-email", json={"stealers": [
        {"date_compromised": "2020-03-01T00:00:00.000Z", "stealer_family": "RedLine", "computer_name": "PC-MAX",
         "ip": "1.2.3.4", "top_passwords": ["Sommer2020!"], "top_logins": ["max"]}]})
    ctx, ent = module_ctx(InfostealerEmail(), "email", "max.mustermann@example.de")
    await InfostealerEmail().run(ent, ctx)
    (e,) = store.get_entities("scan1", "email")
    assert e["data"]["infostealer"] == {"hits": 1, "last": "2020-03-01", "families": ["RedLine"]}
    dump = str(store.get_entities("scan1")) + str(store.get_findings("scan1"))
    assert "Sommer2020" not in dump and "PC-MAX" not in dump and "1.2.3.4" not in dump
    f = findings_by_title(store)["m***@example.de auf 1 infizierten Rechner(n)"]
    assert f["severity"] == "high"   # älter als ein Jahr


async def test_infostealer_email_out_of_scope(web, store, module_ctx):
    ctx, ent = module_ctx(InfostealerEmail(), "email", "max@gmail.com")
    await InfostealerEmail().run(ent, ctx)
    assert web.requests == []


# --------------------------------------------------------------------------- LeakCheck
async def test_leakcheck(web, store, module_ctx):
    web.add("https://leakcheck.io/api/public", json={
        "success": True, "found": 2, "fields": ["username", "password"],
        "sources": [{"name": "Collection1", "date": "2019-01"}, {"name": "ExampleShop.com", "date": "2021-05"}]})
    ctx, ent = module_ctx(LeakCheckEmail(), "email", "info@example.de")
    await LeakCheckEmail().run(ent, ctx)
    assert {"Collection1", "ExampleShop.com"} <= entity_values(store, "breach")
    f = findings_by_title(store)["i***@example.de in 2 Leak-Quellen"]
    assert f["severity"] == "high" and "Passwörter" in f["detail"]


# --------------------------------------------------------------------------- ransomware.live
def victims(*items):
    base = {"activity": "Manufacturing", "country": "DE", "description": "", "group": "akira",
            "attackdate": "2026-10-01T00:00:00+00:00", "url": "https://www.ransomware.live/id/xyz"}
    return [{**base, **i} for i in items]


async def test_ransomware_direct_claim_and_mention(web, store, module_ctx):
    web.add("https://api.ransomware.live/v2/searchvictims/example.de", json=victims(
        {"victim": "Example GmbH", "domain": "example.de", "claim_url": f"http://{ONION_A}/post/1"},
        {"victim": "Zulieferer AG", "domain": "zulieferer.de", "description": "Kunden: example.de, foo.com",
         "claim_url": f"http://{ONION_B}/post/2"},
        {"victim": "Fremd SE", "domain": "fremd.de", "description": "kein bezug zu myexample.de"}))
    ctx, ent = module_ctx(RansomwareLeaks())
    await RansomwareLeaks().run(ent, ctx)
    f = findings_by_title(store)
    assert f["Auf Ransomware-Leak-Site gelistet: Example GmbH (akira, 2026-10-01)"]["severity"] == "critical"
    m = f["„example.de“ in 1 Ransomware-Leak(s) Dritter erwähnt"]
    assert m["severity"] == "high" and "Zulieferer AG (akira, 2026-10-01)" in m["detail"]
    assert len(f) == 2
    dw = build_summary(store, "scan1")["darkweb"]
    assert dw["ransomware_claims"] == [{"group": "akira", "victim": "Example GmbH", "date": "2026-10-01",
                                        "claim_online": None}]
    assert dw["ransomware_mentions"] == 1


async def test_ransomware_by_org_name(web, store, module_ctx):
    web.add("https://api.ransomware.live/v2/searchvictims/Beispiel GmbH", json=victims(
        {"victim": "Beispiel Holding GmbH & Co. KG", "domain": ""}))
    ctx, root = module_ctx(RansomwareLeaks())
    org = ctx.run.emit("organization", "Beispiel GmbH", {}, "betreibt", root, "eingabe")
    await RansomwareLeaks().run(org, ctx)
    assert any(t.startswith("Auf Ransomware-Leak-Site gelistet: Beispiel Holding") for t in findings_by_title(store))


async def test_ransomware_tor_check(web, store, module_ctx, monkeypatch):
    web.add("https://api.ransomware.live/v2/searchvictims/example.de", json=victims(
        {"victim": "Example GmbH", "domain": "www.example.de", "claim_url": f"http://{ONION_A}/post/1"}))
    web.add(f"http://{ONION_A}/post/1", text="<html>leak</html>")
    monkeypatch.setattr(darkweb, "tor_client", lambda s: httpx.AsyncClient(transport=httpx.MockTransport(web)))
    ctx, ent = module_ctx(RansomwareLeaks())
    use_settings(ctx, tor_proxy="socks5h://tor:9050", tor_check_leaksites=True)
    await RansomwareLeaks().run(ent, ctx)
    (m,) = store.get_entities("scan1", "darkweb_mention")
    assert m["data"]["claim_online"] is True and "leak" not in str(m["data"])


# --------------------------------------------------------------------------- Ahmia / Tor
async def test_ahmia_clearnet(web, store, module_ctx):
    web.add("https://ahmia.fi/", text=AHMIA_HTML)

    def search(req):
        assert req.url.params["3a9e8b"] == "aba0e8" and req.url.params["q"] == "example.de"
        return httpx.Response(200, text=AHMIA_HTML)

    web.add("https://ahmia.fi/search/", handler=search)
    ctx, ent = module_ctx(AhmiaSearch())
    await AhmiaSearch().run(ent, ctx)
    # Nur der relevante Treffer, nicht der „Bank Shop"
    assert entity_values(store, "darkweb_mention") == {f"http://{ONION_A}/thread/42"}
    assert "„example.de“ auf 1 Onion-Seiten erwähnt (Ahmia)" in findings_by_title(store)
    assert build_summary(store, "scan1")["darkweb"]["onion_mentions"] == 1


def test_tor_search_disabled_without_proxy():
    ok, reason = TorSearch().availability(make_settings())
    assert not ok and "TOR_PROXY" in reason
    assert TorSearch().availability(make_settings(tor_proxy="socks5h://tor:9050"))[0]


def test_tor_engines_config():
    s = make_settings(tor_search_engines=f"Eigene=http://{ONION_B}/search?q={{q}}, kaputt=http://x.de/?q={{q}}, ohne")
    names = [n for n, _ in TorSearch().engines(s)]
    assert names == ["Ahmia (onion)", "Eigene"]


async def test_tor_search(web, store, module_ctx, monkeypatch):
    requests = []

    def handler(req):
        requests.append(req)
        if req.url.host == ONION_B:
            return httpx.Response(200, text=f'<a href="http://{ONION_A}/offer">Access example.de Domain Admin</a>')
        return httpx.Response(200, text=AHMIA_HTML)

    monkeypatch.setattr(darkweb, "tor_client",
                        lambda s: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    ctx, ent = module_ctx(TorSearch())
    use_settings(ctx, tor_proxy="socks5h://tor:9050", tor_search_engines=f"Eigene=http://{ONION_B}/s?q={{q}}")
    await TorSearch().run(ent, ctx)
    hosts = [r.url.host for r in requests]
    assert hosts[0] == AHMIA_ONION.split("//")[1] and ONION_B in hosts
    assert all(h.endswith(".onion") for h in hosts)   # nur Onion-Suchseiten, keine Trefferseiten
    assert entity_values(store, "darkweb_mention") == {f"http://{ONION_A}/thread/42", f"http://{ONION_A}/offer"}
    assert "„example.de“ auf 1 Onion-Seiten gefunden (Eigene)" in findings_by_title(store)


async def test_tor_search_proxy_down(store, module_ctx, monkeypatch):
    def handler(req):
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(darkweb, "tor_client", lambda s: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    ctx, ent = module_ctx(TorSearch())
    use_settings(ctx, tor_proxy="socks5h://tor:9050")
    await TorSearch().run(ent, ctx)
    assert any("Tor-Proxy erreichbar?" in l["msg"] for l in store.get_logs("scan1"))


# --------------------------------------------------------------------------- IntelX
async def test_intelx(web, store, module_ctx):
    def search(req):
        assert req.headers["x-key"] == "k" and b'"term":"example.de"' in req.content.replace(b" ", b"")
        return httpx.Response(200, json={"id": "sid", "status": 0})

    web.add("https://free.intelx.io/intelligent/search", handler=search)
    web.add("https://free.intelx.io/intelligent/search/result", json={"status": 1, "records": [
        {"systemid": "s1", "name": "forum post example.de", "bucket": "darknet.tor", "bucketh": "Darknet: Tor",
         "date": "2026-09-01T00:00:00Z"},
        {"systemid": "s2", "name": "paste", "bucket": "pastes", "bucketh": "Pastes", "date": "2025-01-01"},
        {"systemid": "s3", "name": "whois", "bucket": "whois", "bucketh": "Whois"}]})
    ctx, ent = module_ctx(IntelX())
    use_settings(ctx, intelx_api_key="k")
    await IntelX().run(ent, ctx)
    assert entity_values(store, "darkweb_mention") == {"intelx:s1", "intelx:s2"}
    assert root_data(store)["intelx"]["total"] == 3
    f = findings_by_title(store)["Domain in Intelligence X: 1 Darknet-, 1 Leak/Paste-Treffer"]
    assert f["severity"] == "high"


@pytest.mark.parametrize("mod", [IntelX, TorSearch])
def test_key_modules_disabled_by_default(mod):
    info = mod().info(make_settings())
    assert info["available"] is False and info["default_enabled"] is False


def test_score_includes_darkweb(store, module_ctx):
    ctx, root = module_ctx(InfostealerDomain())
    ctx.update(root, {"infostealer": {"employees": 4, "users": 0}})
    s = build_summary(store, "scan1")
    assert s["darkweb"]["infostealer"]["employees"] == 4
    assert s["score"] == 8
