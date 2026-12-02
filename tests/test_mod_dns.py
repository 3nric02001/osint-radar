import dns.exception

from app.modules.dns_records import DnsRecords, ReverseDns
from tests.conftest import entity_values, findings_by_title, root_data


def _root_zone(fake_dns):
    fake_dns.set("example.de", "A", ["93.184.216.34"])
    fake_dns.set("example.de", "MX", ["10 example-de.mail.protection.outlook.com."])
    fake_dns.set("example.de", "NS", ["ns1.hoster.net."])
    fake_dns.txt("example.de", "v=spf1 include:spf.protection.outlook.com -all",
                 "MS=ms12345", "atlassian-domain-verification=abc")
    fake_dns.set("example.de", "SOA", ["ns1.hoster.net. hostmaster.example.de. 1 7200 3600 1209600 3600"])


async def test_root_domain_records(fake_dns, store, module_ctx):
    _root_zone(fake_dns)
    ctx, ent = module_ctx(DnsRecords())
    await DnsRecords().run(ent, ctx)

    data = root_data(store)
    assert data["resolves"] is True
    assert data["mail_provider"] == "Microsoft 365 / Exchange Online"
    assert data["saas"] == ["Atlassian", "Microsoft 365"]
    assert set(data["dns"]) == {"A", "MX", "NS", "TXT", "SOA"}
    assert entity_values(store, "ip") == {"93.184.216.34"}
    hosts = {e["value"]: e for e in store.get_entities("scan1", "hostname")}
    assert hosts["example-de.mail.protection.outlook.com"]["data"] == {"role": "mx"}
    assert hosts["ns1.hoster.net"]["in_scope"] is False
    assert {"Microsoft 365 / Exchange Online", "Atlassian", "Microsoft 365"} <= entity_values(store, "technology")
    assert "Kein CAA-Record" in findings_by_title(store)


async def test_caa_present_no_finding(fake_dns, store, module_ctx):
    _root_zone(fake_dns)
    fake_dns.set("example.de", "CAA", ['0 issue "letsencrypt.org"'])
    ctx, ent = module_ctx(DnsRecords())
    await DnsRecords().run(ent, ctx)
    assert "Kein CAA-Record" not in findings_by_title(store)


async def test_subdomain_takeover(fake_dns, store, module_ctx):
    fake_dns.set("shop.example.de", "CNAME", ["oldshop.azurewebsites.net."])
    # Ziel existiert nicht mehr → NXDOMAIN (FakeDNS-Standard)
    ctx, ent = module_ctx(DnsRecords(), "hostname", "shop.example.de")
    await DnsRecords().run(ent, ctx)
    f = findings_by_title(store)["Mögliches Subdomain-Takeover"]
    assert f["severity"] == "high" and f["entity_id"] == "hostname:shop.example.de"
    assert "oldshop.azurewebsites.net" in entity_values(store, "hostname")


async def test_no_takeover_if_target_resolves(fake_dns, store, module_ctx):
    fake_dns.set("shop.example.de", "CNAME", ["shop.azurewebsites.net."])
    fake_dns.set("shop.azurewebsites.net", "A", ["20.1.2.3"])
    ctx, ent = module_ctx(DnsRecords(), "hostname", "shop.example.de")
    await DnsRecords().run(ent, ctx)
    assert findings_by_title(store) == {}


async def test_nxdomain_marks_unresolved(fake_dns, store, module_ctx):
    ctx, ent = module_ctx(DnsRecords(), "hostname", "alt.example.de")
    await DnsRecords().run(ent, ctx)
    (h,) = [e for e in store.get_entities("scan1", "hostname") if e["value"] == "alt.example.de"]
    assert h["data"]["resolves"] is False


async def test_timeouts_are_skipped(fake_dns, store, module_ctx):
    fake_dns.set("www.example.de", "A", dns.exception.Timeout)
    fake_dns.set("www.example.de", "AAAA", ["2001:4860:4860::8888"])
    ctx, ent = module_ctx(DnsRecords(), "hostname", "www.example.de")
    await DnsRecords().run(ent, ctx)
    assert entity_values(store, "ip") == {"2001:4860:4860::8888"}


async def test_ptr(fake_dns, store, module_ctx):
    fake_dns.set("34.216.184.93.in-addr.arpa", "PTR", ["static-34.hoster.net."])
    ctx, ent = module_ctx(ReverseDns(), "ip", "93.184.216.34")
    await ReverseDns().run(ent, ctx)
    (ip,) = store.get_entities("scan1", "ip")
    assert ip["data"]["ptr"] == ["static-34.hoster.net"]
    assert "static-34.hoster.net" in entity_values(store, "hostname")


async def test_nodata_marks_unresolved(fake_dns, store, module_ctx):
    """Name existiert (z. B. nur TXT), aber ohne A/AAAA/CNAME → resolves False."""
    fake_dns.txt("office.example.de", "x")
    ctx, ent = module_ctx(DnsRecords(), "hostname", "office.example.de")
    await DnsRecords().run(ent, ctx)
    (h,) = [e for e in store.get_entities("scan1", "hostname") if e["value"] == "office.example.de"]
    assert h["data"]["resolves"] is False


async def test_dns_outage_does_not_mark_unresolved(fake_dns, store, module_ctx):
    for t in ("A", "AAAA", "CNAME"):
        fake_dns.set("www.example.de", t, dns.exception.Timeout)
    ctx, ent = module_ctx(DnsRecords(), "hostname", "www.example.de")
    await DnsRecords().run(ent, ctx)
    (h,) = [e for e in store.get_entities("scan1", "hostname") if e["value"] == "www.example.de"]
    assert "resolves" not in h["data"]
