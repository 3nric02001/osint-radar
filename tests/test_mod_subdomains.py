from app.modules.passive_subdomains import CertSpotter, CrtSh, HackerTarget, Otx
from tests.conftest import entity_values, findings_by_title, root_data

CRT_ROWS = [
    {"issuer_name": "C=US, O=Let's Encrypt, CN=R3", "name_value": "www.example.de\n*.example.de"},
    {"issuer_name": "C=US, O=Let's Encrypt, CN=R11", "name_value": "MAIL.example.de"},
    {"issuer_name": "C=BE, O=GlobalSign nv-sa, CN=GlobalSign", "name_value": "vpn.example.de\nadmin@example.de"},
    {"issuer_name": "C=US, O=Let's Encrypt, CN=R3", "name_value": "example.de.evil.com"},
]


async def test_crtsh(web, store, module_ctx):
    web.add("https://crt.sh/", json=CRT_ROWS)
    ctx, ent = module_ctx(CrtSh())
    await CrtSh().run(ent, ctx)

    (req,) = web.calls("crt.sh")
    assert req.url.params["q"] == "%.example.de" and req.url.params["output"] == "json"
    hosts = {e["value"]: e["in_scope"] for e in store.get_entities("scan1", "hostname")}
    assert hosts == {"www.example.de": True, "mail.example.de": True, "vpn.example.de": True,
                     "example.de.evil.com": False}
    # *.example.de wird zur Root-Domain gefaltet, E-Mail-Adresse verworfen
    assert entity_values(store, "domain") == {"example.de"}
    ct = root_data(store)["ct"]
    assert ct["certificates"] == 4
    assert ct["issuers"][0] == ["Let's Encrypt", 3]


async def test_crtsh_http_error_logs_warning(web, store, module_ctx):
    web.add("https://crt.sh/", status=502)
    ctx, ent = module_ctx(CrtSh())
    await CrtSh().run(ent, ctx)
    assert any(l["level"] == "warn" and "502" in l["msg"] for l in store.get_logs("scan1"))
    assert store.get_entities("scan1", "hostname") == []


async def test_certspotter(web, store, module_ctx):
    web.add("https://api.certspotter.com/v1/issuances",
            json=[{"dns_names": ["a.example.de", "*.example.de"]}, {"dns_names": ["b.example.de"]}])
    ctx, ent = module_ctx(CertSpotter())
    await CertSpotter().run(ent, ctx)
    assert entity_values(store, "hostname") == {"a.example.de", "b.example.de"}


async def test_hackertarget(web, store, module_ctx):
    web.add("https://api.hackertarget.com/hostsearch/",
            text="www.example.de,93.184.216.34\nmail.example.de,93.184.216.35\nfremd.com,1.1.1.1\n")
    ctx, ent = module_ctx(HackerTarget())
    await HackerTarget().run(ent, ctx)
    ips = {e["value"]: e["in_scope"] for e in store.get_entities("scan1", "ip")}
    assert ips == {"93.184.216.34": True, "93.184.216.35": True, "1.1.1.1": False}


async def test_hackertarget_quota(web, store, module_ctx):
    web.add("https://api.hackertarget.com/hostsearch/", text="API count exceeded - Increase Quota")
    ctx, ent = module_ctx(HackerTarget())
    await HackerTarget().run(ent, ctx)
    assert store.get_entities("scan1", "hostname") == []
    assert any("API count exceeded" in l["msg"] for l in store.get_logs("scan1"))


async def test_otx(web, store, module_ctx):
    base = "https://otx.alienvault.com/api/v1/indicators/domain/example.de"
    web.add(f"{base}/passive_dns", json={"passive_dns": [
        {"hostname": "www.example.de", "address": "93.184.216.34", "record_type": "A"},
        {"hostname": "mx.example.de", "address": "mail.provider.com", "record_type": "CNAME"},
        {"hostname": "other.com", "address": "1.1.1.1", "record_type": "A"},
    ]})
    web.add(f"{base}/general", json={"pulse_info": {"count": 2}})
    ctx, ent = module_ctx(Otx())
    await Otx().run(ent, ctx)
    assert entity_values(store, "ip") == {"93.184.216.34"}
    assert "Domain in 2 OTX-Threat-Pulses erwähnt" in findings_by_title(store)
