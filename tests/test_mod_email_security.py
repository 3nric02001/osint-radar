import dns.resolver
import pytest

from app.modules.email_security import EmailSecurity
from tests.conftest import findings_by_title, root_data

DMARC_OK = "v=DMARC1; p=reject; rua=mailto:dmarc@example.de"


async def run_check(module_ctx):
    ctx, ent = module_ctx(EmailSecurity())
    await EmailSecurity().run(ent, ctx)


async def test_well_configured_domain(fake_dns, store, module_ctx):
    fake_dns.txt("example.de", "v=spf1 include:_spf.google.com -all")
    fake_dns.txt("_dmarc.example.de", DMARC_OK)
    fake_dns.txt("google._domainkey.example.de", "v=DKIM1; k=rsa; p=MIIBIjAN")
    fake_dns.txt("_mta-sts.example.de", "v=STSv1; id=1")
    fake_dns.txt("_smtp._tls.example.de", "v=TLSRPTv1; rua=mailto:tls@example.de")
    await run_check(module_ctx)
    assert findings_by_title(store) == {}
    res = root_data(store)["email_security"]
    assert res["dmarc_policy"] == "reject"
    assert res["dkim_selectors"] == ["google"]
    assert res["mta_sts"] and res["tls_rpt"] and not res["bimi"]


async def test_missing_everything(fake_dns, store, module_ctx):
    await run_check(module_ctx)
    f = findings_by_title(store)
    assert f["Kein SPF-Record"]["severity"] == "high"
    assert f["Kein DMARC-Record"]["severity"] == "high"
    assert f["Kein MTA-STS"]["severity"] == "info"
    assert root_data(store)["email_security"]["dkim_selectors"] == []


@pytest.mark.parametrize("spf,title,sev", [
    ("v=spf1 +all", "SPF erlaubt alle Absender (+all)", "high"),
    ("v=spf1 a mx all", "SPF erlaubt alle Absender (+all)", "high"),     # Bugfix: "all" == "+all"
    ("v=spf1 mx ?all", "SPF neutral (?all)", "medium"),
    ("v=spf1 mx ~all", "SPF Softfail (~all)", "info"),
])
async def test_spf_qualifiers(fake_dns, store, module_ctx, spf, title, sev):
    fake_dns.txt("example.de", spf)
    fake_dns.txt("_dmarc.example.de", DMARC_OK)
    await run_check(module_ctx)
    assert findings_by_title(store)[title]["severity"] == sev


async def test_multiple_spf(fake_dns, store, module_ctx):
    fake_dns.txt("example.de", "v=spf1 -all", "v=spf1 mx -all")
    await run_check(module_ctx)
    assert "Mehrere SPF-Records" in findings_by_title(store)


async def test_dmarc_weak_policy(fake_dns, store, module_ctx):
    fake_dns.txt("example.de", "v=spf1 -all")
    fake_dns.txt("_dmarc.example.de", "v=DMARC1; p=none; pct=50")
    await run_check(module_ctx)
    f = findings_by_title(store)
    assert "DMARC nur im Monitoring (p=none)" in f
    assert "DMARC nur auf 50 % angewendet" in f
    assert "DMARC ohne Reporting (rua)" in f


async def test_dmarc_tag_parsing_tolerates_whitespace_and_case(fake_dns, store, module_ctx):
    """Bugfix: 'P = Reject' oder 'pct = 100' wurden falsch interpretiert."""
    fake_dns.txt("example.de", "v=spf1 -all")
    fake_dns.txt("_dmarc.example.de", "v=DMARC1;P = Reject ; pct = 100; RUA=mailto:d@example.de")
    await run_check(module_ctx)
    assert root_data(store)["email_security"]["dmarc_policy"] == "reject"
    assert not any("DMARC" in t for t in findings_by_title(store))


async def test_unreachable_dns_produces_no_false_findings(fake_dns, store, module_ctx):
    fake_dns.set("example.de", "TXT", dns.resolver.NoNameservers)
    await run_check(module_ctx)
    assert findings_by_title(store) == {}
    assert any("DNS nicht erreichbar" in l["msg"] for l in store.get_logs("scan1"))
