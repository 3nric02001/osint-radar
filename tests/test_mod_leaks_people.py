import json

from app.core.models import Entity
from app.modules.correlate import EmailPattern, ascii_name, shape
from app.modules.leaks import HibpDomainBreach, XposedOrNot
from app.modules.people import PeopleExposure, classify_role, org_tokens, parse_profile
from tests.conftest import entity_values, findings_by_title, make_settings, root_data


async def test_hibp_domain(web, store, module_ctx):
    web.add("https://haveibeenpwned.com/api/v3/breaches", json=[
        {"Name": "ExampleShop", "Title": "Example Shop", "BreachDate": "2021-05-01", "PwnCount": 12345,
         "DataClasses": ["Email addresses", "Passwords"]}])
    ctx, ent = module_ctx(HibpDomainBreach())
    await HibpDomainBreach().run(ent, ctx)
    assert entity_values(store, "breach") == {"ExampleShop"}
    f = findings_by_title(store)["Datenleck des eigenen Dienstes: Example Shop"]
    assert "12,345 Konten" in f["detail"]


async def test_xposedornot(web, store, module_ctx):
    web.add("https://api.xposedornot.com/v1/check-email/max@example.de",
            json={"breaches": [["LinkedIn", "Adobe"]]})
    ctx, ent = module_ctx(XposedOrNot(), "email", "max@example.de")
    await XposedOrNot().run(ent, ctx)
    assert entity_values(store, "breach") == {"LinkedIn", "Adobe"}
    assert "max@example.de in 2 Datenlecks" in findings_by_title(store)


async def test_xposedornot_skips_out_of_scope(web, store, module_ctx):
    ctx, ent = module_ctx(XposedOrNot(), "email", "max@gmail.com")
    assert ent.in_scope is False
    await XposedOrNot().run(ent, ctx)
    assert web.requests == []


def test_role_classification():
    assert classify_role("Geschäftsführer") == "Geschäftsführung"
    assert classify_role("Head of IT Security") == "IT-Sicherheit"
    assert classify_role("Leiterin Buchhaltung") == "Finanzen"
    assert classify_role("Systemadministrator") == "IT/Administration"
    assert classify_role("Koch") == "Sonstige"


def test_parse_profile_and_tokens():
    assert parse_profile("Erika Mustermann – Leiterin Buchhaltung – Beispiel GmbH | LinkedIn", "") == \
        ("Erika Mustermann", "Leiterin Buchhaltung – Beispiel GmbH")
    assert parse_profile("Beispiel GmbH: Jobs | LinkedIn", "") is None
    assert org_tokens("Beispiel Holding GmbH & Co. KG") == ["beispiel"]


async def test_people_pseudonymises_by_default(web, store, module_ctx):
    ctx, _ = module_ctx(PeopleExposure())
    ctx.settings = ctx.run.settings = make_settings(searxng_url="http://searx")
    web.add("http://searx/search", json={"results": [
        {"title": "Erika Mustermann – CFO – Beispiel GmbH | LinkedIn",
         "url": "https://de.linkedin.com/in/erika?trk=x", "content": "Beispiel GmbH"},
        {"title": "Fremde Person – CEO – Andere AG | LinkedIn",
         "url": "https://de.linkedin.com/in/fremd", "content": "Andere AG"},
    ]})
    org = ctx.run.emit("organization", "Beispiel GmbH", {}, "betreibt", ctx.parent, "eingabe")
    await PeopleExposure().run(org, ctx)
    (p,) = store.get_entities("scan1", "person")
    assert p["value"].startswith("P-") and "name" not in p["data"]
    assert p["data"]["initials"] == "EM" and p["data"]["pid"] == p["value"]
    (ev,) = p["data"]["evidence"]
    assert ev["source"] == "LinkedIn" and ev["role_category"] == "Geschäftsführung" and ev["confidence"] >= 60
    # Profil-URL enthält den Namen → nicht gespeichert; Suchanfrage zur Reproduktion schon
    assert "url" not in ev and "linkedin.com" in ev["url_note"] and ev["query"].startswith("site:linkedin.com/in")
    assert "Erika" not in json.dumps(p) and "Mustermann" not in json.dumps(p)


def test_name_helpers():
    assert ascii_name("Jürgen") == "juergen" and ascii_name("Šimon") == "simon"
    assert shape("max.mustermann") == "vorname.nachname"
    assert shape("m.mustermann") == "v.nachname"
    assert shape("info") is None


async def test_email_pattern_finalize(store, module_ctx):
    ctx, root = module_ctx(EmailPattern())
    for addr in ("max.mustermann@example.de", "erika.musterfrau@example.de", "info@example.de",
                 "jobs@example.de", "a.b@other.de"):
        ctx.run.emit("email", addr, {}, "found", root, "test")
    await EmailPattern().finalize(ctx)
    data = root_data(store)
    assert data["email_pattern"]["pattern"] == "vorname.nachname@example.de"
    assert data["email_pattern"]["basis"] == 2
    assert sorted(data["functional_mailboxes"]) == ["info@example.de", "jobs@example.de"]
    assert "Vermutetes E-Mail-Schema: vorname.nachname@example.de" in findings_by_title(store)
    # Ohne STORE_PERSON_NAMES keine abgeleiteten Adressen
    assert entity_values(store, "email_candidate") == set()
