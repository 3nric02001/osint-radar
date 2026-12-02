"""Personen-Zuordnung: Präzision mit realistischen Treffern (Namensvettern, Ex-Mitarbeitende, Firmen mit
ähnlichem Namen), Zusammenführung mehrerer Quellen, Evidenz und Datenschutz."""
import json
import pathlib

import pytest
from fastapi.testclient import TestClient

from app.core import attribution as att
from app.core.engine import ModuleContext
from app.core.report import build_summary
from app.modules.correlate import EmailPattern
from app.modules.people import PeopleExposure, pseudonym, record_person
from tests.conftest import findings_by_title, make_settings

FIXTURE = json.loads((pathlib.Path(__file__).parent / "fixtures" / "people_search_muster_ag.json").read_text())
ORG = att.OrgProfile.build(FIXTURE["org"], FIXTURE["domain"])
SETTINGS = make_settings()


def _decide(res) -> bool:
    a = att.assess_profile(ORG, res["title"], res["content"], res["url"])
    return bool(a) and att.verdict(a.confidence, SETTINGS) == "confirmed"


def _legacy_decide(res) -> bool:
    """Bisherige Logik: Kernbegriff des Firmennamens irgendwo in Titel/Snippet."""
    from app.modules.people import parse_profile
    text = f"{res['title']} {res['content']}".lower()
    return all(t in text for t in ["muster"]) and parse_profile(res["title"], res["content"]) is not None


def _metrics(decide):
    tp = sum(1 for r in FIXTURE["results"] if r["truth"] and decide(r))
    fp = sum(1 for r in FIXTURE["results"] if not r["truth"] and decide(r))
    fn = sum(1 for r in FIXTURE["results"] if r["truth"] and not decide(r))
    return tp / max(tp + fp, 1), tp / max(tp + fn, 1), fp


# --------------------------------------------------------------------------- Präzision messbar
def test_precision_and_recall_on_realistic_fixture():
    precision, recall, fp = _metrics(_decide)
    assert precision == 1.0, f"Falsch zugeordnet: {fp}"
    assert recall >= 0.9
    legacy_precision, _, legacy_fp = _metrics(_legacy_decide)
    assert legacy_fp >= 8 and legacy_precision < 0.6   # Vorher: jeder zweite Treffer falsch


@pytest.mark.parametrize("title,content,flag", [
    ("Thomas Müller – Geschäftsführer – Muster Immobilien GmbH | LinkedIn", "", "homonym_org"),
    ("Anna Berg – Vertrieb – Muster GmbH | LinkedIn", "Erfahrung: Muster GmbH", "homonym_org"),
    ("Klaus Brandt – Sales – Andere GmbH | LinkedIn", "ehemals Muster AG (2012 bis 2018)", "former"),
    ("Sabine Klein – PL – Andere GmbH | LinkedIn", "Erfahrung: Andere GmbH · Ausbildung: Muster AG", "education"),
    ("Frank Richter – KAM – Lieferant GmbH | LinkedIn", "Betreut Kunden wie die Muster AG", "other_employer"),
])
def test_false_associations_are_recognised_and_explained(title, content, flag):
    a = att.assess_profile(ORG, title, content)
    assert flag in a.flags and att.verdict(a.confidence, SETTINGS) == "discarded"
    assert any(r["points"] < 0 for r in a.reasons)


def test_former_employee_in_title_stays_unconfirmed():
    a = att.assess_profile(ORG, "Paul Schmidt – Ex-CFO Muster AG – Interim-Manager | LinkedIn", "")
    assert "former" in a.flags and att.verdict(a.confidence, SETTINGS) == "unconfirmed"


def test_name_containing_org_word_is_not_an_association():
    org = att.OrgProfile.build("Müller AG", "mueller-ag.de")
    a = att.assess_profile(org, "Thomas Müller – Elektriker | LinkedIn", "Thomas Müller ist Elektriker in Kiel")
    assert a.confidence == 0
    b = att.assess_profile(org, "Eva Roth – Einkauf – Müller AG | LinkedIn", "")
    assert att.verdict(b.confidence, SETTINGS) == "confirmed"


def test_reasons_sum_to_confidence():
    a = att.assess_profile(ORG, FIXTURE["results"][0]["title"], FIXTURE["results"][0]["content"])
    assert a.confidence == sum(r["points"] for r in a.reasons) == 75
    assert "Arbeitgeber-Feld" in a.reasons[0]["text"]


def test_threshold_is_configurable():
    a = att.assess_profile(ORG, "Petra Lang – Teamassistenz | LinkedIn", "Kontakt: p.lang@muster-ag.de")
    assert att.verdict(a.confidence, make_settings()) == "unconfirmed"
    assert att.verdict(a.confidence, make_settings(person_min_confidence=40)) == "confirmed"
    assert att.verdict(a.confidence, make_settings(person_discard_below=90, person_min_confidence=95)) == "discarded"


# --------------------------------------------------------------------------- Normalisierung
def test_org_normalisation():
    p = att.OrgProfile.build("Müller & Söhne GmbH & Co. KG", "mueller-soehne.de")
    assert p.core == ["mueller", "soehne"] and p.legal == "gmbh co kg"
    assert p.match("Erfahrung: Müller und Söhne GmbH & Co KG").level == "legal"
    assert p.match("MÜLLER & SÖHNE").level == "core"
    assert p.match("kontakt@mueller-soehne.de").level == "domain"
    assert p.match("Müller & Söhne Logistik GmbH").conflict
    assert att.OrgProfile.build("Muster AG").match("Muster Aktiengesellschaft").level == "legal"
    assert att.OrgProfile.build("Data GmbH").generic and not ORG.generic
    assert ORG.search_variants() == ["Muster AG", "Muster"]


def test_name_normalisation_and_keys():
    assert att.canonical_key("Dr. Jürgen M. Müller") == att.canonical_key("Juergen Mueller") == "juergen mueller"
    assert att.canonical_key("Erika Maria Mustermann") == "erika mustermann"
    assert att.canonical_key("Karl von der Heide") == "karl von der heide"
    assert att.display_name("Dr. Erika Mustermann, MBA") == "Erika Mustermann"
    assert {"juergen.mueller", "j.mueller", "jmueller"} <= att.local_part_candidates("Jürgen Müller")


def test_mask_text():
    out = att.mask_text("Erika Mustermann – CFO, erika.mustermann@muster-ag.de linkedin.com/in/erika-m",
                        ["Erika Mustermann"])
    assert "Erika" not in out and "Mustermann" not in out and "erika" not in out
    assert out.startswith("E. M. – CFO") and "linkedin.com/in/…" in out


# --------------------------------------------------------------------------- Modul + Konsolidierung
def _search_mock(web, results):
    def handler(req):
        import httpx
        return httpx.Response(200, json={"results": results if req.url.params.get("pageno") == "1" else []})
    web.add("http://searx/search", handler=handler)


async def _run_people(web, store, module_ctx, **settings):
    ctx, _ = module_ctx(PeopleExposure())
    ctx.settings = ctx.run.settings = make_settings(searxng_url="http://searx", **settings)
    _search_mock(web, [{"title": r["title"], "url": r["url"], "content": r["content"]} for r in FIXTURE["results"]])
    org = ctx.run.emit("organization", "Muster AG", {}, "betreibt", ctx.parent, "eingabe")
    await PeopleExposure().run(org, ctx)
    return ctx, org


async def test_people_module_only_keeps_associated_hits(web, store, module_ctx):
    ctx, org = await _run_people(web, store, module_ctx)
    persons = store.get_entities("scan1", "person")
    statuses = Counter_by(persons)
    assert statuses["confirmed"] == 10 and statuses["unconfirmed"] == 2   # Ex-Mitarbeitende (Paul Schmidt, Stefan Koch)
    stats = store.get_entity("scan1", "organization:muster ag") or store.get_entities("scan1", "organization")[0]
    search = stats["data"]["people_search"]
    assert search["discarded"] >= 10 and "anderes Unternehmen gleichen Namens" in search["discard_reasons"]
    # Namensvetterin „Erika Mustermann“ (Lehrerin in Kiel) wurde verworfen, aber am Treffer vermerkt
    erika = next(p for p in persons if p["value"] == pseudonym(ctx, "Erika Mustermann"))
    assert erika["data"]["homonym_hits"] == 1 and len(erika["data"]["evidence"]) == 1


def Counter_by(persons):
    from collections import Counter
    return Counter(p["data"].get("status") or att.verdict(max(e["confidence"] for e in p["data"]["evidence"]),
                                                            SETTINGS) for p in persons)


async def test_evidence_is_complete_and_pseudonymised(web, store, module_ctx):
    ctx, _ = await _run_people(web, store, module_ctx)
    erika = store.get_entity("scan1", "person:" + pseudonym(ctx, "Erika Mustermann"))
    (ev,) = erika["data"]["evidence"]
    assert ev["source"] == "LinkedIn" and ev["module"] == "people" and ev["kind"] == "profile_index"
    assert ev["seen"].startswith("20") and ev["query"] == 'site:linkedin.com/in "Muster AG"'
    assert ev["title"].startswith("E. M. – CFO – Muster AG") and "Erfahrung: Muster AG" in ev["snippet"]
    assert ev["employer"] == "Muster AG" and ev["decision"] == "confirmed" and ev["reasons"]
    assert "url" not in ev and "linkedin.com" in ev["url_note"]
    imp = ModuleContext(ctx.run, type("M", (), {"name": "org_web"})(), None)
    record_person(imp, "Hans Vogt", att.assess_imprint(), basis="imprint", source="Impressum", url="u",
                  snippet="Vorstand: Hans Vogt, Dr. Erika Mustermann", other_names=["Erika Mustermann"])
    raw = json.dumps(store.get_entities("scan1", "person"), ensure_ascii=False)
    assert "Vorstand: H. V., Dr. E. M." in raw
    for name in ("Erika", "Mustermann", "Jonas", "Weber", "erika-mustermann", "Vogt"):
        assert name not in raw


async def test_evidence_with_names_keeps_url(web, store, module_ctx):
    await _run_people(web, store, module_ctx, store_person_names=True)
    erika = store.get_entity("scan1", "person:Erika Mustermann")
    ev = erika["data"]["evidence"][0]
    assert ev["url"] == "https://de.linkedin.com/in/erika-mustermann-1a2b" and ev["title"].startswith("Erika")
    assert store.get_entity("scan1", "person:Jürgen Müller-Lüdenscheidt")


async def test_consolidation_merges_sources_and_emails(web, store, module_ctx):
    ctx, org = await _run_people(web, store, module_ctx)
    root = ctx.entity("domain", "example.de")
    # Gleiche Person aus Impressum (andere Schreibweise) und Dokument-Metadaten
    imp = ModuleContext(ctx.run, type("M", (), {"name": "org_web"})(), org)
    record_person(imp, "Dr. Erika Mustermann", att.assess_imprint(), basis="imprint", source="Impressum",
                  url="https://example.de/impressum", snippet="Vorstand: Dr. Erika Mustermann", parent=org)
    # Lena Hoffmann: Firmenadresse passt zum Namen
    ctx.run.emit("email", "lena.hoffmann@example.de", {"breaches": ["Adobe"]}, "found", root, "test")
    # Petra Lang ohne Treffer → bleibt unbestätigt? hier: Suchtreffer enthält Erfahrung → bestätigt
    actx = ModuleContext(ctx.run, att.MODULE, None)
    ctx.run.root = "example.de"
    stats = att.consolidate(actx)
    att.exposure_finding(actx)
    assert stats["confirmed"] == 10 and stats["unconfirmed"] == 2

    erika = store.get_entity("scan1", "person:" + pseudonym(ctx, "Erika Mustermann"))
    d = erika["data"]
    assert len(d["evidence"]) == 2 and d["sources"] == ["Impressum", "LinkedIn"]
    assert d["confidence"] == 100 and d["status"] == "confirmed" and d["platform"] == "Impressum"
    assert any("Unabhängig bestätigt durch Suchindex" in r["text"] for r in d["reasons"])
    # Namensvetterin wäre nur bei reinem Suchindex-Beleg ein Abzug – das Impressum ist amtlich
    assert not any("Namensvetter" in r["text"] for r in d["reasons"])
    max_b = store.get_entity("scan1", "person:" + pseudonym(ctx, "Max Beispiel"))["data"]
    assert max_b["confidence"] == 65 and max_b["status"] == "confirmed"
    assert d["role_category"] == "Geschäftsführung" and "match_keys" not in d

    lena = store.get_entity("scan1", "person:" + pseudonym(ctx, "Lena Hoffmann"))
    assert lena["data"]["linked_emails"] == 1
    assert any(n["value"] == "lena.hoffmann@example.de" and n["label"] == "uses_email"
               for n in store.get_neighbors("scan1", lena["id"]))
    rels = {(r["src"], r["label"]) for r in store.get_relations("scan1") if r["dst"] == lena["id"]}
    assert rels == {(org.id, "employee_of")}
    paul = store.get_entity("scan1", "person:" + pseudonym(ctx, "Paul Schmidt"))
    assert {r["label"] for r in store.get_relations("scan1") if r["dst"] == paul["id"]} == {"possibly_employee_of"}

    f = findings_by_title(store)["10 Personen öffentlich mit Firmenbezug auffindbar"]
    assert f["evidence"]["Unbestätigte Treffer"] == 2 and f["evidence"]["Verworfene Suchtreffer"] >= 10
    s = build_summary(store, "scan1")["people"]
    assert s["total"] == 10 and s["unconfirmed"] == 2 and s["avg_confidence"] >= 60


async def test_email_schema_and_candidates_only_from_confirmed(web, store, module_ctx):
    ctx, org = await _run_people(web, store, module_ctx, store_person_names=True)
    ctx.run.root = "example.de"
    att.consolidate(ModuleContext(ctx.run, att.MODULE, None))
    await EmailPattern().finalize(ModuleContext(ctx.run, EmailPattern(), None))
    cands = {e["value"] for e in store.get_entities("scan1", "email_candidate")}
    assert cands == set()   # ohne persönliche Adressen kein Schema → keine Kandidaten
    root = ctx.entity("domain", "example.de")
    ctx.run.emit("email", "erika.mustermann@example.de", {}, "found", root, "test")
    await EmailPattern().finalize(ModuleContext(ctx.run, EmailPattern(), None))
    cands = {e["value"] for e in store.get_entities("scan1", "email_candidate")}
    assert "jonas.weber@example.de" in cands and "paul.schmidt@example.de" not in cands


async def test_doc_author_needs_corroboration():
    org = att.OrgProfile.build("Muster AG", "muster-ag.de")
    assert att.verdict(att.assess_doc_author(org, "", True).confidence, SETTINGS) == "unconfirmed"
    assert att.verdict(att.assess_doc_author(org, "Muster AG", True).confidence, SETTINGS) == "confirmed"
    a = att.assess_doc_author(org, "Werbeagentur Kreativ GmbH", True)
    assert "other_employer" in a.flags and att.verdict(a.confidence, SETTINGS) == "discarded"


async def test_full_scan_runs_consolidation(web, store, settings, http):
    """Engine: Konsolidierung läuft automatisch, Graph-Kanten und Finding nur für bestätigte Personen."""
    from tests.conftest import make_run
    _search_mock(web, [{"title": r["title"], "url": r["url"], "content": r["content"]} for r in FIXTURE["results"]])
    run = make_run(store, make_settings(searxng_url="http://searx"), root="muster-ag.de", org="Muster AG",
                   modules={"people": PeopleExposure()}, http=http)
    await run.run()
    persons = store.get_entities(run.scan_id, "person")
    assert sum(p["data"]["status"] == "confirmed" for p in persons) == 10
    assert all("confidence" in p["data"] and p["data"]["reasons"] for p in persons)
    assert "10 Personen öffentlich mit Firmenbezug auffindbar" in findings_by_title(store, run.scan_id)
    erika = next(p for p in persons if p["data"].get("homonym_hits"))
    assert any("Namensvetter" in r["text"] for r in erika["data"]["reasons"])
    assert erika["data"]["confidence"] == 65


# --------------------------------------------------------------------------- API
def test_person_detail_api(monkeypatch, tmp_path):
    from app import main
    from app.core.models import Entity
    monkeypatch.setattr(main.settings, "auth_mode", "none")
    monkeypatch.setattr(main.settings, "db_path", str(tmp_path / "api.db"))
    with TestClient(main.app) as client:
        st = main.app.state.store
        st.create_scan("s1", "muster-ag.de", "Muster AG", "Test", {"modules": [], "max_depth": 1})
        data = {"pid": "P-abc", "initials": "EM", "status": "confirmed", "confidence": 80,
                "evidence": [{"kind": "imprint", "source": "Impressum", "confidence": 90}], "match_keys": ["x"]}
        st.upsert_entity("s1", Entity("person", "P-abc", data))
        st.upsert_entity("s1", Entity("email", "erika.mustermann@muster-ag.de", {"breaches": ["Adobe"]}))
        st.add_relation("s1", "person:P-abc", "email:erika.mustermann@muster-ag.de", "uses_email", "t")
        r = client.get("/api/scans/s1/people/P-abc")
        assert r.status_code == 200
        d = r.json()
        assert d["entity"]["data"]["confidence"] == 80 and "match_keys" not in d["entity"]["data"]
        assert d["emails"] == [{"address": "e***@muster-ag.de", "leaks": ["Adobe"], "infostealer": 0}]
        assert d["thresholds"] == {"confirm": 60, "discard": 25}
        assert client.get("/api/scans/s1/people/P-none").status_code == 404
        st.delete_scan("s1")


# --------------------------------------------------------------------------- Personen-Check
def test_person_check_mention_assessment():
    org = att.org_for_email("erika.mustermann@muster-ag.de")
    kw = {"email": "erika.mustermann@muster-ag.de", "name": "Erika Mustermann", "org": org}
    same = att.assess_mention(title="Erika Mustermann – CFO – Muster AG | LinkedIn", snippet="", url="u", **kw)
    namesake = att.assess_mention(title="Erika Mustermann – Lehrerin – Grundschule Kiel | LinkedIn",
                                  snippet="Erfahrung: Land Schleswig-Holstein", url="u", **kw)
    other = att.assess_mention(title="Erika Mustermann – Andere GmbH | XING", snippet="", url="u", **kw)
    by_mail = att.assess_mention(title="Vortrag", snippet="Kontakt: erika.mustermann@muster-ag.de", url="u", **kw)
    assert att.verdict(same.confidence, SETTINGS) == "confirmed"
    assert att.verdict(namesake.confidence, SETTINGS) == "unconfirmed"
    assert "other_employer" in other.flags and other.confidence < 25
    assert by_mail.confidence >= 70
    assert att.org_for_email("erika@gmail.com") is None
