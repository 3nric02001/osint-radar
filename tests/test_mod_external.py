"""Module mit externen Programmen: typosquat (dnstwist), doc_metadata (exiftool), theharvester.

Die Programme werden nicht aufgerufen: app.core.tools.run_tool wird gemockt. Nur der Test mit
echtem exiftool läuft, wenn exiftool installiert ist (lokal/Docker), und ist sonst übersprungen.
"""
from __future__ import annotations

import json
import shutil
import sys
import zipfile

import httpx
import pytest

from app.core import tools
from app.core.engine import ModuleContext
from app.modules.doc_metadata import DocumentMetadata, account_format, classify_author, extract
from app.modules.theharvester import TheHarvester, split_host
from app.modules.typosquat import Typosquatting, parse_dnstwist
from tests.conftest import entity_values, findings_by_title, make_settings, root_data


class FakeTool:
    """Ersetzt run_tool: merkt sich Aufrufe, liefert vorbereitete Ausgabe (oder ruft eine Funktion auf)."""

    def __init__(self, stdout="", returncode=0, stderr="", side_effect=None):
        self.calls: list[list[str]] = []
        self.result = tools.ToolResult(returncode, stdout, stderr)
        self.side_effect = side_effect

    async def __call__(self, args, timeout, cwd=None):
        self.calls.append(list(args))
        if self.side_effect:
            self.side_effect(args)
        return self.result


def logs(store, level=None):
    return [l["msg"] for l in store.get_logs("scan1") if level is None or l["level"] == level]


# --------------------------------------------------------------------------- typosquat
DNSTWIST_OUT = [
    {"fuzzer": "*original", "domain": "example.de", "dns_a": ["93.184.216.34"],
     "dns_ns": ["ns1.provider.de"], "dns_mx": ["mx.provider.de"]},
    {"fuzzer": "omission", "domain": "exmple.de", "dns_a": ["198.51.100.7"], "dns_mx": ["mail.bad-host.ru"]},
    {"fuzzer": "homoglyph", "domain": "examp1e.de", "dns_a": ["198.51.100.8"]},
    {"fuzzer": "tld-swap", "domain": "example.com", "dns_ns": ["ns1.provider.de"], "dns_a": ["93.184.216.34"]},
    {"fuzzer": "addition", "domain": "examplee.de", "dns_a": ["!ServFail"]},
]


def test_parse_dnstwist_marks_own_registrations():
    original, variants = parse_dnstwist(DNSTWIST_OUT)
    assert original["ns"] == {"ns1.provider.de"}
    by = {v["domain"]: v for v in variants}
    assert set(by) == {"exmple.de", "examp1e.de", "example.com"}  # ServFail-only fällt raus
    assert by["example.com"]["own_infrastructure"] is True
    assert by["exmple.de"]["own_infrastructure"] is False and by["exmple.de"]["mx"] == ["mail.bad-host.ru"]
    # Ohne Original-Eintrag (z. B. mit --fuzzers) gilt nichts als eigene Registrierung
    _, variants = parse_dnstwist(DNSTWIST_OUT[1:])
    assert not any(v["own_infrastructure"] for v in variants)


async def test_typosquat_findings_and_scope(monkeypatch, store, module_ctx):
    fake = FakeTool(json.dumps(DNSTWIST_OUT))
    monkeypatch.setattr(tools, "run_tool", fake)
    ctx, ent = module_ctx(Typosquatting())
    await Typosquatting().run(ent, ctx)

    args = fake.calls[0]
    assert args[0] == "dnstwist" and args[-1] == "example.de" and "--registered" in args
    assert not {"--mxcheck", "-m", "--banners", "--lsh", "--phash"} & set(args)  # nichts Aktives

    lookalikes = {e["value"]: e for e in store.get_entities("scan1", "domain") if "lookalike" in e["data"]}
    assert set(lookalikes) == {"exmple.de", "examp1e.de", "example.com"}
    assert not any(e["in_scope"] for e in lookalikes.values())  # gespeichert, aber nicht expandiert

    f = findings_by_title(store)
    assert f["Lookalike-Domain mit Mailserver: exmple.de"]["severity"] == "medium"
    assert "Lookalike-Domain mit Mailserver: example.com" not in f
    summary = f["2 registrierte Lookalike-Domains"]
    assert "1 weitere" in summary["detail"] and "Defensiv" in summary["detail"]
    assert root_data(store)["typosquatting"] == {"registered": 3, "foreign": 2, "with_mx": 1,
                                                 "own_infrastructure": 1}


async def test_typosquat_only_root_and_errors(monkeypatch, store, module_ctx):
    fake = FakeTool("", returncode=2, stderr="dnstwist: error: kaputt")
    monkeypatch.setattr(tools, "run_tool", fake)
    mod = Typosquatting()
    ctx, root = module_ctx(mod)
    sub = ctx.run.emit("domain", "sub.example.de", {}, "test", root, "test")
    await mod.run(sub, ModuleContext(ctx.run, mod, sub))
    assert fake.calls == []
    await mod.run(root, ctx)
    assert any("dnstwist fehlgeschlagen" in m and "kaputt" in m for m in logs(store, "warn"))


# --------------------------------------------------------------------------- theHarvester
HARVEST = {
    "hosts": ["www.example.de:93.184.216.34", "mail.example.de", "WWW.example.de", "vpn.example.de:10.0.0.1",
              "cdn.fremd.com:1.1.1.1", "dev.example.de:2a00:1450:4001::1"],
    "emails": ["Info@Example.de", "someone@gmail.com"],
    "interesting_urls": ["https://www.example.de/login", "https://fremd.com/x"],
    "linkedin_people": ["Erika Mustermann - CFO"], "twitter_people": ["@max"],
}


def harvester_writes(data):
    def side_effect(args):
        out = args[args.index("-f") + 1]
        with open(out + ".json", "w", encoding="utf-8") as fh:
            json.dump(data, fh)
    return side_effect


def test_split_host():
    assert split_host("a.example.de:1.2.3.4") == ("a.example.de", "1.2.3.4")
    assert split_host("a.example.de") == ("a.example.de", "")
    assert split_host("a.example.de:2a00:1450:4001::1") == ("a.example.de", "2a00:1450:4001::1")


async def test_theharvester_dedup_scope_and_privacy(monkeypatch, store, module_ctx):
    fake = FakeTool(side_effect=harvester_writes(HARVEST))
    monkeypatch.setattr(tools, "run_tool", fake)
    monkeypatch.setenv("THEHARVESTER_SOURCES", "crtsh, rapiddns")
    ctx, ent = module_ctx(TheHarvester())
    ctx.run.emit("hostname", "www.example.de", {"sources": ["subfinder"]}, "subfinder", ent, "subfinder")
    await TheHarvester().run(ent, ctx)

    args = fake.calls[0]
    assert args[:3] == ["theHarvester", "-d", "example.de"]
    assert args[args.index("-b") + 1] == "crtsh,rapiddns"

    assert entity_values(store, "hostname") == {"www.example.de", "mail.example.de", "vpn.example.de",
                                                "dev.example.de"}
    www = next(e for e in store.get_entities("scan1", "hostname") if e["value"] == "www.example.de")
    assert www["data"]["sources"] == ["subfinder", "theHarvester"]  # zusammengeführt, nicht doppelt
    ips = {e["value"]: e for e in store.get_entities("scan1", "ip")}
    assert ips["93.184.216.34"]["in_scope"] and ips["2a00:1450:4001::1"]["in_scope"]
    assert not ips["10.0.0.1"]["in_scope"]  # private IP wird nicht expandiert
    assert "1.1.1.1" not in ips
    assert entity_values(store, "email") == {"info@example.de"}
    assert entity_values(store, "url") == {"https://www.example.de/login"}
    assert store.get_entities("scan1", "person") == []
    (msg,) = [m for m in logs(store) if m.startswith("theHarvester:")]
    assert "3 neue + 1 bekannte Hosts" in msg and "2 Personeneinträge verworfen" in msg
    assert "1 Hosts außerhalb des Scopes" in msg


async def test_theharvester_without_output(monkeypatch, store, module_ctx):
    monkeypatch.setattr(tools, "run_tool", FakeTool(returncode=1, stdout="[!] Invalid source."))
    ctx, ent = module_ctx(TheHarvester())
    await TheHarvester().run(ent, ctx)
    assert any("ohne Ergebnisdatei" in m and "Invalid source" in m for m in logs(store, "warn"))


# --------------------------------------------------------------------------- Dokument-Metadaten
EXIF = {
    "SourceFile": "/tmp/x/dokument.docx", "FileType": "DOCX", "Title": "Preisliste",
    "Creator": "Mustermann, Erika", "LastModifiedBy": "CORP\\jdoe", "Manager": "Administrator",
    "CreateDate": "2023:01:05 10:00:00Z", "ModifyDate": "2024:02:01 09:00:00Z",
    "Template": "\\\\fs01.corp.local\\Vorlagen\\Brief.dotx", "Application": "Microsoft Office Word",
    "AppVersion": 16.0, "Company": "Beispiel GmbH",
    "Hyperlinks": ["C:\\Users\\max.muster\\Desktop\\Entwurf.docx"],
}
PDF_EXIF = {"FileType": "PDF", "Author": "Erika Mustermann", "Creator": "Microsoft® Word für Microsoft 365",
            "Producer": "Microsoft® Word für Microsoft 365"}


def test_classify_author_and_formats():
    assert classify_author("Erika Mustermann") == ("person", "Erika Mustermann", "")
    assert classify_author("Mustermann, Erika") == ("person", "Erika Mustermann", "")
    assert classify_author("CORP\\jdoe") == ("account", "jdoe", "CORP")
    assert classify_author("Microsoft Office User") is None
    assert classify_author("12345") is None
    assert account_format("max.muster") == "vorname.nachname"
    assert account_format("jdoe") == "Kürzel (4)"
    assert account_format("ab1234") == "Buchstaben+Ziffern"


def test_extract_whitelists_fields():
    info = extract(EXIF)
    assert info["authors"] == ["Mustermann, Erika", "CORP\\jdoe", "Administrator"]
    assert info["software"] == ["Microsoft Office Word 16.0"]
    assert info["unc_hosts"] == ["fs01.corp.local"]
    assert info["path_users"] == ["max.muster"]
    assert "Title" not in json.dumps(info)  # nur Positivliste
    pdf = extract(PDF_EXIF)  # PDF: Creator ist das Programm, nicht der Autor
    assert pdf["authors"] == ["Erika Mustermann"]
    assert pdf["software"] == ["Microsoft® Word für Microsoft 365"]


@pytest.fixture
def exif(monkeypatch):
    fake = FakeTool(json.dumps([EXIF]))
    monkeypatch.setattr(tools, "run_tool", fake)
    return fake


def doc_ctx(module_ctx, url="https://www.example.de/files/preise.docx", **data):
    return module_ctx(DocumentMetadata(), "document", url, **data)


async def test_doc_metadata_pseudonymised(web, store, module_ctx, exif):
    web.add("https://www.example.de/files/preise.docx", text="PK-fake-docx")
    mod = DocumentMetadata()
    ctx, ent = doc_ctx(module_ctx)
    await mod.run(ent, ctx)

    args = exif.calls[0]
    assert args[:2] == ["exiftool", "-json"] and args[-1].endswith("/dokument.docx")
    (p,) = store.get_entities("scan1", "person")
    assert p["value"].startswith("P-") and p["data"]["initials"] == "EM" and "name" not in p["data"]
    (ev,) = p["data"]["evidence"]
    assert ev["kind"] == "doc_author" and ev["source"] == "Dokument-Metadaten" and ev["confidence"] == 40
    assert ev["url"] == ent.value and ev["decision"] == "unconfirmed"
    doc = store.get_entities("scan1", "document")[0]["data"]
    meta = doc["meta"]
    assert doc["meta_status"] == "ok" and meta["ad_domains"] == ["CORP"] and meta["persons"] == 1
    assert {a["format"] for a in meta["accounts"]} == {"Kürzel (4)", "vorname.nachname"}
    assert all(a["id"].startswith("P-") for a in meta["accounts"])
    raw = json.dumps(store.get_entities("scan1"))
    assert "jdoe" not in raw and "Mustermann" not in raw and "max.muster" not in raw
    assert "Microsoft Office Word 16.0" in entity_values(store, "technology")

    await mod.finalize(ModuleContext(ctx.run, mod, None))
    f = findings_by_title(store)
    assert f["Benutzerkennungen in Dokument-Metadaten"]["severity"] == "medium"
    assert "CORP" in f["Benutzerkennungen in Dokument-Metadaten"]["detail"]
    assert "fs01.corp.local" in f["Interne Servernamen in Dokument-Metadaten"]["detail"]
    summary = f["1 öffentliche Dokumente mit auswertbaren Metadaten"]
    assert summary["severity"] == "low" and "2023–2024" in summary["detail"]
    assert root_data(store)["document_metadata"]["accounts"] == 2


async def test_doc_metadata_with_names(web, store, module_ctx, exif):
    web.add("https://www.example.de/files/preise.docx", text="PK-fake-docx")
    ctx, ent = doc_ctx(module_ctx)
    ctx.settings = make_settings(store_person_names=True)
    await DocumentMetadata().run(ent, ctx)
    assert entity_values(store, "person") == {"Erika Mustermann"}
    assert set(store.get_entities("scan1", "document")[0]["data"]["meta"]["accounts"]) == {"jdoe", "max.muster"}


async def test_doc_metadata_scope_and_limits(web, store, module_ctx, exif, monkeypatch):
    mod = DocumentMetadata()
    # fremder Host → kein Download
    ctx, ent = doc_ctx(module_ctx, "https://cdn.fremd.com/a.pdf")
    await mod.run(ent, ctx)
    # zu groß (Content-Length) → abgebrochen, Status vermerkt
    monkeypatch.setenv("DOC_MAX_BYTES", "10")
    web.add("https://www.example.de/gross.pdf", text="x" * 100)
    big = ctx.run.emit("document", "https://www.example.de/gross.pdf", {}, "test", None, "test")
    await mod.run(big, ModuleContext(ctx.run, mod, big))
    docs = {d["value"]: d["data"] for d in store.get_entities("scan1", "document")}
    assert docs["https://www.example.de/gross.pdf"]["meta_status"] == "zu groß"
    assert "meta_status" not in docs["https://cdn.fremd.com/a.pdf"]
    assert exif.calls == []
    assert [r.url.host for r in web.requests] == ["www.example.de"]
    # Anzahllimit pro Scan
    monkeypatch.setenv("DOC_MAX_BYTES", "1000")
    monkeypatch.setenv("DOC_MAX_FILES", "1")
    web.add("https://www.example.de/b.pdf", text="%PDF")
    ent2 = ctx.run.emit("document", "https://www.example.de/b.pdf", {}, "test", None, "test")
    await mod.run(ent2, ModuleContext(ctx.run, mod, ent2))
    assert len(web.requests) == 1 and any("DOC_MAX_FILES=1" in m for m in logs(store, "warn"))


async def test_doc_metadata_wayback_fallback(web, store, module_ctx, monkeypatch):
    monkeypatch.setattr(tools, "run_tool", FakeTool(json.dumps([PDF_EXIF])))
    web.add("https://www.example.de/alt.pdf", status=404)
    web.add("https://web.archive.org/web/2id_/https://www.example.de/alt.pdf", text="%PDF-1.4")
    ctx, ent = doc_ctx(module_ctx, "https://www.example.de/alt.pdf", kind="archiviertes Dokument")
    await DocumentMetadata().run(ent, ctx)
    meta = store.get_entities("scan1", "document")[0]["data"]["meta"]
    assert meta["source"] == "wayback" and meta["persons"] == 1


async def test_doc_metadata_search(web, store, module_ctx):
    web.add("http://searx/search", json={"results": [
        {"title": "Preisliste", "url": "https://www.example.de/preise.pdf", "content": ""},
        {"title": "Fremd", "url": "https://fremd.com/example.pdf", "content": ""},
        {"title": "Seite", "url": "https://www.example.de/kontakt", "content": ""},
    ]})
    ctx, ent = module_ctx(DocumentMetadata())
    ctx.settings = ctx.run.settings = make_settings(searxng_url="http://searx")
    await DocumentMetadata().run(ent, ctx)
    assert entity_values(store, "document") == {"https://www.example.de/preise.pdf"}
    queries = {r.url.params["q"] for r in web.requests}
    assert "site:example.de filetype:pdf" in queries and len(queries) == 6


async def test_doc_metadata_without_search(store, module_ctx):
    ctx, ent = module_ctx(DocumentMetadata())
    await DocumentMetadata().run(ent, ctx)
    assert any("Dokumentsuche übersprungen" in m for m in logs(store))


@pytest.mark.skipif(shutil.which("exiftool") is None, reason="exiftool nicht installiert")
async def test_real_exiftool_on_docx(tmp_path):
    core = ('<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties '
            'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Erika Mustermann</dc:creator>'
            '<cp:lastModifiedBy>jdoe</cp:lastModifiedBy></cp:coreProperties>')
    app = ('<?xml version="1.0" encoding="UTF-8"?><Properties '
           'xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
           '<Template>\\\\fs01\\Vorlagen\\Brief.dotx</Template><Application>Microsoft Office Word</Application>'
           '</Properties>')
    path = tmp_path / "dokument.docx"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/'
                   'package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/'
                   'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr("docProps/core.xml", core)
        z.writestr("docProps/app.xml", app)
        z.writestr("word/document.xml", "<w:document xmlns:w='x'/>")
    res = await tools.run_tool(["exiftool", "-json", str(path)], timeout=30)
    info = extract(json.loads(res.stdout)[0])
    assert info["authors"] == ["Erika Mustermann", "jdoe"]
    assert info["unc_hosts"] == ["fs01"] and info["software"] == ["Microsoft Office Word"]


# --------------------------------------------------------------------------- Helfer
async def test_run_tool_output_and_timeout():
    res = await tools.run_tool([sys.executable, "-c", "import sys; print('hallo'); sys.exit(3)"], timeout=20)
    assert res.returncode == 3 and res.stdout.strip() == "hallo"
    res = await tools.run_tool([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.5)
    assert res.timed_out and res.returncode == -1


async def test_http_download_limits(web, http):
    web.add("https://www.example.de/klein.pdf", text="%PDF-1.4")
    web.add("https://www.example.de/stream.pdf",
            handler=lambda req: httpx.Response(200, stream=httpx.ByteStream(b"x" * 5000)))
    web.add("https://www.example.de/weg.pdf", status=404)
    assert await http.download("https://www.example.de/klein.pdf", 100) == (200, b"%PDF-1.4")
    assert await http.download("https://www.example.de/stream.pdf", 1000) == (413, None)  # ohne Content-Length
    assert await http.download("https://www.example.de/weg.pdf", 100) == (404, None)
