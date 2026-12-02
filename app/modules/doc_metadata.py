"""Metadaten öffentlicher Dokumente (exiftool): Autoren, Benutzerkennungen, Software, interne Pfade.

Ablauf:
1. Für die Root-Domain werden über den Suchindex (SearXNG/Brave) Dokumente gesucht
   (site:<domain> filetype:pdf …) und als Entität „document“ angelegt.
2. Jedes Dokument im Scope – auch die von wayback und email_mentions – wird mit Größenlimit
   heruntergeladen und lokal mit exiftool ausgewertet. Dokumente fremder Hosts werden nicht
   geladen (Scope). Archivierte Dokumente, die live nicht mehr existieren, kommen aus der Wayback Machine.
3. finalize() fasst alles zu Findings auf Organisationsebene zusammen.

Datenschutz: Autorennamen und Benutzerkennungen werden wie im people-Modul behandelt – standardmäßig
nur Pseudonym (P-<hash>), Initialen bzw. Format der Kennung. Klarnamen nur mit STORE_PERSON_NAMES=true.
Aus den Rohmetadaten wird nur eine Positivliste von Feldern gespeichert.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections import Counter
from urllib.parse import urlparse

from ..core import tools
from ..core.module import Module
from ..core.scope import host_in_root
from ..core.search import SearchUnavailable, web_search
from .correlate import shape
from ..core import attribution as att
from .people import record_person


def pseudonym(ctx, value: str) -> str:
    """Pseudonym für Benutzerkennungen (keine Namensnormalisierung)."""
    h = hashlib.sha256(f"{ctx.settings.pseudonym_salt}|{value.lower()}".encode()).hexdigest()[:10]
    return f"P-{h}"

DOC_TYPES = ("pdf", "docx", "doc", "xlsx", "xls", "pptx", "ppt", "odt", "ods", "odp", "rtf")
DOC_EXT_RE = re.compile(r"\.(" + "|".join(DOC_TYPES) + r")$", re.I)

AUTHOR_FIELDS = ("Author", "Creator", "LastModifiedBy", "Manager")
SOFTWARE_FIELDS = ("Producer", "CreatorTool", "Software", "Application", "Creator")
DATE_FIELDS = ("CreateDate", "ModifyDate")
# „Creator“ ist je nach Format Autor (Office) oder Programm (PDF) – unterschieden wird am Wert
SOFTWARE_RE = re.compile(
    r"word|excel|powerpoint|office|acrobat|adobe|pdf|writer|calc|impress|libreoffice|openoffice|latex|tex\b|"
    r"distiller|ghostscript|indesign|illustrator|photoshop|quartz|itext|reportlab|wkhtml|chrom|skia|"
    r"printer|microsoft|macos|windows|version|\d+\.\d+", re.I)
GENERIC_AUTHORS = {
    "", "admin", "administrator", "user", "benutzer", "owner", "author", "autor", "unknown", "unbekannt",
    "microsoft office user", "windows user", "windows-benutzer", "default", "standard", "test", "guest", "gast",
}
NAME_RE = re.compile(r"^[A-ZÄÖÜ][\w'.-]+(?:,?\s+[A-ZÄÖÜ][\w'.-]+){1,3}$")
ACCOUNT_RE = re.compile(r"^(?:([A-Za-z0-9-]{1,15})\\)?([A-Za-z0-9._-]{2,40})$")
UNC_RE = re.compile(r"\\\\([A-Za-z0-9][A-Za-z0-9._-]{0,62})\\")
USERPATH_RE = re.compile(r"(?:[A-Za-z]:\\(?:Users|Dokumente und Einstellungen|Documents and Settings)\\|"
                         r"/Users/|/home/)([^\\/]{2,40})[\\/]", re.I)


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, list):
        for x in obj:
            yield from _strings(x)
    elif isinstance(obj, dict):
        for x in obj.values():
            yield from _strings(x)


def classify_author(value: str) -> tuple[str, str, str] | None:
    """→ (Art, Name/Kennung, AD-Domäne) mit Art ∈ {person, account}; None für generische Werte."""
    v = " ".join(str(value).split())
    if v.lower() in GENERIC_AUTHORS or len(v) > 60:
        return None
    if NAME_RE.match(v):
        if "," in v:  # „Mustermann, Erika“ → „Erika Mustermann“
            last, _, first = v.partition(",")
            v = f"{first.strip()} {last.strip()}"
        return "person", v, ""
    m = ACCOUNT_RE.match(v)
    if m and not v.isdigit():
        return "account", m.group(2), (m.group(1) or "").upper()
    return None


def account_format(account: str) -> str:
    """Format einer Kennung ohne die Kennung selbst – z. B. „vorname.nachname“ oder „Kürzel (4)“."""
    low = account.lower()
    fmt = shape(low)
    if fmt:
        return fmt
    if re.fullmatch(r"[a-z]+\d+", low):
        return "Buchstaben+Ziffern"
    if re.fullmatch(r"[a-z]{2,8}", low):
        return f"Kürzel ({len(low)})"
    return "sonstig"


def extract(meta: dict) -> dict:
    """Wertet die exiftool-Ausgabe aus und behält nur die relevanten Felder."""
    authors, software = [], []
    for k in AUTHOR_FIELDS:
        for v in _strings(meta.get(k)):
            if k == "Creator" and SOFTWARE_RE.search(v):
                continue
            authors.append(v)
    for k in SOFTWARE_FIELDS:
        for v in _strings(meta.get(k)):
            if k == "Creator" and not SOFTWARE_RE.search(v):
                continue
            if k == "Application" and meta.get("AppVersion"):
                v = f"{v} {meta['AppVersion']}"
            software.append(" ".join(v.split())[:80])
    texts = list(_strings(meta))
    return {
        "file_type": meta.get("FileType", ""),
        "authors": list(dict.fromkeys(a for a in authors if a.strip())),
        "software": list(dict.fromkeys(s for s in software if s)),
        "company": str(meta.get("Company", ""))[:120],
        "dates": {k: str(meta[k]) for k in DATE_FIELDS if meta.get(k)},
        "unc_hosts": sorted({m.lower() for t in texts for m in UNC_RE.findall(t)}),
        "path_users": sorted({m for t in texts for m in USERPATH_RE.findall(t)}),
    }


class DocumentMetadata(Module):
    name = "doc_metadata"
    title = "Dokument-Metadaten (exiftool)"
    description = "Öffentliche PDFs/Office-Dateien: Autoren, Benutzerkennungen, Software-Stände, interne Server/Pfade"
    category = "Organisation & Personen"
    consumes = ("domain", "document")
    requires_binary = "exiftool"
    active = True
    notes = ("Lädt Dokumente vom Webserver des Ziels (Größen- und Anzahllimit: DOC_MAX_BYTES, DOC_MAX_FILES). "
             "Suche nach weiteren Dokumenten über SearXNG/Brave, falls konfiguriert. Namen pseudonymisiert.")
    timeout = 300

    def __init__(self):
        self._budget: dict[str, int] = {}  # Scan-ID → bereits heruntergeladene Dokumente

    async def run(self, ent, ctx):
        if ent.type == "domain":
            if ent.value == ctx.root:
                await self._search(ent, ctx)
            return
        await self._analyse(ent, ctx)

    # ---- 1. Dokumente im Suchindex finden ------------------------------------
    async def _search(self, ent, ctx):
        found = 0
        for ext in ("pdf", "docx", "doc", "xlsx", "xls", "pptx"):
            try:
                results = await web_search(ctx, f"site:{ent.value} filetype:{ext}")
            except SearchUnavailable as e:
                ctx.log(f"Dokumentsuche übersprungen: {e}", "info")
                return
            for res in results:
                url = res.get("url", "")
                host = (urlparse(url).hostname or "").lower()
                if host_in_root(host, ctx.root) and DOC_EXT_RE.search(urlparse(url).path):
                    if ctx.emit("document", url, {"kind": "Dokument im Suchindex"}, rel="indexed_doc"):
                        found += 1
        ctx.log(f"{found} Dokumente im Suchindex gefunden")

    # ---- 2. Herunterladen + exiftool -----------------------------------------
    async def _analyse(self, ent, ctx):
        url = ent.value
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not host_in_root((parsed.hostname or "").lower(), ctx.root):
            return  # fremde Hosts: nicht unser Dokument → nicht laden
        m = DOC_EXT_RE.search(parsed.path)
        if not m:
            return
        used, limit = self._budget.get(ctx.scan_id, 0), _env_int("DOC_MAX_FILES", 40)
        self._budget[ctx.scan_id] = used + 1
        if used >= limit:
            if used == limit:
                ctx.log(f"Limit DOC_MAX_FILES={limit} erreicht – weitere Dokumente werden nicht geladen", "warn")
            return

        max_bytes = _env_int("DOC_MAX_BYTES", 15_000_000)
        status, content = await ctx.http.download(url, max_bytes, timeout=60)
        source = "live"
        if content is None and status in (404, 410) and ent.data.get("kind") == "archiviertes Dokument":
            # Archivkopie im Originalformat (id_ = ohne Wayback-Rahmen)
            status, content = await ctx.http.download(f"https://web.archive.org/web/2id_/{url}", max_bytes,
                                                       timeout=60)
            source = "wayback"
        if content is None:
            ctx.update(ent, {"meta_status": "zu groß" if status == 413 else f"HTTP {status}"})
            return

        with tempfile.TemporaryDirectory(prefix="osint-doc-") as tmp:
            path = os.path.join(tmp, "dokument." + m.group(1).lower())  # eigener Dateiname, nie aus der URL
            with open(path, "wb") as fh:
                fh.write(content)
            res = await tools.run_tool(["exiftool", "-json", path], timeout=60)
        try:
            meta = json.loads(res.stdout)[0]
        except (ValueError, IndexError, KeyError):
            ctx.log(f"exiftool ohne Ergebnis für {url}: {res.tail(150)}", "warn")
            return
        self._store(ent, ctx, extract(meta), source, len(content))

    def _store(self, ent, ctx, info: dict, source: str, size: int):
        store_names = ctx.settings.store_person_names
        persons, accounts, ad_domains = [], [], set()
        raw_accounts = list(info["path_users"])
        for a in info["authors"]:
            c = classify_author(a)
            if not c:
                continue
            kind, value, ad = c
            if ad:
                ad_domains.add(ad)
            if kind == "person":
                persons.append(value)
            else:
                raw_accounts.append(value)
        for acc in dict.fromkeys(raw_accounts):
            accounts.append(acc if store_names else {"id": pseudonym(ctx, acc), "format": account_format(acc)})

        org = att.OrgProfile.build(ctx.org, ctx.root)
        for name in dict.fromkeys(persons):
            a = att.assess_doc_author(org, info.get("company") or "", ent.in_scope)
            if att.verdict(a.confidence, ctx.settings) == "discarded":
                continue
            record_person(ctx, name, a, basis="doc_author", source="Dokument-Metadaten", url=ent.value,
                          parent=ent, rel="metadata_author")
        for sw in info["software"]:
            ctx.emit("technology", sw, {"source": "Dokument-Metadaten"}, rel="created_with", parent=ent)

        ctx.update(ent, {"meta": {
            "source": source, "size": size, "file_type": info["file_type"], "software": info["software"],
            "company": info["company"], "dates": info["dates"], "unc_hosts": info["unc_hosts"],
            "ad_domains": sorted(ad_domains), "persons": len(set(persons)), "accounts": accounts,
        }, "meta_status": "ok"})

    # ---- 3. Zusammenfassung ----------------------------------------------------
    async def finalize(self, ctx):
        self._budget.pop(ctx.scan_id, None)
        docs = [d for d in ctx.entities("document") if d["data"].get("meta_status") == "ok"]
        if not docs:
            return
        root = ctx.entity("domain", ctx.root)
        metas = [d["data"]["meta"] for d in docs]
        software = Counter(s for m in metas for s in m.get("software", []))
        persons = sum(m.get("persons", 0) for m in metas)
        accounts = {json.dumps(a, sort_keys=True): a for m in metas for a in m.get("accounts", [])}
        formats = Counter(a["format"] if isinstance(a, dict) else account_format(a) for a in accounts.values())
        unc = sorted({h for m in metas for h in m.get("unc_hosts", [])})
        ad = sorted({d for m in metas for d in m.get("ad_domains", [])})
        years = sorted({v[:4] for m in metas for v in m.get("dates", {}).values() if v[:4].isdigit()})

        ctx.update(root, {"document_metadata": {
            "documents": len(docs), "persons": persons, "accounts": len(accounts),
            "account_formats": formats.most_common(), "software": software.most_common(15),
            "unc_hosts": unc, "ad_domains": ad}})

        def doc_line(d: dict) -> str:
            m = d["data"]["meta"]
            bits = [m.get("file_type") or "?"]
            if m.get("persons"):
                bits.append(f"{m['persons']} Autor(en)")
            if m.get("accounts"):
                bits.append(f"{len(m['accounts'])} Kennung(en)")
            if m.get("unc_hosts"):
                bits.append("UNC: " + ", ".join(m["unc_hosts"][:3]))
            return f"{d['value']} – " + ", ".join(bits)

        acc_label = [a if isinstance(a, str) else f"{a['id']} ({a['format']})" for a in accounts.values()]
        ctx.finding(
            "low" if persons or accounts else "info",
            f"{len(docs)} öffentliche Dokumente mit auswertbaren Metadaten",
            f"Autorennamen: {persons}, Benutzerkennungen: {len(accounts)}"
            + (f", Zeitraum {years[0]}–{years[-1]}" if years else "")
            + ". Häufigste Software: " + (", ".join(f"{s} ({n})" for s, n in software.most_common(6)) or "–")
            + ". Empfehlung: Metadaten vor Veröffentlichung entfernen (z. B. Office „Dokument prüfen“, "
              "PDF-Export ohne Dokumenteigenschaften, exiftool -all=).",
            entity=root, category="Dokumente", kind="doc_metadata",
            evidence={"Dokumente": len(docs), "Autorennamen (Anzahl)": persons, "Benutzerkennungen": len(accounts),
                      "Zeitraum": f"{years[0]}–{years[-1]}" if years else None,
                      "Software": [f"{s} ({n})" for s, n in software.most_common(15)],
                      "Betroffene Dokumente": [doc_line(d) for d in docs[:40]]})
        if accounts:
            ctx.finding(
                "medium", "Benutzerkennungen in Dokument-Metadaten",
                f"{len(accounts)} Kennungen (Formate: " + ", ".join(f"{f}: {n}" for f, n in formats.most_common())
                + ")" + (f", AD-Domäne(n): {', '.join(ad)}" if ad else "")
                + ". Verrät das Login-Schema – Grundlage für Password-Spraying und gezieltes Phishing.",
                entity=root, category="Dokumente", kind="doc_accounts",
                evidence={"Kennungen" + ("" if ctx.settings.store_person_names else " (pseudonymisiert)"): acc_label[:50],
                          "Formate": dict(formats.most_common()), "AD-Domänen": ad,
                          "Betroffene Dokumente": [doc_line(d) for d in docs if d["data"]["meta"].get("accounts")][:40]})
        if unc:
            ctx.finding(
                "medium", "Interne Servernamen in Dokument-Metadaten",
                "UNC-Pfade (z. B. Dokumentvorlagen) nennen interne Server: " + ", ".join(unc[:15])
                + ". Hilft Angreifern bei der Orientierung im internen Netz.",
                entity=root, category="Dokumente", kind="doc_unc",
                evidence={"Interne Server": unc,
                          "Betroffene Dokumente": [doc_line(d) for d in docs if d["data"]["meta"].get("unc_hosts")][:40]})
