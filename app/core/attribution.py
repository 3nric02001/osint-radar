"""Zuordnung Person ↔ Organisation: Konfidenz mit nachvollziehbaren Gründen, Evidenz und Zusammenführung.

Ziel ist Präzision vor Menge: Ein Suchtreffer wird nur dann einer Organisation zugeordnet, wenn der
Firmenname (bzw. die Domain) belastbar im Arbeitgeber-Kontext steht. Jeder Treffer bekommt eine
Konfidenz (0–100) und eine Liste von Gründen mit Punkten – so ist für Analysten nachvollziehbar, warum
eine Person (nicht) zugeordnet wurde.

- Unter PERSON_DISCARD_BELOW (Standard 25) wird der Treffer verworfen und nur gezählt.
- Zwischen PERSON_DISCARD_BELOW und PERSON_MIN_CONFIDENCE (Standard 60) wird die Person als
  „unbestätigt“ geführt (keine Arbeitgeber-Beziehung, zählt nicht in Score und Rollenstatistik).
- Ab PERSON_MIN_CONFIDENCE gilt die Person als der Organisation zugeordnet.

Am Ende eines Scans führt `consolidate()` alle Belege je Person zusammen (Suchindex, Impressum,
Dokument-Metadaten, passende Firmen-E-Mail-Adressen), vergibt Bonuspunkte für unabhängige Quellen
und berechnet den Status.

Datenschutz: Personen werden über einen gesalzenen Hash des normalisierten Namens zusammengeführt.
Ohne STORE_PERSON_NAMES werden Namen in Titel/Snippet maskiert und Profil-URLs (enthalten den Namen)
nicht gespeichert – stattdessen die Suchanfrage, mit der sich der Fund reproduzieren lässt.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .module import Module

# --------------------------------------------------------------------------- Normalisierung
# Rechtsformen in normalisierter Schreibweise (klein, ohne Satzzeichen, Umlaute aufgelöst). Längere
# Formen zuerst, damit „gmbh co kg“ vor „gmbh“ erkannt wird.
LEGAL_FORMS = sorted({
    "gmbh co kgaa", "gmbh co kg", "gmbh co ohg", "ag co kg", "se co kg", "ug haftungsbeschraenkt co kg",
    "ug haftungsbeschraenkt", "gmbh", "mbh", "gesmbh", "ag", "se", "kgaa", "kg", "ohg", "ug", "gbr", "ev", "eg",
    "ek", "ekfm", "partg", "partgmbb", "inc", "ltd", "llc", "llp", "plc", "corp", "corporation", "limited",
    "sa", "sarl", "sas", "bv", "nv", "spa", "srl", "aps", "oy", "aktiengesellschaft",
    "gesellschaft mit beschraenkter haftung",
}, key=lambda s: -len(s))
# Zusätze, die zum selben Unternehmen gehören können (kein Hinweis auf ein anderes Unternehmen)
DESCRIPTORS = {"holding", "group", "gruppe", "international", "deutschland", "germany", "europe",
               "europa", "dach", "de", "co", "the", "der", "die", "das"}
# Firmennamen aus einem einzigen dieser Wörter sind ohne Rechtsform/Domain mehrdeutig
GENERIC_WORDS = {
    "data", "service", "services", "solutions", "consulting", "digital", "media", "tech", "technik", "energie",
    "energy", "bau", "system", "systems", "partner", "partners", "global", "net", "web", "home", "haus", "plus",
    "pro", "smart", "logistik", "logistics", "immobilien", "personal", "design", "software", "beratung",
    "invest", "capital", "finance", "trade", "handel", "online", "cloud", "security", "studio", "agentur",
    "network", "netzwerk", "vision", "concept", "konzept", "team", "union", "nord", "sued", "ost", "west",
    "zentrum", "center", "medical", "pharma", "auto", "motors", "food", "foods", "power", "elektro",
}
FORMER_RE = re.compile(
    r"\b(ehemals|ehemalig\w*|frueher\w*|vormals|former\w*|formerly|previously|ex|alumni|alumnus|alumna|"
    r"retired|ruhestand|bis (?:19|20)\d\d|until (?:19|20)\d\d|(?:19|20)\d\d (?:bis|to) (?:19|20)\d\d)\b")
TITLES = {"dr", "prof", "dipl", "ing", "inf", "kfm", "rer", "nat", "med", "jur", "phil", "habil", "mba", "msc",
          "bsc", "ma", "ba", "llm", "mag", "herr", "frau", "mr", "mrs", "ms", "dr-ing", "betriebsw", "oec"}
PARTICLES = {"von", "van", "de", "der", "den", "zu", "zum", "del", "da", "di", "le", "la", "ten", "ter"}
FREEMAIL = {"gmail.com", "googlemail.com", "gmx.de", "gmx.net", "gmx.at", "gmx.ch", "web.de", "t-online.de",
            "outlook.com", "outlook.de", "hotmail.com", "hotmail.de", "live.com", "live.de", "msn.com",
            "yahoo.com", "yahoo.de", "icloud.com", "me.com", "mac.com", "posteo.de", "posteo.net",
            "mailbox.org", "proton.me", "protonmail.com", "aol.com", "freenet.de", "online.de", "arcor.de"}


def fold(text: str) -> str:
    """Kleinschreibung, Umlaute → ae/oe/ue, Akzente weg, Satzzeichen → Leerzeichen, & / und / and → Leerzeichen."""
    s = (text or "").lower().replace("ä", "ae").replace("ö", "oe").replace("ü", "ue").replace("ß", "ss")
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()
    s = re.sub(r"[^a-z0-9@]+", " ", s)
    s = re.sub(r"\b(und|and)\b", " ", s)
    return " ".join(s.split())


def _strip_legal(tokens: list[str]) -> tuple[list[str], str]:
    """Entfernt Rechtsform (am Ende) und Zusätze → (Kern-Tokens, Rechtsform)."""
    joined = " ".join(tokens)
    legal = ""
    for lf in LEGAL_FORMS:
        if joined == lf:
            break
        if joined.endswith(" " + lf):
            legal = lf
            joined = joined[: -len(lf) - 1]
            break
    core = joined.split()
    while core and core[-1] in DESCRIPTORS:
        core.pop()
    while core and core[0] in {"the", "der", "die", "das"}:
        core.pop(0)
    return core, legal


def _legal_at(tokens: list[str], i: int) -> str:
    """Rechtsform, die bei Token i beginnt (oder "")."""
    for lf in LEGAL_FORMS:
        parts = lf.split()
        if tokens[i:i + len(parts)] == parts:
            return lf
    return ""


def registrable_label(domain: str) -> str:
    """muster-ag.de → muster-ag; shop.muster.co.uk → muster (grobe Heuristik ohne PSL)."""
    parts = (domain or "").lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "ac", "gv", "or"}:
        return parts[-3]
    return parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")


@dataclass
class OrgMatch:
    level: str = ""          # legal | core | domain | ""
    conflict: str = ""       # Name eines anderen Unternehmens gleichen Namens
    former: bool = False     # „ehemals“ & Co. im Umfeld der Nennung
    variant: str = ""        # gefundene Schreibweise (normalisiert)


@dataclass
class OrgProfile:
    """Normalisierte Sicht auf den Firmennamen + Domain für die Treffer-Validierung."""
    name: str = ""
    domain: str = ""
    core: list[str] = field(default_factory=list)
    legal: str = ""
    aliases: list[list[str]] = field(default_factory=list)

    @classmethod
    def build(cls, name: str = "", domain: str = "") -> "OrgProfile":
        core, legal = _strip_legal(fold(name).split())
        label = registrable_label(domain) if domain else ""
        aliases: list[list[str]] = []
        if label:
            ltoks, _ = _strip_legal(fold(label.replace("-", " ")).split())
            if ltoks and ltoks != core:
                aliases.append(ltoks)
            if len(ltoks) > 1:
                aliases.append(["".join(ltoks)])
        if len(core) > 1:
            aliases.append(["".join(core)])
        if not core and aliases:
            core = aliases.pop(0)
        return cls(name=name, domain=(domain or "").lower(), core=core, legal=legal,
                   aliases=[a for a in aliases if a and a != core])

    @property
    def generic(self) -> bool:
        """Einwortiger, kurzer oder allgemeiner Firmenname → ohne Rechtsform/Domain mehrdeutig."""
        return len(self.core) == 1 and (len(self.core[0]) <= 4 or self.core[0] in GENERIC_WORDS)

    @property
    def label(self) -> str:
        return self.name or self.domain

    def search_variants(self) -> list[str]:
        """Schreibweisen für Suchanfragen: voller Name, zusätzlich Kernname, wenn er eindeutig genug ist."""
        out = [self.name] if self.name else []
        if self.name and self.legal and not self.generic:
            core_orig = re.sub(r"[\s,]+(" + "|".join(re.escape(x) for x in (
                "GmbH & Co. KG", "GmbH & Co KG", "AG & Co. KG", "gGmbH", "GmbH", "mbH", "AG", "SE", "KGaA", "KG",
                "OHG", "UG (haftungsbeschränkt)", "UG", "GbR", "e.V.", "eG", "e.K.", "Inc.", "Inc", "Ltd.",
                "Ltd", "LLC", "plc", "Corp.", "S.A.", "B.V.", "N.V.")) + r")\s*$", "", self.name).strip()
            if core_orig and core_orig != self.name:
                out.append(core_orig)
        return out

    # ---- Suche im Text ------------------------------------------------------------
    def match(self, text: str) -> OrgMatch:
        """Bestes Vorkommen des Firmennamens im Text. legal > core; Konflikte (anderes Unternehmen mit
        gleichem Namensanfang, z. B. „Muster Immobilien GmbH“ statt „Muster AG“) werden gemeldet."""
        res = OrgMatch()
        raw = (text or "").lower()
        if self.domain and re.search(r"(?<![a-z0-9-])" + re.escape(self.domain) + r"(?![a-z0-9-])", raw):
            res.level, res.variant = "domain", self.domain
            res.former = bool(FORMER_RE.search(fold(_window(raw, raw.find(self.domain)))))
        toks = fold(text).split()
        best_rank = {"": 0, "core": 1, "domain": 2, "legal": 3}
        for variant in [self.core, *self.aliases]:
            n = len(variant)
            if not n:
                continue
            for i in range(len(toks) - n + 1):
                if toks[i:i + n] != variant:
                    continue
                j = i + n
                while j < len(toks) and toks[j] in DESCRIPTORS and not _legal_at(toks, j):
                    j += 1
                lf = _legal_at(toks, j) if j < len(toks) else ""
                extra: list[str] = []
                if not lf:
                    # bis zu zwei weitere Wörter, gefolgt von einer Rechtsform → anderes Unternehmen
                    for k in (1, 2):
                        if j + k < len(toks) and (lf2 := _legal_at(toks, j + k)):
                            extra, lf = toks[j:j + k], lf2
                            break
                window = " ".join(toks[max(0, i - 6): j + 4])
                former = bool(FORMER_RE.search(window))
                if extra and not any(t in DESCRIPTORS for t in extra):
                    res.conflict = res.conflict or " ".join(variant + extra + [lf])
                    continue
                if lf and self.legal and lf != self.legal and not _compatible(lf, self.legal):
                    res.conflict = res.conflict or " ".join(variant + [lf])
                    continue
                level = "legal" if (lf and (not self.legal or lf == self.legal or _compatible(lf, self.legal))) \
                    else "core"
                if best_rank[level] > best_rank[res.level] or (level == res.level and res.former and not former):
                    res.level, res.variant, res.former = level, " ".join(variant + ([lf] if lf else [])), former
        return res


def _compatible(a: str, b: str) -> bool:
    """„AG“ ≙ „Aktiengesellschaft“, „GmbH“ ≙ „Gesellschaft mit beschränkter Haftung“ usw."""
    groups = [{"ag", "aktiengesellschaft"}, {"gmbh", "mbh", "gesellschaft mit beschraenkter haftung", "gesmbh"},
              {"inc", "corp", "corporation"}, {"ltd", "limited"}]
    return any(a in g and b in g for g in groups)


def _window(text: str, pos: int, width: int = 60) -> str:
    return text[max(0, pos - width): pos + width] if pos >= 0 else ""


# --------------------------------------------------------------------------- Namen
def name_tokens(name: str) -> list[str]:
    """Normalisierte Namensbestandteile ohne Titel/Initialen: „Dr. Jürgen M. Müller“ → [juergen, mueller]."""
    return [t for t in fold(name).split() if t not in TITLES and len(t) > 1 and not t.isdigit()]


def canonical_key(name: str) -> str:
    """Vorname + Nachname (Partikel bleiben am Nachnamen) → Schlüssel für die Zusammenführung."""
    toks = name_tokens(name)
    if len(toks) < 2:
        return " ".join(toks)
    last_start = len(toks) - 1
    while last_start > 1 and toks[last_start - 1] in PARTICLES:
        last_start -= 1
    return f"{toks[0]} {' '.join(toks[last_start:])}"


def display_name(name: str) -> str:
    """Name ohne Titel/Zusätze („Dr. Erika Mustermann, MBA“ → „Erika Mustermann“)."""
    name = re.split(r",", name)[0]
    parts = [p for p in name.split() if fold(p) not in TITLES and not re.fullmatch(r"[A-Za-z]{1,4}\.", p)
             or fold(p) in PARTICLES]
    return " ".join(parts).strip()


def person_id(salt: str, name: str) -> str:
    h = hashlib.sha256(f"{salt}|{canonical_key(name)}".encode()).hexdigest()[:10]
    return f"P-{h}"


def initials(name: str) -> str:
    return "".join(p[0] for p in display_name(name).split() if p and p[0].isupper())[:3].upper()


def local_part_candidates(name: str) -> set[str]:
    """Typische Lokalteile von Firmenadressen für diesen Namen (für den E-Mail-Abgleich)."""
    toks = [t.replace(" ", "") for t in canonical_key(name).split()]
    if len(toks) < 2:
        return set()
    f, l = toks[0], "".join(toks[1:])
    l_dash = "-".join(toks[1:])
    out = {f"{f}.{l}", f"{f[0]}.{l}", f"{f[0]}{l}", f"{f}{l}", f"{l}.{f}", f"{f}_{l}", f"{f}-{l}",
           f"{f}.{l_dash}", f"{l}{f[0]}", f"{f}.{l[0]}"}
    return {x for x in out if len(x) >= 4}


def local_key(salt: str, local: str) -> str:
    return hmac.new(salt.encode(), local.lower().encode(), hashlib.sha256).hexdigest()[:12]


# --------------------------------------------------------------------------- Maskierung
def mask_text(text: str, names: list[str]) -> str:
    """Ersetzt Namen (inkl. Schreibvarianten) durch Initialen und maskiert E-Mail-Lokalteile."""
    out = text or ""
    words: set[str] = set()
    for n in names:
        for w in re.split(r"[\s,]+", display_name(n)):
            w = w.strip(".")
            if len(w) >= 2 and fold(w) not in PARTICLES:
                words.add(w)
                ascii_w = w.replace("ä", "ae").replace("ö", "oe").replace("ü", "ue").replace("ß", "ss") \
                    .replace("Ä", "Ae").replace("Ö", "Oe").replace("Ü", "Ue")
                words.add(ascii_w)
    for w in sorted(words, key=len, reverse=True):
        out = re.sub(r"(?<![\wÄÖÜäöüß])" + re.escape(w) + r"(?![\wÄÖÜäöüß])", w[0].upper() + ".", out,
                     flags=re.I)
    out = re.sub(r"\b([A-Za-z0-9])[A-Za-z0-9._%+-]*@", r"\1***@", out)
    out = re.sub(r"(linkedin\.com/in/|xing\.com/profile/)[^\s/?]+", r"\1…", out, flags=re.I)
    return out


# --------------------------------------------------------------------------- Bewertung eines Treffers
SPLIT_RE = re.compile(r"\s[–—\-|·]\s")
FIELD_RE = re.compile(r"(Erfahrung|Berufserfahrung|Experience|Arbeitgeber|Ausbildung|Education|Studium|Ort|"
                      r"Location|Standort)\s*:\s*([^·|\n]+)", re.I)
AT_RE = re.compile(r"\s(?:bei|at|@)\s", re.I)
LOCATION_HINT = re.compile(r"\b(region|area|metropolregion|umgebung|deutschland|germany|österreich|schweiz)\b|"
                           r"^(berlin|hamburg|münchen|munich|köln|cologne|frankfurt|stuttgart|düsseldorf|"
                           r"leipzig|dresden|hannover|nürnberg|bremen|essen|dortmund|wien|zürich)\b", re.I)
NON_PERSON = re.compile(r"\b(jobs?|karriere|career|stellen\w*|team|login|anmelden|seite|page|unternehmen|"
                        r"company|gmbh|ag|kg|inc|ltd|profil\w*|mitarbeiter\w*|employees?|people|"
                        r"übersicht|overview)\b", re.I)
NAME_RE = re.compile(r"^(?:(?:Dr|Prof|Dipl)\.[\w.-]*\s+)*[A-ZÄÖÜ][\w'’.-]+(?:\s(?:[a-z]{1,3}\s)?[A-ZÄÖÜ][\w'’.-]+){1,3}$")


@dataclass
class Assessment:
    name: str = ""
    role: str = ""
    employer: str = ""
    confidence: int = 0
    reasons: list[dict] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    org_level: str = ""

    def add(self, points: int, text: str) -> None:
        self.reasons.append({"points": points, "text": text})

    def finish(self) -> "Assessment":
        self.confidence = max(0, min(100, sum(r["points"] for r in self.reasons)))
        return self


def parse_title(title: str, snippet: str = "") -> dict | None:
    """Zerlegt „Name – Rolle – Firma | LinkedIn“ (bzw. „Rolle bei Firma“) und Snippet-Felder
    („Erfahrung: …“, „Ausbildung: …“). None, wenn kein plausibler Personenname vorne steht."""
    title = re.sub(r"\s*[|–-]\s*(LinkedIn|XING)\s*$", "", title or "", flags=re.I).strip()
    parts = [p.strip() for p in SPLIT_RE.split(title) if p.strip()]
    if not parts:
        return None
    name = display_name(parts[0])
    if not NAME_RE.match(name) or len(name) > 60 or NON_PERSON.search(name) or len(name_tokens(name)) < 2:
        return None
    segs, roles, employers = parts[1:], [], []
    for s in segs:
        if AT_RE.search(s):
            r, e = AT_RE.split(s, maxsplit=1)
            roles.append(r.strip())
            employers.append(e.strip())
        elif LOCATION_HINT.search(s):
            continue
        else:
            roles.append(s)
    fields: dict[str, str] = {}
    for m in FIELD_RE.finditer(snippet or ""):
        key = fold(m.group(1))
        key = {"berufserfahrung": "experience", "erfahrung": "experience", "experience": "experience",
               "arbeitgeber": "experience", "ausbildung": "education", "education": "education",
               "studium": "education"}.get(key, "location")
        fields.setdefault(key, m.group(2).strip())
    return {"name": name, "segments": segs, "roles": roles, "employers": employers, "fields": fields}


def assess_profile(org: OrgProfile, title: str, snippet: str, url: str = "") -> Assessment | None:
    """Bewertet einen Profil-Treffer aus dem Suchindex (LinkedIn/XING). None = keine Person erkennbar."""
    from ..modules.people import classify_role  # lokale Abhängigkeit, vermeidet Zyklus

    p = parse_title(title, snippet)
    if not p:
        return None
    a = Assessment(name=p["name"])
    # Arbeitgeber-Felder: explizit („bei X“) oder Titelsegmente, die den Firmennamen enthalten
    emp_hit = OrgMatch()
    title_employer = ""
    for seg in p["employers"] + p["segments"]:
        m = org.match(seg)
        if m.level and _rank(m) > _rank(emp_hit):
            emp_hit, title_employer = m, seg
    other_employer = ""
    if not emp_hit.level:
        for seg in p["employers"] + p["segments"][1:]:
            m = org.match(seg)
            if m.conflict or (_has_legal(seg) and not m.level):
                other_employer = seg
                break
    exp, edu = p["fields"].get("experience", ""), p["fields"].get("education", "")
    exp_m, edu_m = org.match(exp), org.match(edu)
    # Ohne den Namen selbst prüfen – sonst passt „Müller AG“ auf jede Person namens Müller
    body = mask_text(" – ".join(p["segments"]) + " " + (snippet or ""), [p["name"]])
    body_m = org.match(body)

    a.role = " – ".join(r for r in p["roles"] if not org.match(r).level and r != title_employer)[:160] \
        or (snippet or "")[:120]
    a.employer = title_employer or exp

    ambiguous = org.generic
    if emp_hit.level:
        pts = 60 if emp_hit.level in ("legal", "domain") else (30 if ambiguous else 45)
        a.add(pts, f"Firmenname{' mit Rechtsform' if emp_hit.level == 'legal' else ''} im Arbeitgeber-Feld "
                   f"des Profiltitels („{title_employer[:60]}“)"
              + (" – Name allein mehrdeutig" if ambiguous and emp_hit.level == "core" else ""))
        a.org_level = emp_hit.level
        if exp_m.level:
            a.add(10, "Bestätigt durch Feld „Erfahrung“ im Snippet")
    elif exp_m.level:
        pts = 55 if exp_m.level in ("legal", "domain") else (30 if ambiguous else 40)
        a.add(pts, f"Firmenname im Feld „Erfahrung“ des Snippets („{exp[:60]}“)")
        a.org_level = exp_m.level
    elif body_m.level:
        pts = 30 if body_m.level in ("legal", "domain") else (10 if ambiguous else 20)
        a.add(pts, "Firmenname nur im Beschreibungstext, nicht als Arbeitgeber")
        a.org_level = body_m.level
    else:
        a.add(0, "Firmenname nicht im Treffer – nur über die Suchanfrage gefunden")

    if org.domain and org.domain in body.lower() and emp_hit.level != "domain":
        a.add(15, f"Firmendomain {org.domain} im Treffer genannt")

    conflict = emp_hit.conflict or exp_m.conflict or (body_m.conflict if not (emp_hit.level or exp_m.level) else "")
    if conflict and not emp_hit.level:
        a.add(-40, f"Anderes Unternehmen mit ähnlichem Namen: „{conflict}“")
        a.flags.append("homonym_org")
    if other_employer and not emp_hit.level and not exp_m.level:
        a.add(-25, f"Aktueller Arbeitgeber laut Profiltitel ist ein anderes Unternehmen („{other_employer[:60]}“)")
        a.flags.append("other_employer")
    elif exp and not exp_m.level and (emp_hit.level or body_m.level) and not emp_hit.level:
        a.add(-15, f"Feld „Erfahrung“ nennt ein anderes Unternehmen („{exp[:60]}“)")
        a.flags.append("other_employer")
    hit = emp_hit if emp_hit.level else exp_m if exp_m.level else body_m
    if hit.level and hit.former:
        a.add(-35, "Hinweis auf frühere Tätigkeit im Umfeld der Nennung (z. B. „ehemals“, „bis 2019“)")
        a.flags.append("former")
    if edu_m.level and not (emp_hit.level or exp_m.level):
        a.add(-20, "Firmenname steht nur im Feld „Ausbildung“")
        a.flags.append("education")
    cat = classify_role(a.role)
    if cat != "Sonstige" and a.org_level:
        a.add(5, f"Rolle erkannt: {cat}")
    return a.finish()


def _rank(m: OrgMatch) -> int:
    return {"": 0, "core": 1, "domain": 2, "legal": 3}[m.level] * 2 - (1 if m.former else 0)


def _has_legal(text: str) -> bool:
    toks = fold(text).split()
    return any(_legal_at(toks, i) for i in range(len(toks)))


def assess_imprint() -> Assessment:
    a = Assessment()
    a.add(90, "Im Impressum der eigenen Website als Geschäftsführung/Vertretung genannt (Pflichtangabe)")
    return a.finish()


def assess_doc_author(org: OrgProfile, company_field: str, in_scope: bool) -> Assessment:
    a = Assessment()
    a.add(40, "Autor in den Metadaten eines Dokuments" + (" auf der eigenen Domain" if in_scope else ""))
    if not in_scope:
        a.add(-20, "Dokument liegt nicht auf einer eigenen Domain")
    if company_field and org.name:
        m = org.match(company_field)
        if m.level and not m.conflict:
            a.add(25, f"Firmenfeld des Dokuments nennt die Organisation („{company_field[:60]}“)")
        else:
            a.add(-20, f"Firmenfeld des Dokuments nennt ein anderes Unternehmen („{company_field[:60]}“) – "
                       "evtl. Dienstleister")
            a.flags.append("other_employer")
    return a.finish()


def org_for_email(email: str, org_name: str = "") -> OrgProfile | None:
    """Organisationsprofil für den Personen-Check: angegebene Firma und/oder Domain der Adresse
    (Freemail-Domains zählen nicht als Firmenbezug)."""
    dom = email.rpartition("@")[2].lower()
    dom = "" if dom in FREEMAIL else dom
    if not (org_name or dom):
        return None
    return OrgProfile.build(org_name, dom)


def assess_mention(*, title: str, snippet: str, url: str, email: str, name: str = "", username: str = "",
                   org: OrgProfile | None = None) -> Assessment:
    """Personen-Check: Gehört eine Fundstelle im Suchindex wirklich zur geprüften Person?

    Ein Name allein ist schwach (Namensvetter). Belastbar wird es durch die E-Mail-Adresse, einen
    eindeutigen Benutzernamen oder den Firmenbezug (Firmenname/Domain der Adresse) im selben Treffer."""
    a = Assessment(name=name)
    raw = f"{title} {snippet}"
    low = f"{raw} {url}".lower()
    folded = fold(raw)
    if email and email.lower() in low:
        a.add(70, "E-Mail-Adresse wörtlich genannt")
    if name:
        toks = name_tokens(name)
        if toks and re.search(r"\b" + r"\s+".join(map(re.escape, toks)) + r"\b", folded):
            a.add(35, "Vollständiger Name genannt")
        elif toks and all(re.search(rf"\b{re.escape(t)}\b", folded) for t in toks):
            a.add(20, "Vor- und Nachname genannt (nicht zusammenhängend)")
    if username and re.search(r"(?<![\w.-])" + re.escape(username.lower()) + r"(?![\w-])", low):
        strong = len(username) >= 6 and not username.isdigit()
        a.add(40 if strong else 20, "Benutzername genannt" + ("" if strong else " (kurz, mehrdeutig)"))
    if org and name:
        rest = mask_text(raw, [name]) if name else raw
        m = org.match(rest)
        p = parse_title(title, snippet)
        if m.level and not m.conflict:
            a.add(30 if m.level in ("legal", "domain") else 20,
                  f"Firmenbezug im selben Treffer ({'Domain' if m.level == 'domain' else 'Firmenname'})")
            a.org_level = m.level
            if m.former:
                a.add(-5, "Firmenbezug mit Hinweis auf frühere Tätigkeit")
                a.flags.append("former")
        elif m.conflict:
            a.add(-30, f"Anderes Unternehmen mit ähnlichem Namen: „{m.conflict}“")
            a.flags.append("homonym_org")
        elif p and (p["employers"] or any(_has_legal(s) for s in p["segments"])):
            emp = (p["employers"] or [s for s in p["segments"] if _has_legal(s)])[0]
            a.add(-20, f"Profil nennt einen anderen Arbeitgeber („{emp[:60]}“) – möglicher Namensvetter")
            a.flags.append("other_employer")
    return a.finish()


# --------------------------------------------------------------------------- Schwellenwerte
def thresholds(settings) -> tuple[int, int]:
    """(Zuordnung ab, Verwerfen unter)."""
    hi = int(getattr(settings, "person_min_confidence", 60))
    lo = int(getattr(settings, "person_discard_below", 25))
    return hi, min(lo, hi)


def verdict(conf: int, settings) -> str:
    hi, lo = thresholds(settings)
    return "confirmed" if conf >= hi else "unconfirmed" if conf >= lo else "discarded"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- Konsolidierung (Scan-Ende)
class PersonAttribution(Module):
    """Interner Schritt der Engine (kein Plugin): führt Personen-Belege zusammen."""
    name = "person_attribution"
    title = "Personen-Zuordnung"
    description = "Führt Personen-Belege aus allen Quellen zusammen und berechnet Konfidenz und Status"
    category = "Organisation & Personen"
    notes = "Läuft automatisch am Ende jedes Scans, wenn Personen gefunden wurden."


MODULE = PersonAttribution()
KIND_LABEL = {"profile_index": "Suchindex (Profil)", "imprint": "Impressum", "doc_author": "Dokument-Metadaten"}
HIGH_VALUE = {"Geschäftsführung", "Finanzen", "IT/Administration", "IT-Sicherheit", "Assistenz", "Personal"}


def is_confirmed(person: dict) -> bool:
    """Personen aus älteren Scans (ohne Status) gelten als zugeordnet."""
    return person["data"].get("status", "confirmed") == "confirmed"


def consolidate(ctx) -> dict:
    """Bewertet jede Person anhand aller Belege neu. Gibt Kennzahlen zurück."""
    store, scan_id, settings = ctx.run.store, ctx.scan_id, ctx.settings
    hi, lo = thresholds(settings)
    salt = getattr(settings, "pseudonym_salt", "")
    persons = [p for p in ctx.entities("person") if p["data"].get("evidence")]
    emails = [e for e in ctx.entities("email") if e["in_scope"] and e["value"].endswith("@" + ctx.root)]
    by_key: dict[str, list[dict]] = {}
    for e in emails:
        by_key.setdefault(local_key(salt, e["value"].split("@")[0]), []).append(e)
    stats = Counter()
    orgs = ctx.entities("organization")
    anchor = orgs[0]["id"] if orgs else f"domain:{ctx.root}"
    for p in persons:
        d = p["data"]
        evs = [ev for ev in d["evidence"] if isinstance(ev, dict)]
        best = max(evs, key=lambda ev: ev.get("confidence", 0))
        conf = int(best.get("confidence", 0))
        # Begründung des stärksten Belegs übernehmen (mit Quelle), dann Boni/Abzüge aus der Zusammenführung
        reasons = [{"points": r.get("points", 0), "text": f"{best.get('source')}: {r.get('text', '')}"}
                   for r in best.get("reasons", [])] or [{"points": conf, "text": f"Beleg aus {best.get('source')}"}]
        kinds = {ev.get("kind") for ev in evs if ev.get("confidence", 0) >= lo} - {best.get("kind")}
        for k in sorted(k for k in kinds if k):
            reasons.append({"points": 15, "text": f"Unabhängig bestätigt durch {KIND_LABEL.get(k, k)}"})
        # Gleiche Quelle, mehrere Profile (z. B. LinkedIn + XING) → schwache Bestätigung
        plats = {ev.get("source") for ev in evs if ev.get("kind") == best.get("kind")
                 and ev.get("confidence", 0) >= lo}
        if len(plats) > 1:
            reasons.append({"points": 5, "text": f"Mehrere Profile mit Firmenbezug ({', '.join(sorted(plats))})"})
        matched = []
        for k in d.get("match_keys", []):
            matched += by_key.get(k, [])
        if matched and conf >= lo:
            reasons.append({"points": 15, "text": f"{len(matched)} Firmen-E-Mail-Adresse(n) passen zum Namen"})
        homonyms = int(d.get("homonym_hits", 0))
        if homonyms and best.get("kind") == "profile_index":
            reasons.append({"points": -10, "text": f"{homonyms} namensgleiche(s) Profil(e) ohne Firmenbezug "
                                                   "gefunden – möglicher Namensvetter"})
        conflicting = [ev for ev in evs if set(ev.get("flags", [])) & {"former", "homonym_org", "other_employer"}
                       and ev is not best]
        if conflicting and best.get("kind") == "profile_index":
            reasons.append({"points": -10, "text": f"{len(conflicting)} widersprüchliche(r) Beleg(e) "
                                                   "(ehemalig/anderes Unternehmen)"})
        total = max(0, min(100, sum(r["points"] for r in reasons)))
        status = "confirmed" if total >= hi else "unconfirmed"
        role_ev = max((ev for ev in evs if ev.get("role_category") not in (None, "", "Sonstige")),
                      key=lambda ev: ev.get("confidence", 0), default=None)
        flags = sorted({f for ev in evs for f in ev.get("flags", [])})
        update = {
            "confidence": total, "status": status, "reasons": reasons, "flags": flags,
            "sources": sorted({ev.get("source") for ev in evs if ev.get("source")}),
            "platform": best.get("source"), "evidence_count": len(evs),
            "role_category": role_ev["role_category"] if role_ev else "Sonstige",
            "linked_emails": len(matched),
        }
        if settings.store_person_names and role_ev and role_ev.get("role"):
            update["role"] = role_ev["role"]
        # Abgleich-Schlüssel nur für die Konsolidierung – nicht dauerhaft speichern
        store.set_entity_data(scan_id, p["id"], {k: v for k, v in {**d, **update}.items() if k != "match_keys"})
        org_ids = [r["src"] for r in store.get_relations(scan_id)
                   if r["dst"] == p["id"] and r["label"] in ("candidate_of", "employee_of", "possibly_employee_of")]
        label = "employee_of" if status == "confirmed" else "possibly_employee_of"
        for src in org_ids:
            store.relabel_relation(scan_id, src, p["id"], label)
        if not org_ids and anchor:
            store.add_relation(scan_id, anchor, p["id"], label, MODULE.name)
        for e in matched:
            store.add_relation(scan_id, p["id"], e["id"], "uses_email", MODULE.name)
        stats[status] += 1
    if persons:
        ctx.log(f"Personen-Zuordnung: {stats['confirmed']} zugeordnet, {stats['unconfirmed']} unbestätigt "
                f"(Schwelle {hi}, Verwerfen unter {lo})")
    return dict(stats)


def exposure_finding(ctx) -> None:
    """Sammel-Finding „N Personen öffentlich mit Firmenbezug“ – nur bestätigte Personen."""
    persons = ctx.entities("person")
    if not persons:
        return
    confirmed = [p for p in persons if is_confirmed(p)]
    unconfirmed = len(persons) - len(confirmed)
    org_rows = [e for e in ctx.entities("organization")]
    search = org_rows[0]["data"].get("people_search", {}) if org_rows else {}
    target = ctx.entity("organization", org_rows[0]["value"]) if org_rows else ctx.entity("domain", ctx.root)
    if not confirmed:
        if unconfirmed:
            ctx.log(f"{unconfirmed} Personen nur unbestätigt – kein Sammel-Finding", "info")
        return
    roles = Counter(p["data"].get("role_category") or "Sonstige" for p in confirmed)
    hv = sum(n for r, n in roles.items() if r in HIGH_VALUE)
    hi, lo = thresholds(ctx.settings)
    ctx.finding(
        "medium" if hv >= 5 else "low",
        f"{len(confirmed)} Personen öffentlich mit Firmenbezug auffindbar",
        f"Davon {hv} in typischen Zielgruppen für CEO-Fraud/Spear-Phishing (Geschäftsführung, Finanzen, IT, "
        f"Assistenz, HR). Gezählt werden nur Personen mit Konfidenz ≥ {hi}; {unconfirmed} weitere Treffer sind "
        "unbestätigt. Verteilung: " + ", ".join(f"{r}: {n}" for r, n in roles.most_common()),
        entity=target, category="Social Engineering", kind="people_exposed",
        evidence={
            "Personen zugeordnet": len(confirmed), "Davon Hochrisiko-Rollen": hv,
            "Unbestätigte Treffer": unconfirmed,
            "Verworfene Suchtreffer": search.get("discarded"),
            "Gründe fürs Verwerfen": search.get("discard_reasons"),
            "Rollenkategorien": dict(roles.most_common()),
            "Fundquellen": dict(Counter(s for p in confirmed for s in p["data"].get("sources", [])).most_common()),
            "Schwellenwerte": f"zugeordnet ab {hi}, verworfen unter {lo} (PERSON_MIN_CONFIDENCE / "
                              "PERSON_DISCARD_BELOW)",
            "Datenschutz": "Namen pseudonymisiert – Belege je Person im Reiter „Personen & Social“."
            if not ctx.settings.store_person_names else None,
        })
