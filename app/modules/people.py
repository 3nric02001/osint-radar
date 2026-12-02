"""Personen- und Social-Media-Exposure über Suchmaschinen-Index (kein Scraping der Plattformen).

Abfragen wie site:linkedin.com/in "Firma" liefern Name, Rolle und Firma aus Titel/Snippet der
Suchergebnisse. LinkedIn, XING, Instagram & Co. werden dabei NICHT direkt abgerufen.

Datenschutz: Standardmäßig werden Namen pseudonymisiert (STORE_PERSON_NAMES=false). Für die
Exposure-Analyse reichen Rolle und Rollenkategorie.
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urlparse

from ..core.module import Module
from ..core.search import SearchUnavailable, web_search

ROLE_CATEGORIES = [
    ("IT-Sicherheit", r"security|sicherheit|ciso|\bisb\b|\bsoc\b|pentest|forensi|datenschutz"),
    ("Geschäftsführung", r"geschäftsführ|\bceo\b|\bcfo\b|\bcoo\b|\bcto\b|\bcio\b|managing director|vorstand|"
                         r"inhaber|gründer|founder|owner|prokurist|geschäftsleitung|general manager"),
    ("Finanzen", r"financ|finanz|buchhalt|accounting|accountant|controll|treasury|payroll|lohn|kreditor|debitor|"
                 r"steuer|tax"),
    ("IT/Administration", r"admin|system|netzwerk|network|infrastru|devops|cloud|\bit[- ]|\bit$|helpdesk|"
                          r"service ?desk|it-support|support engineer|sysops|rechenzentrum"),
    ("Entwicklung", r"develop|entwickl|software|programm|engineer|architect"),
    ("Personal", r"\bhr\b|human resources|personal|recruit|talent|people"),
    ("Assistenz", r"assistenz|assistant|sekretär|office manager|empfang|reception|teamassist"),
    ("Vertrieb/Marketing", r"sales|vertrieb|marketing|account manager|key account|business develop|kunden"),
    ("Einkauf/Logistik", r"einkauf|purchas|procurement|logistik|logistic|supply"),
]

PROFILE_SOURCES = [
    ("LinkedIn", 'site:linkedin.com/in "{org}"', re.compile(r"linkedin\.com/in/")),
    ("XING", 'site:xing.com/profile "{org}"', re.compile(r"xing\.com/profile/")),
]
SOCIAL_SOURCES = [
    ("LinkedIn (Firma)", 'site:linkedin.com/company "{org}"', re.compile(r"linkedin\.com/company/[^/?]+")),
    ("Instagram", 'site:instagram.com "{org}"', re.compile(r"instagram\.com/[A-Za-z0-9_.]+/?$")),
    ("Facebook", 'site:facebook.com "{org}"', re.compile(r"facebook\.com/[A-Za-z0-9_.-]+/?$")),
    ("X/Twitter", '(site:x.com OR site:twitter.com) "{org}"', re.compile(r"(x|twitter)\.com/[A-Za-z0-9_]+/?$")),
    ("YouTube", 'site:youtube.com "{org}"', re.compile(r"youtube\.com/(@|c/|channel/)[^/?]+")),
    ("GitHub", 'site:github.com "{org}"', re.compile(r"github\.com/[A-Za-z0-9-]+/?$")),
    ("Kununu", 'site:kununu.com "{org}"', re.compile(r"kununu\.com/de/[^/?]+")),
]
SPLIT_RE = re.compile(r"\s[–—\-|·]\s")


def classify_role(text: str) -> str:
    low = text.lower()
    for cat, pat in ROLE_CATEGORIES:
        if re.search(pat, low):
            return cat
    return "Sonstige"


def pseudonym(ctx, name: str) -> str:
    h = hashlib.sha256(f"{ctx.settings.pseudonym_salt}|{name.lower()}".encode()).hexdigest()[:10]
    return f"P-{h}"


def add_person(ctx, name: str, role: str, platform: str, url: str, parent=None):
    """Legt eine Person datensparsam an. Nutzt Pseudonym, wenn STORE_PERSON_NAMES=false."""
    store_names = ctx.settings.store_person_names
    data = {"role_category": classify_role(role), "platform": platform}
    if store_names:
        data.update({"name": name, "role": role, "url": url})
    else:
        data["initials"] = "".join(p[0] for p in name.split() if p and not p.endswith("."))[:3].upper()
    value = name if store_names else pseudonym(ctx, name)
    return ctx.emit("person", value, data, rel="employee_of", parent=parent)


def org_tokens(org: str) -> list[str]:
    """Kernbegriffe des Firmennamens ohne Rechtsform – für die Treffer-Validierung."""
    stop = {"gmbh", "ag", "kg", "co", "se", "mbh", "ohg", "ug", "gbr", "e.v.", "ev", "inc", "ltd", "llc",
            "international", "holding", "group", "gruppe", "&", "und", "the"}
    return [t for t in re.split(r"[\s,.&+]+", org.lower()) if t and t not in stop and len(t) > 2]


def parse_profile(title: str, snippet: str) -> tuple[str, str] | None:
    title = re.sub(r"\s*[|–-]\s*(LinkedIn|XING)\s*$", "", title, flags=re.I).strip()
    parts = [p.strip() for p in SPLIT_RE.split(title) if p.strip()]
    if not parts:
        return None
    name = re.sub(r",.*$", "", parts[0]).strip()
    if not re.match(r"^[A-ZÄÖÜ][\w'.-]+(\s[A-ZÄÖÜ\w'.-]+){1,3}$", name) or len(name) > 60:
        return None
    role = " – ".join(parts[1:]) or snippet[:160]
    return name, role


class PeopleExposure(Module):
    name = "people"
    title = "Personen-Exposure (LinkedIn/XING via Suchindex)"
    description = "Mitarbeitende mit Firmenbezug + Rollenkategorien (CEO-Fraud-/Phishing-Zielgruppen)"
    category = "Organisation & Personen"
    consumes = ("organization",)
    requires_any = ("searxng_url", "brave_api_key")
    notes = "Nutzt nur Suchergebnisse (Titel/Snippet). Namen standardmäßig pseudonymisiert."
    timeout = 600

    async def run(self, ent, ctx):
        org = ent.value
        tokens = org_tokens(org) or [org.lower()]
        seen: set[str] = set()
        for platform, q, url_re in PROFILE_SOURCES:
            try:
                results = await web_search(ctx, q.format(org=org), pages=3)
            except SearchUnavailable as e:
                ctx.log(str(e), "warn")
                return
            for res in results:
                if not url_re.search(res["url"]):
                    continue
                text = f"{res['title']} {res['snippet']}".lower()
                if not all(t in text for t in tokens[:2]):
                    continue  # Firmenname taucht nicht auf → vermutlich falscher Treffer
                parsed = parse_profile(res["title"], res["snippet"])
                if not parsed or parsed[0].lower() in seen:
                    continue
                seen.add(parsed[0].lower())
                add_person(ctx, parsed[0], parsed[1], platform, res["url"].split("?")[0], parent=ent)

        persons = ctx.entities("person")
        if persons:
            from collections import Counter
            roles = Counter(p["data"].get("role_category") for p in persons)
            hv = sum(n for r, n in roles.items()
                     if r in {"Geschäftsführung", "Finanzen", "IT/Administration", "Assistenz", "Personal"})
            ctx.finding("medium" if hv >= 5 else "low",
                        f"{len(persons)} Personen öffentlich mit Firmenbezug auffindbar",
                        f"Davon {hv} in typischen Zielgruppen für CEO-Fraud/Spear-Phishing "
                        f"(Geschäftsführung, Finanzen, IT, Assistenz, HR). Verteilung: "
                        + ", ".join(f"{r}: {n}" for r, n in roles.most_common()),
                        entity=ent, category="Social Engineering", kind="people_exposed",
                        evidence={"Personen gesamt": len(persons), "Davon Hochrisiko-Rollen": hv,
                                  "Rollenkategorien": dict(roles.most_common()),
                                  "Fundquellen": dict(Counter(p["data"].get("platform") for p in persons).most_common()),
                                  "Datenschutz": "Namen pseudonymisiert – Details im Reiter „Personen & Social“."
                                  if not ctx.settings.store_person_names else None})


class SocialAccounts(Module):
    name = "social"
    title = "Offizielle Social-Media-Präsenz"
    description = "Firmenkonten auf LinkedIn, Instagram, Facebook, X, YouTube, GitHub, Kununu – inkl. Fake-Verdacht"
    category = "Organisation & Personen"
    consumes = ("organization",)
    requires_any = ("searxng_url", "brave_api_key")
    timeout = 400

    async def run(self, ent, ctx):
        tokens = org_tokens(ent.value) or [ent.value.lower()]
        for platform, q, url_re in SOCIAL_SOURCES:
            try:
                results = await web_search(ctx, q.format(org=ent.value))
            except SearchUnavailable as e:
                ctx.log(str(e), "warn")
                return
            accounts = {}
            for res in results:
                m = url_re.search(res["url"])
                if not m:
                    continue
                text = f"{res['title']} {res['snippet']} {res['url']}".lower()
                if not any(t in text for t in tokens):
                    continue
                acc = "https://" + m.group(0).rstrip("/")
                accounts.setdefault(acc, res["title"][:120])
            for acc, title in list(accounts.items())[:5]:
                ctx.emit("social_account", acc, {"platform": platform, "title": title}, rel="presence")
            if platform in ("Instagram", "Facebook", "X/Twitter") and len(accounts) > 2:
                ctx.finding("low", f"Mehrere {platform}-Konten mit Firmennamen",
                            "Prüfen, ob alle offiziell sind – Fake-Profile werden für Phishing/Betrug genutzt: "
                            + ", ".join(list(accounts)[:5]), entity=ent, category="Social Engineering",
                            kind="social_duplicates",
                            evidence={"Plattform": platform,
                                      "Konten": [{"URL": a, "Titel": t} for a, t in list(accounts.items())[:10]]})


class EmailMentions(Module):
    name = "email_mentions"
    title = "E-Mail-Adressen im Web"
    description = 'Suchindex nach "@domain" – öffentlich genannte Adressen (Foren, PDFs, Verzeichnisse)'
    category = "Organisation & Personen"
    consumes = ("domain",)
    requires_any = ("searxng_url", "brave_api_key")

    async def run(self, ent, ctx):
        rx = re.compile(r"[a-z0-9._%+-]+@" + re.escape(ent.value), re.I)
        found = set()
        for q in (f'"@{ent.value}"', f'"@{ent.value}" filetype:pdf'):
            try:
                results = await web_search(ctx, q, pages=2)
            except SearchUnavailable:
                return
            for res in results:
                for m in rx.findall(f"{res['title']} {res['snippet']}"):
                    found.add(m.lower())
                if urlparse(res["url"]).path.lower().endswith((".pdf", ".docx", ".xlsx", ".pptx")):
                    ctx.emit("document", res["url"], {"kind": "Dokument im Suchindex"}, rel="indexed_doc")
        for e in found:
            ctx.emit("email", e, {"found_on": "Websuche"}, rel="mentioned_email")
