"""Personen- und Social-Media-Exposure über Suchmaschinen-Index (kein Scraping der Plattformen).

Abfragen wie site:linkedin.com/in "Firma" liefern Name, Rolle und Firma aus Titel/Snippet der
Suchergebnisse. LinkedIn, XING, Instagram & Co. werden dabei NICHT direkt abgerufen.

Datenschutz: Standardmäßig werden Namen pseudonymisiert (STORE_PERSON_NAMES=false). Für die
Exposure-Analyse reichen Rolle und Rollenkategorie.
"""
from __future__ import annotations

import re
from collections import Counter
from urllib.parse import urlparse

from ..core import attribution as att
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


def classify_role(text: str) -> str:
    low = text.lower()
    for cat, pat in ROLE_CATEGORIES:
        if re.search(pat, low):
            return cat
    return "Sonstige"


def pseudonym(ctx, name: str) -> str:
    """Pseudonym aus dem normalisierten Namen – Schreibvarianten (Titel, Umlaute, Zweitnamen) ergeben
    dasselbe Pseudonym, damit Belege aus mehreren Quellen zusammengeführt werden."""
    return att.person_id(ctx.settings.pseudonym_salt, name)


def record_person(ctx, name: str, a: att.Assessment, *, basis: str, source: str, url: str = "",
                  title: str = "", snippet: str = "", query: str = "", role: str = "", parent=None,
                  rel: str = "candidate_of", url_is_personal: bool = False, other_names: list[str] | None = None):
    """Legt eine Person datensparsam an bzw. ergänzt einen Beleg (Evidenz) zu einer bestehenden Person.

    Ohne STORE_PERSON_NAMES: Pseudonym als Wert, Namen in Titel/Snippet maskiert, Profil-URLs (enthalten
    den Namen) nicht gespeichert – dafür die Suchanfrage zur Reproduktion. `other_names`: weitere Namen,
    die im Auszug vorkommen können (z. B. alle Personen einer Impressumszeile) und ebenfalls maskiert werden."""
    store_names = ctx.settings.store_person_names
    pid = pseudonym(ctx, name)
    role = role or a.role
    masked = [name, *(other_names or [])]
    ev = {
        "kind": basis, "source": source, "module": ctx.module.name, "seen": att.now_iso(),
        "confidence": a.confidence, "decision": att.verdict(a.confidence, ctx.settings),
        "reasons": a.reasons, "flags": a.flags, "role_category": classify_role(role) if role else "Sonstige",
    }
    if a.employer:
        ev["employer"] = a.employer[:120] if store_names else att.mask_text(a.employer[:120], masked)
    if store_names:
        ev.update({"url": url, "title": title[:200], "snippet": snippet[:300], "role": role[:160]})
    else:
        ev["title"] = att.mask_text(title[:200], masked)
        ev["snippet"] = att.mask_text(snippet[:300], masked)
        if url_is_personal:
            host = urlparse(url).hostname or ""
            ev["url_note"] = f"{host} – Profil-URL nicht gespeichert (enthält den Namen, STORE_PERSON_NAMES=false)"
        else:
            ev["url"] = url
    if query:
        ev["query"] = query
    ev = {k: v for k, v in ev.items() if v not in (None, "", [])}
    salt = ctx.settings.pseudonym_salt
    data = {"pid": pid, "evidence": [ev], "match_keys": sorted(att.local_key(salt, x)
                                                               for x in att.local_part_candidates(name))}
    if store_names:
        value = next((p["value"] for p in ctx.entities("person") if p["data"].get("pid") == pid),
                     att.display_name(name))
        data["name"] = value
    else:
        value = pid
        data["initials"] = att.initials(name)
    return ctx.emit("person", value, data, rel=rel, parent=parent)


def add_person(ctx, name: str, role: str, platform: str, url: str, parent=None):
    """Kompatibilität: Person aus einer amtlichen/eigenen Quelle (z. B. Impressum)."""
    return record_person(ctx, name, att.assess_imprint(), basis="imprint", source=platform, url=url,
                         role=role, parent=parent)


def org_tokens(org: str) -> list[str]:
    """Kernbegriffe des Firmennamens ohne Rechtsform – für die Treffer-Validierung."""
    return att.OrgProfile.build(org).core


def parse_profile(title: str, snippet: str) -> tuple[str, str] | None:
    p = att.parse_title(title, snippet)
    if not p:
        return None
    return p["name"], " – ".join(p["segments"]) or snippet[:160]


class PeopleExposure(Module):
    name = "people"
    title = "Personen-Exposure (LinkedIn/XING via Suchindex)"
    description = ("Mitarbeitende mit Firmenbezug + Rollenkategorien (CEO-Fraud-/Phishing-Zielgruppen), "
                   "mit Konfidenz und Belegen je Person")
    category = "Organisation & Personen"
    consumes = ("organization",)
    requires_any = ("searxng_url", "brave_api_key")
    notes = ("Nutzt nur Suchergebnisse (Titel/Snippet), kein Abruf der Profile. Treffer werden nur "
             "zugeordnet, wenn der Firmenname belastbar im Arbeitgeber-Kontext steht (PERSON_MIN_CONFIDENCE). "
             "Namen standardmäßig pseudonymisiert.")
    timeout = 600

    async def run(self, ent, ctx):
        org = att.OrgProfile.build(ent.value, ctx.root)
        seen_urls: set[str] = set()
        hits: dict[str, list[tuple]] = {}      # Pseudonym → [(Assessment, Plattform, URL, Treffer, Query)]
        discarded: Counter = Counter()
        homonyms: Counter = Counter()
        queries = 0
        for platform, q, url_re in PROFILE_SOURCES:
            for variant in org.search_variants() or [ent.value]:
                query = q.format(org=variant)
                try:
                    results = await web_search(ctx, query, pages=3)
                except SearchUnavailable as e:
                    ctx.log(str(e), "warn")
                    return
                queries += 1
                for res in results:
                    url = res["url"].split("?")[0].split("#")[0]
                    if not url_re.search(url) or url in seen_urls:
                        continue
                    seen_urls.add(url)
                    a = att.assess_profile(org, res["title"], res["snippet"], url)
                    if a is None:
                        discarded["kein Personenname im Titel"] += 1
                        continue
                    pid = pseudonym(ctx, a.name)
                    if att.verdict(a.confidence, ctx.settings) == "discarded":
                        discarded[_discard_reason(a)] += 1
                        homonyms[pid] += 1
                        continue
                    hits.setdefault(pid, []).append((a, platform, url, res, query))

        # Alle in diesem Lauf erkannten Namen maskieren – Snippets nennen gelegentlich Kolleg:innen
        all_names = sorted({a.name for items in hits.values() for a, *_ in items})
        for pid, items in hits.items():
            pent = None
            for a, platform, url, res, query in items:
                pent = record_person(ctx, a.name, a, basis="profile_index", source=platform, url=url,
                                     title=res["title"], snippet=res["snippet"], query=query, parent=ent,
                                     url_is_personal=True, other_names=all_names)
            if pent and homonyms.get(pid):
                ctx.update(pent, {"homonym_hits": homonyms[pid]})
        n_disc = sum(discarded.values())
        ctx.update(ent, {"people_search": {"queries": queries, "results": len(seen_urls),
                                           "candidates": len(hits), "discarded": n_disc,
                                           "discard_reasons": dict(discarded.most_common())}})
        ctx.log(f"{len(seen_urls)} Profiltreffer · {len(hits)} Personen mit Firmenbezug · {n_disc} verworfen"
                + (f" ({', '.join(f'{k}: {v}' for k, v in discarded.most_common())})" if n_disc else ""))


def _discard_reason(a: att.Assessment) -> str:
    if "homonym_org" in a.flags:
        return "anderes Unternehmen gleichen Namens"
    if "former" in a.flags:
        return "ehemalige Tätigkeit"
    if "other_employer" in a.flags:
        return "anderer aktueller Arbeitgeber"
    if "education" in a.flags:
        return "nur Ausbildung"
    if not a.org_level:
        return "Firmenname nicht im Treffer"
    return "zu geringe Konfidenz"


class SocialAccounts(Module):
    name = "social"
    title = "Offizielle Social-Media-Präsenz"
    description = "Firmenkonten auf LinkedIn, Instagram, Facebook, X, YouTube, GitHub, Kununu – inkl. Fake-Verdacht"
    category = "Organisation & Personen"
    consumes = ("organization",)
    requires_any = ("searxng_url", "brave_api_key")
    timeout = 400

    async def run(self, ent, ctx):
        tokens = org_tokens(ent.value) or [att.fold(ent.value)]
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
                text = att.fold(f"{res['title']} {res['snippet']} {res['url']}")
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
