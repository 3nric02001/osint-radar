"""Organisationsdaten aus der eigenen Website: Impressum, Kontakt, Team, Datenschutz.

Das Impressum ist in Deutschland Pflicht und liefert Geschäftsführung, Registergericht,
HRB, USt-IdNr. und Kontaktadressen – ohne Handelsregister-Scraping.
"""
from __future__ import annotations

import html
import re
from urllib.parse import urljoin, urlparse

from ..core.module import Module
from ..core import attribution as att
from ..modules.people import record_person

EMAIL_RE = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}", re.I)
OBFUSCATED = [(re.compile(r"\s*[\[\(\{]\s*(at|ät|@)\s*[\]\)\}]\s*", re.I), "@"),
              (re.compile(r"\s*[\[\(\{]\s*(dot|punkt|\.)\s*[\]\)\}]\s*", re.I), ".")]
PHONE_RE = re.compile(r"(?:\+49|0049|\b0)[\s\d/()-]{6,20}\d")
MGMT_RE = re.compile(
    r"(?:Geschäftsführ(?:er|erin|ung|ende[rn]?)|Vertreten durch|Vertretungsberechtigt(?:e[rn]?)?|Vorstand|Inhaber(?:in)?|"
    r"Managing Directors?|CEO)\s*[:\-]?\s*\n?\s*([^\n]{3,160})", re.I)
HRB_RE = re.compile(r"\b(HR[AB])\s*[:.]?\s*(\d{2,7}\s?[A-Z]?)", re.I)
COURT_RE = re.compile(r"Amtsgericht\s+([A-ZÄÖÜ][\wäöüß.\- ]{2,40})")
VAT_RE = re.compile(r"\bDE\s?\d{9}\b")
PAGE_HINTS = re.compile(r"impressum|imprint|legal|kontakt|contact|team|ueber-uns|uber-uns|about|"
                        r"datenschutz|privacy|karriere|career|jobs", re.I)
FALLBACK_PATHS = ["/impressum", "/kontakt", "/contact", "/datenschutz", "/team", "/ueber-uns", "/about",
                  "/karriere", "/jobs"]
NAME_RE = re.compile(r"^(?:(?:Dr|Prof|Dipl)\.[\w.-]*\s+)*[A-ZÄÖÜ][a-zäöüß]+(?:[- ][A-ZÄÖÜ][a-zäöüß]+){1,3}$")


def html_to_text(body: str) -> str:
    body = re.sub(r"<(script|style|noscript)[^>]*>.*?</\1>", " ", body, flags=re.S | re.I)
    body = re.sub(r"<br\s*/?>|</(p|div|li|h\d|tr|td|span)>", "\n", body, flags=re.I)
    body = re.sub(r"<[^>]+>", " ", body)
    body = html.unescape(body)
    body = re.sub(r"[ \t\xa0]+", " ", body)
    return re.sub(r"\n\s*\n+", "\n", body)


def deobfuscate(text: str) -> str:
    for rx, rep in OBFUSCATED:
        text = rx.sub(rep, text)
    return text


def split_names(raw: str) -> list[str]:
    raw = re.split(r"\b(?:Registergericht|Amtsgericht|Sitz|Tel|Telefon|E-Mail|HRB|USt|Handelsregister)\b", raw)[0]
    parts = re.split(r",|;| und | sowie | & |/", raw)
    names = []
    for p in parts:
        p = re.sub(r"\(.*?\)", "", p).strip(" .:-")
        if NAME_RE.match(p):
            names.append(p)
    return names[:10]


class OrgWebsite(Module):
    name = "org_web"
    title = "Impressum & Kontaktseiten"
    description = "Geschäftsführung, HRB/Registergericht, USt-IdNr., E-Mails, Telefon aus der eigenen Website"
    category = "Organisation & Personen"
    consumes = ("domain",)
    active = True

    async def run(self, ent, ctx):
        base = f"https://{ent.value}"
        try:
            home = await ctx.http.get(base + "/", timeout=15, retries=1)
        except Exception:
            try:
                base = f"http://{ent.value}"
                home = await ctx.http.get(base + "/", timeout=15, retries=1)
            except Exception as e:
                ctx.log(f"Startseite nicht erreichbar: {e}", "warn")
                return
        base = f"{home.url.scheme}://{home.url.host}"
        links = {urljoin(str(home.url), h) for h in re.findall(r'href=["\']([^"\'#]+)', home.text, re.I)}
        pages = [u for u in links if urlparse(u).hostname == home.url.host and PAGE_HINTS.search(urlparse(u).path)]
        if not pages:
            pages = [base + p for p in FALLBACK_PATHS]
        pages = sorted(set(pages))[:15]

        texts = [(str(home.url), html_to_text(home.text))]
        for u in pages:
            try:
                r = await ctx.http.get(u, timeout=12, retries=0)
                if r.status_code == 200 and "html" in r.headers.get("content-type", ""):
                    texts.append((u, html_to_text(r.text)))
            except Exception:
                continue

        emails, phones, org = set(), set(), {}
        mgmt: dict[str, tuple[str, str]] = {}   # Name → (Seite, Fundstelle)
        for url, text in texts:
            t = deobfuscate(text)
            for m in EMAIL_RE.findall(t):
                if not m.lower().endswith((".png", ".jpg", ".gif", ".svg", ".webp")):
                    emails.add(m.lower())
            for m in re.findall(r'mailto:([^"\'?>\s]+)', t, re.I):
                emails.add(m.lower())
            if re.search(r"impressum|imprint|legal", url, re.I):
                phones.update(p.strip() for p in PHONE_RE.findall(t)[:5])
                for m in MGMT_RE.finditer(t):
                    for n in split_names(m.group(1)):
                        mgmt.setdefault(n, (url, " ".join(m.group(0).split())[:200]))
                if (m := HRB_RE.search(t)):
                    org["register"] = f"{m.group(1).upper()} {m.group(2).strip()}"
                if (m := COURT_RE.search(t)):
                    org["court"] = "Amtsgericht " + re.split(r"\s+(?:HR[AB]|Registernummer|,)", m.group(1))[0].strip()
                if (m := VAT_RE.search(t)):
                    org["vat_id"] = m.group(0).replace(" ", "")
                org["imprint_url"] = url

        for e in sorted(emails):
            ctx.emit("email", e, {"found_on": "Website"}, rel="published_email")
        if org or phones:
            ctx.update(ent, {"imprint": {**org, "phones": sorted(phones)[:5]}})
        org_ent = ctx.entity("organization", ctx.org) if ctx.org else ent
        for name, (url, line) in sorted(mgmt.items()):
            record_person(ctx, name, att.assess_imprint(), basis="imprint", source="Impressum", url=url,
                          snippet=line, role="Geschäftsführer/in (Impressum)", parent=org_ent,
                          other_names=list(mgmt))
        ctx.log(f"{len(texts)} Seiten gelesen · {len(emails)} E-Mails · {len(mgmt)} Personen im Impressum")
