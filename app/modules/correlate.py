"""Korrelation am Ende eines Scans: E-Mail-Schema, Sammelbefunde."""
from __future__ import annotations

import re
import unicodedata
from collections import Counter

from ..core.attribution import is_confirmed
from ..core.module import Module

FUNCTIONAL = {"info", "kontakt", "contact", "office", "service", "support", "datenschutz", "privacy", "jobs",
              "bewerbung", "karriere", "career", "presse", "press", "marketing", "sales", "vertrieb", "noreply",
              "no-reply", "webmaster", "postmaster", "abuse", "security", "hr", "personal", "buchhaltung",
              "rechnung", "invoice", "einkauf", "zentrale", "mail", "hello", "hallo", "team", "dsb", "it"}

PATTERNS = {
    "vorname.nachname": lambda f, l: f"{f}.{l}",
    "v.nachname": lambda f, l: f"{f[0]}.{l}",
    "vnachname": lambda f, l: f"{f[0]}{l}",
    "vornamenachname": lambda f, l: f"{f}{l}",
    "nachname": lambda f, l: l,
    "vorname": lambda f, l: f,
    "nachname.vorname": lambda f, l: f"{l}.{f}",
    "vorname_nachname": lambda f, l: f"{f}_{l}",
    "vorname-nachname": lambda f, l: f"{f}-{l}",
}


def ascii_name(s: str) -> str:
    s = s.lower().replace("ä", "ae").replace("ö", "oe").replace("ü", "ue").replace("ß", "ss")
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z-]", "", s)


def shape(local: str) -> str | None:
    if re.fullmatch(r"[a-z]{2,}\.[a-z-]{2,}", local):
        return "vorname.nachname"
    if re.fullmatch(r"[a-z]\.[a-z-]{2,}", local):
        return "v.nachname"
    if re.fullmatch(r"[a-z]{2,}_[a-z]{2,}", local):
        return "vorname_nachname"
    if re.fullmatch(r"[a-z]{2,}-[a-z]{2,}", local):
        return "vorname-nachname"
    return None


class EmailPattern(Module):
    name = "email_pattern"
    title = "E-Mail-Schema ableiten"
    description = "Leitet das Adressschema ab (z. B. vorname.nachname@) – Basis für Phishing-Simulationen"
    category = "Organisation & Personen"
    consumes = ()

    async def finalize(self, ctx):
        emails = [e["value"] for e in ctx.entities("email") if e["in_scope"] and e["value"].endswith("@" + ctx.root)]
        locals_ = [e.split("@")[0] for e in emails]
        personal = [l for l in locals_ if l not in FUNCTIONAL]
        functional = sorted(set(locals_) - set(personal))

        persons = [p for p in ctx.entities("person") if p["data"].get("name") and is_confirmed(p)]
        votes: Counter = Counter()
        for p in persons:
            parts = [ascii_name(x) for x in p["data"]["name"].split() if not x.endswith(".")]
            if len(parts) < 2:
                continue
            f, l = parts[0], parts[-1]
            for pname, fn in PATTERNS.items():
                if fn(f, l) in personal:
                    votes[pname] += 3
        for l in personal:
            if (s := shape(l)):
                votes[s] += 1

        root = ctx.entity("domain", ctx.root)
        if functional:
            ctx.update(root, {"functional_mailboxes": [f"{x}@{ctx.root}" for x in functional]})
        if not votes:
            return
        pattern, score = votes.most_common(1)[0]
        ctx.update(root, {"email_pattern": {"pattern": f"{pattern}@{ctx.root}", "basis": len(personal),
                                            "confidence": "hoch" if score >= 5 else "mittel" if score >= 2 else "niedrig"}})
        ctx.finding("info", f"Vermutetes E-Mail-Schema: {pattern}@{ctx.root}",
                    f"Abgeleitet aus {len(personal)} persönlichen Adressen. Angreifer kombinieren das Schema mit "
                    "Namen aus LinkedIn/XING für gezieltes Phishing.", entity=root, category="Social Engineering",
                    kind="email_pattern",
                    evidence={"Schema": f"{pattern}@{ctx.root}", "Basis (persönliche Adressen)": len(personal),
                              "Konfidenz": "hoch" if score >= 5 else "mittel" if score >= 2 else "niedrig",
                              "Stimmen je Schema": dict(votes.most_common(6)),
                              "Funktionspostfächer": [f"{x}@{ctx.root}" for x in functional][:20]})

        # Kandidaten-Adressen nur, wenn Klarnamen ausdrücklich gespeichert werden dürfen
        if ctx.settings.store_person_names and pattern in PATTERNS:
            for p in persons:
                parts = [ascii_name(x) for x in p["data"]["name"].split() if not x.endswith(".")]
                if len(parts) >= 2:
                    addr = f"{PATTERNS[pattern](parts[0], parts[-1])}@{ctx.root}"
                    pent = ctx.entity("person", p["value"])
                    ctx.emit("email_candidate", addr, {"pattern": pattern, "verified": False},
                             rel="likely_email", parent=pent)
