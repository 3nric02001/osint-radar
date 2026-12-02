"""Typosquatting: registrierte Lookalike-Domains der eigenen Domain (dnstwist).

dnstwist erzeugt Tausende Varianten (Buchstabendreher, Homoglyphen, andere TLDs …) und prüft
per DNS, welche davon registriert sind. Das Ziel selbst wird dabei nicht kontaktiert.
Bewusst NICHT genutzt: --mxcheck/--banners/--lsh/--phash – die würden die (fremden, evtl.
bösartigen) Lookalike-Server aktiv ansprechen.

Lookalike-Domains liegen außerhalb des Scopes: Sie werden gespeichert, aber nicht weiter
verfolgt. Varianten, die dieselben Nameserver oder Mailserver wie das Original nutzen, gelten
als vermutlich eigene Defensiv-Registrierung.
"""
from __future__ import annotations

import json
import os

from ..core import tools
from ..core.module import Module

MAX_EMIT = 300           # so viele Lookalikes landen höchstens als Entität im Graphen
MAX_SINGLE_FINDINGS = 10  # Einzel-Findings für Lookalikes mit Mailserver, Rest in der Zusammenfassung


def _clean(values) -> list[str]:
    """Entfernt dnstwist-Platzhalter (!ServFail …) und Null-MX."""
    out = []
    for v in values or []:
        v = str(v).strip().rstrip(".").lower()
        if v and not v.startswith("!"):
            out.append(v)
    return out


def parse_dnstwist(rows: list[dict]) -> tuple[dict, list[dict]]:
    """Trennt den Original-Eintrag von den registrierten Varianten und normalisiert die Felder."""
    original: dict = {"ns": set(), "mx": set()}
    variants = []
    for row in rows:
        ns, mx = _clean(row.get("dns_ns")), _clean(row.get("dns_mx"))
        if row.get("fuzzer") == "*original":
            original = {"ns": set(ns), "mx": set(mx)}
            continue
        a = _clean(row.get("dns_a")) + _clean(row.get("dns_aaaa"))
        if not (a or mx or ns):
            continue
        variants.append({"domain": row.get("domain", ""), "fuzzer": row.get("fuzzer", ""),
                         "a": a, "mx": mx, "ns": ns})
    for v in variants:
        v["own_infrastructure"] = bool(set(v["ns"]) & original["ns"] or set(v["mx"]) & original["mx"])
    return original, variants


class Typosquatting(Module):
    name = "typosquat"
    title = "Typosquatting (dnstwist)"
    description = "Registrierte Lookalike-Domains (Tippfehler, Homoglyphen, andere TLDs) – v. a. mit Mailserver"
    category = "Threat Intel"
    consumes = ("domain",)
    requires_binary = "dnstwist"
    notes = "Nur DNS-Abfragen über den Resolver; Lookalike-Server werden nicht kontaktiert."
    timeout = 900

    async def run(self, ent, ctx):
        if ent.value != ctx.root:
            return
        args = ["dnstwist", "--registered", "--all", "--format", "json",
                "--threads", os.getenv("DNSTWIST_THREADS", "20")]
        if os.getenv("DNSTWIST_NAMESERVERS"):
            args += ["--nameservers", os.getenv("DNSTWIST_NAMESERVERS", "")]
        res = await tools.run_tool(args + [ent.value], timeout=self.timeout - 30)
        if res.returncode != 0:
            ctx.log(f"dnstwist fehlgeschlagen (Code {res.returncode}): {res.tail()}", "warn")
            return
        try:
            rows = json.loads(res.stdout or "[]")
        except ValueError:
            ctx.log("dnstwist lieferte kein gültiges JSON", "warn")
            return

        _, variants = parse_dnstwist(rows)
        # Mailfähige, fremde Lookalikes zuerst – die sind für Phishing/BEC am gefährlichsten
        variants.sort(key=lambda v: (v["own_infrastructure"], not v["mx"], v["domain"]))
        foreign = [v for v in variants if not v["own_infrastructure"]]
        with_mx = [v for v in foreign if v["mx"]]
        own = len(variants) - len(foreign)

        for v in variants[:MAX_EMIT]:
            ctx.emit("domain", v["domain"], {"lookalike": {k: v[k] for k in
                                                           ("fuzzer", "a", "mx", "ns", "own_infrastructure")}},
                     rel="lookalike")
        if len(variants) > MAX_EMIT:
            ctx.log(f"{len(variants)} Lookalikes – nur die ersten {MAX_EMIT} im Graphen", "warn")

        for v in with_mx[:MAX_SINGLE_FINDINGS]:
            ctx.finding(
                "medium", f"Lookalike-Domain mit Mailserver: {v['domain']}",
                f"Variante „{v['fuzzer']}“ ist registriert und kann E-Mails empfangen/versenden "
                f"(MX: {', '.join(v['mx'][:3])}; A: {', '.join(v['a'][:3]) or '–'}). Typisch für Phishing, "
                "CEO-Fraud und das Abfangen vertippter E-Mails. Empfehlung: im Mail-Gateway markieren/blocken, "
                "beobachten, ggf. Takedown oder UDRP-Verfahren.", category="Threat Intel",
                kind="typosquat_mx",
                evidence={"Lookalike-Domain": v["domain"], "Permutation (dnstwist)": v["fuzzer"],
                          "MX": v["mx"], "A": v["a"], "NS": v["ns"]})

        ctx.update(ent, {"typosquatting": {"registered": len(variants), "foreign": len(foreign),
                                           "with_mx": len(with_mx), "own_infrastructure": own}})
        if foreign:
            examples = ", ".join(v["domain"] for v in foreign[:8])
            ctx.finding(
                "low", f"{len(foreign)} registrierte Lookalike-Domains",
                f"Davon {len(with_mx)} mit Mailserver. Beispiele: {examples}."
                + (f" {own} weitere nutzen dieselben Name-/Mailserver wie {ctx.root} "
                   "(vermutlich eigene Defensiv-Registrierungen)." if own else ""),
                entity=ent, category="Threat Intel", kind="typosquat_registered",
                evidence={"Registrierte Varianten": len(variants), "Fremd registriert": len(foreign),
                          "Davon mit Mailserver": len(with_mx), "Eigene Infrastruktur": own,
                          "Lookalikes (Auszug)": [f"{v['domain']} ({v['fuzzer']}{', MX' if v['mx'] else ''})"
                                                  for v in foreign[:40]]})
        ctx.log(f"{len(variants)} registrierte Varianten, {len(with_mx)} fremde mit MX, {own} eigene")
