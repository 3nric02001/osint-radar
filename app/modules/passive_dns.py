"""Passive DNS in der Breite: VirusTotal und SecurityTrails (Gratis-Keys), Reverse-pDNS je IP (Mnemonic, Robtex)."""
from __future__ import annotations

import ipaddress
import json
from collections import defaultdict

from ..core.module import Module
from ..core.related import add_related, looks_related, name_tokens, registrable_domain
from ..core.scope import host_in_root

CDN_PROVIDERS = {"Cloudflare", "Fastly", "AWS CloudFront", "Akamai"}


class VirusTotal(Module):
    name = "virustotal"
    title = "VirusTotal (Passive DNS)"
    description = "Subdomains aus den DNS-Auflösungen, die VirusTotal bei Datei- und URL-Analysen gesehen hat"
    category = "Subdomains"
    consumes = ("domain",)
    requires_any = ("virustotal_api_key",)
    key_note = "kostenloser Key (4 Anfragen/Minute, 500/Tag)"
    notes = "Free-API laut VirusTotal nicht für kommerzielle Produkte; für Eigenanalyse üblich – AGB prüfen."
    timeout = 300
    max_pages = 10

    async def run(self, ent, ctx):
        headers = {"x-apikey": ctx.settings.virustotal_api_key}
        url = f"https://www.virustotal.com/api/v3/domains/{ent.value}/subdomains"
        params: dict = {"limit": 40}
        n = 0
        for _ in range(self.max_pages):
            r = await ctx.http.get(url, params=params, headers=headers, timeout=60)
            if r.status_code != 200:
                ctx.log(f"VirusTotal HTTP {r.status_code}", "warn")
                break
            j = r.json()
            for item in j.get("data", []):
                if ctx.emit("hostname", item.get("id", ""), rel="passive_dns (VirusTotal)"):
                    n += 1
            cursor = (j.get("meta") or {}).get("cursor")
            if not cursor:
                break
            params = {"limit": 40, "cursor": cursor}
        ctx.log(f"{n} Hosts von VirusTotal")


class SecurityTrails(Module):
    name = "securitytrails"
    title = "SecurityTrails (Passive DNS)"
    description = "Subdomains aus einem der größten Passive-DNS-Bestände"
    category = "Subdomains"
    consumes = ("domain",)
    requires_any = ("securitytrails_api_key",)
    key_note = "kostenloser Key (50 Anfragen/Monat)"

    async def run(self, ent, ctx):
        r = await ctx.http.get(f"https://api.securitytrails.com/v1/domain/{ent.value}/subdomains",
                               params={"children_only": "false", "include_inactive": "true"},
                               headers={"APIKEY": ctx.settings.securitytrails_api_key}, timeout=60)
        if r.status_code != 200:
            ctx.log(f"SecurityTrails HTTP {r.status_code}", "warn")
            return
        subs = r.json().get("subdomains", [])
        for s in subs:
            ctx.emit("hostname", f"{s}.{ent.value}", rel="passive_dns (SecurityTrails)")
        ctx.log(f"{len(subs)} Hosts von SecurityTrails")


class ReversePassiveDns(Module):
    name = "reverse_pdns"
    title = "Reverse Passive DNS (Mnemonic, Robtex)"
    description = ("Welche Namen zeigten historisch auf eigene IPs? Findet vergessene Hosts und weitere Domains "
                   "der Organisation")
    category = "Subdomains"
    consumes = ("ip",)
    notes = "Freie Kontingente (Mnemonic ca. 100, Robtex wenige Anfragen pro Stunde) – max. 40 IPs je Scan."
    max_ips = 40
    shared_threshold = 150   # mehr fremde Namen auf einer IP → Shared Hosting/CDN, keine Kandidaten ableiten

    def __init__(self):
        self._used: dict[str, int] = defaultdict(int)
        self._exhausted: dict[str, set] = defaultdict(set)   # Quellen mit erschöpftem Kontingent je Scan

    async def _mnemonic(self, ip, ctx) -> set[str]:
        if "mnemonic" in self._exhausted[ctx.scan_id]:
            return set()
        r = await ctx.http.get(f"https://api.mnemonic.no/pdns/v3/{ip}", params={"limit": 500}, timeout=40,
                               retries=1)
        if r.status_code in (402, 429):
            self._exhausted[ctx.scan_id].add("mnemonic")
            ctx.log(f"Mnemonic: Kontingent erschöpft (HTTP {r.status_code}) – für diesen Scan pausiert", "warn")
            return set()
        if r.status_code != 200:
            ctx.log(f"Mnemonic HTTP {r.status_code} für {ip}", "warn")
            return set()
        return {d.get("query", "") for d in r.json().get("data", []) if d.get("rrtype") in ("a", "aaaa")}

    async def _robtex(self, ip, ctx) -> set[str]:
        if "robtex" in self._exhausted[ctx.scan_id]:
            return set()
        r = await ctx.http.get(f"https://freeapi.robtex.com/pdns/reverse/{ip}", timeout=40, retries=1)
        if r.status_code == 429:
            self._exhausted[ctx.scan_id].add("robtex")
            ctx.log("Robtex: Kontingent erschöpft (HTTP 429) – für diesen Scan pausiert", "warn")
            return set()
        if r.status_code != 200:
            ctx.log(f"Robtex HTTP {r.status_code} für {ip}", "warn")
            return set()
        names = set()
        for line in r.text.splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("rrname"):   # Fehlerantworten kommen als Liste/Text
                names.add(rec["rrname"])
        return names

    async def _cloud(self, ip, ctx) -> str:
        """Cloud-Anbieter der IP, falls das Modul cloud_ranges im Scan aktiv ist (Index wird geteilt)."""
        if not any(m.name == "cloud_ranges" for m in ctx.run.modules):
            return ""
        from .cloud import shared_index
        hit = (await shared_index(ctx.http, ctx.log)).lookup(ip)
        return hit["provider"] if hit else ""

    async def run(self, ent, ctx):
        try:
            if not ent.in_scope or not ipaddress.ip_address(ent.value).is_global:
                return
        except ValueError:
            return
        if (ent.data.get("cloud") or {}).get("provider") in CDN_PROVIDERS or ent.data.get("shared_hosting"):
            return
        if self._used[ctx.scan_id] >= self.max_ips:
            return
        self._used[ctx.scan_id] += 1
        names: set[str] = set()
        for fn in (self._mnemonic, self._robtex):
            try:
                names |= await fn(ent.value, ctx)
            except Exception as e:  # eine Quelle darf die andere nicht verhindern
                ctx.log(f"{fn.__name__[1:]}: {type(e).__name__}", "warn")
        names = {n.lower().rstrip(".") for n in names if n}
        own = {n for n in names if host_in_root(n, ctx.root)}
        foreign = {registrable_domain(n) for n in names - own}
        for n in own:
            ctx.emit("hostname", n, rel="passive_dns (reverse)")
        ctx.update(ent, {"reverse_pdns": {"own": len(own), "foreign_domains": len(foreign)}})
        if len(foreign) > self.shared_threshold:
            ctx.update(ent, {"shared_hosting": True})
            return
        tokens = name_tokens(ctx.root, ctx.org)
        # Cloud-IPs werden zwischen Kunden neu vergeben: frühere Namen ohne Namensbezug gehören oft Fremden
        provider = await self._cloud(ent.value, ctx) if foreign else ""
        if provider in CDN_PROVIDERS:
            return
        for dom in foreign:
            if looks_related(dom, tokens):
                add_related(ctx, dom, f"Zeigte auf eigene IP: {ent.value}", 35)
            elif len(foreign) <= 20 and not provider:
                # Wenige fremde Namen auf einer eigenen IP: oft Produkt- oder Kampagnen-Domains. Schwaches
                # Signal – erst die DNS-/Tenant-Prüfung am Scan-Ende entscheidet.
                add_related(ctx, dom, f"Zeigte auf eigene IP (ohne Namensbezug): {ent.value}", 20)
