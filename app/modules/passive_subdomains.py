"""Passive Subdomain-Quellen: Certificate Transparency, Passive DNS, Scan-Archive."""
from __future__ import annotations

from collections import Counter

from ..core.module import Module


class CrtSh(Module):
    name = "crtsh"
    title = "Certificate Transparency (crt.sh)"
    description = "Alle jemals öffentlich ausgestellten Zertifikate → Subdomains, Aussteller"
    category = "Subdomains"
    consumes = ("domain",)
    notes = "crt.sh ist oft langsam oder überlastet; Certspotter dient als Ergänzung."

    async def run(self, ent, ctx):
        r = await ctx.http.get("https://crt.sh/", params={"q": f"%.{ent.value}", "output": "json"},
                               timeout=120, retries=3)
        if r.status_code != 200:
            ctx.log(f"crt.sh HTTP {r.status_code}", "warn")
            return
        rows = r.json()
        names, issuers = set(), Counter()
        for row in rows:
            issuers[row.get("issuer_name", "?").split("O=")[-1].split(",")[0]] += 1
            for n in row.get("name_value", "").split("\n"):
                names.add(n.strip().lower())
        for n in names:
            ctx.emit("hostname", n, rel="ct_log")
        ctx.update(ent, {"ct": {"certificates": len(rows), "issuers": issuers.most_common(5)}})
        ctx.log(f"{len(names)} Namen aus {len(rows)} Zertifikaten")


class CertSpotter(Module):
    name = "certspotter"
    title = "Certificate Transparency (Certspotter)"
    description = "Zweite CT-Quelle, ohne Schlüssel mit kleinem Kontingent"
    category = "Subdomains"
    consumes = ("domain",)

    async def run(self, ent, ctx):
        r = await ctx.http.get("https://api.certspotter.com/v1/issuances",
                               params={"domain": ent.value, "include_subdomains": "true", "expand": "dns_names"})
        if r.status_code != 200:
            ctx.log(f"Certspotter HTTP {r.status_code}", "warn")
            return
        names = {n for item in r.json() for n in item.get("dns_names", [])}
        for n in names:
            ctx.emit("hostname", n, rel="ct_log")


class HackerTarget(Module):
    name = "hackertarget"
    title = "HackerTarget Host-Suche"
    description = "Passive DNS-Daten (Host + IP)"
    category = "Subdomains"
    consumes = ("domain",)
    notes = "Ohne Schlüssel ca. 50 Abfragen/Tag."

    async def run(self, ent, ctx):
        r = await ctx.http.get("https://api.hackertarget.com/hostsearch/", params={"q": ent.value})
        text = r.text.strip()
        if r.status_code != 200 or "API count exceeded" in text or text.startswith("error"):
            ctx.log(f"HackerTarget: {text[:120]}", "warn")
            return
        for line in text.splitlines():
            host, _, ip = line.partition(",")
            h = ctx.emit("hostname", host, rel="passive_dns")
            if h and ip:
                ctx.emit("ip", ip, rel="resolved_to (passiv)", parent=h)


class Otx(Module):
    name = "otx"
    title = "AlienVault OTX"
    description = "Passive DNS + Erwähnungen in Threat-Intel-Pulses (z. B. Phishing-Kampagnen)"
    category = "Subdomains"
    consumes = ("domain",)
    key_note = "optional: kostenloser OTX-Key erhöht Limits"

    async def run(self, ent, ctx):
        headers = {"X-OTX-API-KEY": ctx.settings.otx_api_key} if ctx.settings.otx_api_key else {}
        base = f"https://otx.alienvault.com/api/v1/indicators/domain/{ent.value}"
        r = await ctx.http.get(f"{base}/passive_dns", headers=headers, timeout=60)
        if r.status_code == 200:
            for rec in r.json().get("passive_dns", []):
                h = ctx.emit("hostname", rec.get("hostname", ""), rel="passive_dns")
                addr = rec.get("address", "")
                if h and h.in_scope and rec.get("record_type") in ("A", "AAAA"):
                    ctx.emit("ip", addr, rel="resolved_to (passiv)", parent=h)
        r = await ctx.http.get(f"{base}/general", headers=headers, timeout=60)
        if r.status_code == 200:
            pulses = r.json().get("pulse_info", {}).get("count", 0)
            if pulses:
                ctx.finding("medium", f"Domain in {pulses} OTX-Threat-Pulses erwähnt",
                            "Kann auf Phishing-Kampagnen mit Ihrer Marke, Kompromittierung oder "
                            "Fehlalarme hinweisen. Pulses manuell sichten.", category="Threat Intel",
                            kind="otx_pulses",
                            evidence={"Pulses": pulses,
                                      "Pulse-Namen (Auszug)": [p.get("name", "") for p in
                                                               r.json().get("pulse_info", {}).get("pulses", [])[:15]],
                                      "OTX-Seite": f"https://otx.alienvault.com/indicator/domain/{ent.value}"})


class Urlscan(Module):
    name = "urlscan"
    title = "urlscan.io"
    description = "Öffentliche Scans: Hosts, IPs, Seiten – auch Phishing-Seiten, die Ihre Domain nennen"
    category = "Subdomains"
    consumes = ("domain",)
    key_note = "optional: kostenloser Key erhöht Limits"

    async def run(self, ent, ctx):
        headers = {"API-Key": ctx.settings.urlscan_api_key} if ctx.settings.urlscan_api_key else {}
        r = await ctx.http.get("https://urlscan.io/api/v1/search/",
                               params={"q": f"domain:{ent.value}", "size": 100}, headers=headers)
        if r.status_code != 200:
            ctx.log(f"urlscan HTTP {r.status_code}", "warn")
            return
        for res in r.json().get("results", []):
            page = res.get("page", {})
            h = ctx.emit("hostname", page.get("domain", ""), rel="urlscan")
            if h and h.in_scope and page.get("ip"):
                ctx.emit("ip", page["ip"], rel="resolved_to (urlscan)", parent=h)


class Subfinder(Module):
    name = "subfinder"
    title = "subfinder (ProjectDiscovery)"
    description = "Bündelt Dutzende passive Quellen; nutzt eigene Provider-Keys aus ~/.config/subfinder"
    category = "Subdomains"
    consumes = ("domain",)
    requires_binary = "subfinder"
    timeout = 600

    async def run(self, ent, ctx):
        import asyncio
        import json

        proc = await asyncio.create_subprocess_exec(
            "subfinder", "-d", ent.value, "-silent", "-oJ", "-all",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        n = 0
        assert proc.stdout
        async for line in proc.stdout:
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if ctx.emit("hostname", item.get("host", ""), {"sources": [item.get("source", "")]},
                        rel="subfinder"):
                n += 1
        await proc.wait()
        ctx.log(f"{n} Hosts von subfinder")
