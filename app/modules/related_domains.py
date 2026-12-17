"""Weitere Root-Domains der Organisation finden und zuordnen (Attribution mit Konfidenz).

- m365_tenant: Microsoft-365-Tenant der Domain (Tenant-ID, Markenname, Föderation/ADFS)
- crtsh_org: Zertifikate, die auf den Firmennamen (Subject O=) ausgestellt wurden → Hosts und Domains
- related_domains: sammelt alle Kandidaten, prüft sie am Scan-Ende per DNS und Tenant-Abgleich und
  bewertet sie (Konfidenz 0–100, Gründe nachvollziehbar). Kandidaten werden nicht automatisch gescannt.
"""
from __future__ import annotations

import re

import dns.exception
import dns.resolver

from ..core.attribution import fold
from ..core.module import Module
from ..core.related import (add_related, is_platform, looks_related, name_tokens, registrable_domain, score,
                            status, STRONG, POSSIBLE)
from ..core.scope import host_in_root

TENANT_RE = re.compile(r"login\.microsoftonline\.com/([0-9a-f-]{36})/", re.I)

# Massen-Anbieter: gleiche Nameserver/Mailserver sagen dort nichts über einen gemeinsamen Betreiber
GENERIC_NS = {
    "cloudflare.com", "awsdns-00.com", "azure-dns.com", "azure-dns.net", "azure-dns.org", "azure-dns.info",
    "domaincontrol.com", "ui-dns.com", "ui-dns.de", "ui-dns.org", "ui-dns.biz", "googledomains.com", "google.com",
    "nsone.net", "ultradns.com", "ultradns.net", "ultradns.org", "ultradns.biz", "dnsmadeeasy.com", "akam.net",
    "inwx.de", "inwx.eu", "inwx.net", "hetzner.com", "hetzner.de", "your-server.de", "ovh.net", "strato.de",
    "rzone.de", "ionos.de", "ionos.com", "kundenserver.de", "registrar-servers.com", "he.net", "dynect.net",
    "gandi.net", "digitalocean.com", "linode.com", "cscdns.net", "cscdns.uk", "markmonitor.com", "safenames.net",
    "dns.com", "name.com", "hostinger.com", "one.com", "netcup.net", "checkdomain.de", "df.eu", "variomedia.de",
    "nameserver.net", "worldnic.com", "wixdns.net", "squarespacedns.com", "vercel-dns.com", "netlify.com",
}
GENERIC_MX = {
    "outlook.com", "google.com", "googlemail.com", "pphosted.com", "ppe-hosted.com", "mimecast.com",
    "messagelabs.com", "iphmx.com", "hornetsecurity.com", "retarus.com", "ionos.de", "ionos.com",
    "kundenserver.de", "secureserver.net", "zoho.com", "zoho.eu", "strato.de", "rzone.de", "your-server.de",
    "mailbox.org", "protonmail.ch", "icloud.com", "yandex.net", "mxrouting.net", "emailsrvr.com",
    "barracudanetworks.com", "trendmicro.eu", "trendmicro.com", "sophos.com", "eu.sophos.com", "spamexperts.com",
    "nospamproxy.de", "antispameurope.com", "hornetsecurity.de", "mailcontrol.com",
}


def _ns_provider(host: str) -> str:
    reg = registrable_domain(host)
    return "awsdns-00.com" if reg.startswith("awsdns-") else reg


async def m365_info(ctx, domain: str) -> dict:
    """Tenant-ID und Föderations-Infos einer Domain über öffentliche Microsoft-Endpunkte (kein Login)."""
    info: dict = {}
    try:
        r = await ctx.http.get(f"https://login.microsoftonline.com/{domain}/.well-known/openid-configuration",
                               timeout=20, retries=1)
        if r.status_code == 200:
            m = TENANT_RE.search(r.json().get("token_endpoint", ""))
            if m:
                info["tenant_id"] = m.group(1).lower()
    except Exception:
        pass
    if not info:
        return info
    try:
        r = await ctx.http.get("https://login.microsoftonline.com/getuserrealm.srf",
                               params={"login": f"nutzer@{domain}", "json": "1"}, timeout=20, retries=1)
        if r.status_code == 200:
            j = r.json()
            info.update({k: v for k, v in {"namespace": j.get("NameSpaceType"),
                                          "brand": j.get("FederationBrandName"),
                                          "auth_url": j.get("AuthURL")}.items() if v})
    except Exception:
        pass
    return info


class M365Tenant(Module):
    name = "m365_tenant"
    title = "Microsoft-365-Tenant"
    description = "Tenant-ID, Markenname und Föderation (ADFS-Server) der Domain – Anker für die Domain-Zuordnung"
    category = "Zuordnung"
    consumes = ("domain",)
    notes = "Öffentliche Microsoft-Anmeldeendpunkte, ohne Anmeldung und ohne Benutzerprüfung."

    async def run(self, ent, ctx):
        if ent.value != ctx.root:
            return
        info = await m365_info(ctx, ent.value)
        if not info:
            ctx.log("Domain gehört zu keinem Microsoft-365-Tenant")
            return
        ctx.update(ent, {"m365": info})
        ctx.emit("technology", "Microsoft Entra ID / Microsoft 365", {"kind": "SaaS (Tenant)"}, rel="uses")
        auth_host = (re.match(r"https?://([^/:]+)", info.get("auth_url", "")) or [None, ""])[1].lower()
        if auth_host:
            ctx.emit("hostname", auth_host, {"role": "Föderation (ADFS/IdP)"}, rel="federation")
        ctx.log(f"Tenant {info['tenant_id']} · {info.get('brand', '')} · {info.get('namespace', '')}")


class CertOrgSearch(Module):
    name = "crtsh_org"
    title = "Zertifikate auf den Firmennamen (crt.sh)"
    description = ("Sucht Zertifikate mit dem Firmennamen im Subject (O=) – findet Hosts unter anderen Domains, "
                   "die die Organisation betreibt (Reverse-WHOIS-Ersatz)")
    category = "Zuordnung"
    consumes = ("domain",)
    notes = "Nur OV-/EV-Zertifikate tragen den Firmennamen; crt.sh ist zeitweise überlastet."
    timeout = 400
    max_names = 4

    async def _names(self, ctx) -> list[str]:
        names = [ctx.org] if ctx.org else []
        info = await m365_info(ctx, ctx.root)
        if info.get("brand"):
            names.append(info["brand"])
        out, seen = [], set()
        for n in names:
            for v in (n, n.replace("ä", "ae").replace("ö", "oe").replace("ü", "ue").replace("Ä", "Ae")
                      .replace("Ö", "Oe").replace("Ü", "Ue").replace("ß", "ss")):
                v = v.strip()
                if v and v.casefold() not in seen and len(fold(v)) >= 4:
                    seen.add(v.casefold())
                    out.append(v)
        return out[: self.max_names]

    async def run(self, ent, ctx):
        if ent.value != ctx.root:
            return
        names = await self._names(ctx)
        if not names:
            ctx.log("Kein Firmenname angegeben und kein Microsoft-Markenname gefunden – übersprungen")
            return
        hosts_in, related = 0, set()
        for org in names:
            r = await ctx.http.get("https://crt.sh/", params={"O": org, "output": "json"}, timeout=150, retries=2)
            if r.status_code != 200:
                ctx.log(f"crt.sh HTTP {r.status_code} für O={org}", "warn")
                continue
            try:
                rows = r.json()
            except ValueError:
                continue
            for row in rows[:5000]:
                cn = (row.get("common_name") or "").lower().lstrip("*.")
                if not cn or " " in cn:
                    continue
                if host_in_root(cn, ctx.root):
                    if ctx.emit("hostname", cn, rel="ct_log (Organisation)"):
                        hosts_in += 1
                elif add_related(ctx, cn, f"CT-Zertifikat auf die Organisation ausgestellt: O={org}", 50):
                    related.add(registrable_domain(cn))
        ctx.log(f"O=-Suche ({', '.join(names)}): {hosts_in} eigene Hosts, {len(related)} weitere Domains")


class RelatedDomains(Module):
    name = "related_domains"
    title = "Zugehörige Domains bewerten"
    description = ("Führt alle Hinweise auf weitere Domains zusammen (Zertifikate, Wikidata, Tracking-IDs, "
                   "Reverse-DNS, Links) und prüft sie per Nameserver, Mailserver und Microsoft-Tenant")
    category = "Zuordnung"
    consumes = ()
    notes = "Prüft am Scan-Ende bis zu RELATED_VERIFY_MAX Kandidaten per DNS; Kandidaten werden nicht gescannt."
    timeout = 900

    def _collect_hostname_signals(self, ctx) -> None:
        """Fremde Hostnamen aus dem Scan, die auf einen gemeinsamen Betreiber hindeuten."""
        tokens = name_tokens(ctx.root, ctx.org)
        scope = {e["id"]: e["in_scope"] for e in ctx.entities()}
        rels = ctx.run.store.get_relations(ctx.scan_id)
        # Zertifikate mit vielen fremden SANs (z. B. geteilte CDN-Zertifikate) sagen nichts über den Betreiber
        san_domains: dict[str, set] = {}
        for rel in rels:
            if rel.get("label") == "tls_san" and rel.get("dst", "").startswith("hostname:"):
                h = rel["dst"].split(":", 1)[1]
                if not host_in_root(h, ctx.root):
                    san_domains.setdefault(rel["src"], set()).add(registrable_domain(h))
        for rel in rels:
            dst, label = rel.get("dst", ""), rel.get("label", "")
            if not dst.startswith("hostname:") or not scope.get(rel.get("src", "")):
                continue
            host = dst.split(":", 1)[1]
            if host_in_root(host, ctx.root) or is_platform(host):
                continue
            parent = ctx.entity("hostname", host)
            if label == "tls_san" and len(san_domains.get(rel["src"], ())) <= 10:
                add_related(ctx, host, f"Im TLS-Zertifikat eines eigenen Hosts (SAN): {rel['src'].split(':', 1)[1]}",
                            55, parent=parent)
            elif label in ("hostname_on_ip", "cname", "ptr", "mx", "ns") and looks_related(host, tokens):
                add_related(ctx, host, f"Im Scan gefunden ({label}) mit Namensbezug: {host}", 30, parent=parent)

    async def _dns(self, name: str, rdtype: str) -> list[str] | None:
        from .dns_records import _resolver
        try:
            ans = await _resolver().resolve(name, rdtype)
        except dns.resolver.NXDOMAIN:
            return None
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            return []
        if rdtype == "MX":
            return [a.exchange.to_text().rstrip(".").lower() for a in ans]
        return [a.to_text().rstrip(".").lower() for a in ans]

    async def _verify(self, ctx, dom: str, ref: dict) -> tuple[list[dict], dict]:
        sigs: list[dict] = []
        ns = await self._dns(dom, "NS")
        if ns is None:
            return sigs, {"registered": False}
        mx = await self._dns(dom, "MX") or []
        facts: dict = {"registered": True, "ns": ns[:6], "mx": mx[:6]}
        ns_prov, mx_prov = {_ns_provider(h) for h in ns}, {registrable_domain(h) for h in mx}
        shared_ns = (ns_prov & ref["ns_prov"]) - GENERIC_NS
        if shared_ns:
            sigs.append({"reason": f"Gleicher Nameserver-Betreiber: {', '.join(sorted(shared_ns))}", "points": 20})
        elif ns and set(ns) == ref["ns"] and len(ns) >= 2:
            sigs.append({"reason": "Identisches Nameserver-Paar (gleiches Anbieterkonto)", "points": 15})
        shared_mx = (mx_prov & ref["mx_prov"]) - GENERIC_MX
        if shared_mx:
            sigs.append({"reason": f"Gleicher Mailserver: {', '.join(sorted(shared_mx))}", "points": 20})
        if ref.get("tenant_id"):
            info = await m365_info(ctx, dom)
            if info.get("tenant_id") == ref["tenant_id"]:
                sigs.append({"reason": f"Gleicher Microsoft-365-Tenant: {ref['tenant_id']}", "points": 45})
                facts["m365_tenant"] = "gleich"
            elif info.get("tenant_id"):
                facts["m365_tenant"] = "anderer Tenant"
        if looks_related(dom, ref["tokens"]):
            sigs.append({"reason": "Namensähnlichkeit zur Root-Domain/Firma", "points": 15})
        for s in sigs:
            s["source"] = "Prüfung"
        return sigs, facts

    async def finalize(self, ctx):
        self._collect_hostname_signals(ctx)
        cands = ctx.entities("related_domain")
        if not cands:
            return
        root = next((e for e in ctx.entities("domain") if e["value"] == ctx.root), {"data": {}})
        rdns = root["data"].get("dns", {})
        ns = rdns.get("NS") or await self._dns(ctx.root, "NS") or []
        mx = [m.split()[-1].rstrip(".").lower() for m in rdns.get("MX", [])] or await self._dns(ctx.root, "MX") or []
        tenant = (root["data"].get("m365") or {}).get("tenant_id") or (await m365_info(ctx, ctx.root)).get("tenant_id")
        ref = {"ns": {h.rstrip(".").lower() for h in ns}, "ns_prov": {_ns_provider(h) for h in ns},
               "mx_prov": {registrable_domain(h) for h in mx}, "tenant_id": tenant,
               "tokens": name_tokens(ctx.root, ctx.org)}

        limit = getattr(ctx.settings, "related_verify_max", 80)
        cands.sort(key=lambda e: -score(e["data"].get("signals", [])))
        results = []
        for i, e in enumerate(cands):
            sigs = list(e["data"].get("signals", []))
            facts: dict = {}
            if i < limit:
                try:
                    extra, facts = await self._verify(ctx, e["value"], ref)
                    sigs += extra
                except Exception as ex:
                    ctx.log(f"Prüfung {e['value']}: {type(ex).__name__}", "warn")
            conf = score(sigs)
            st = "nicht registriert" if facts.get("registered") is False else status(conf)
            data = {**e["data"], "signals": sigs, "confidence": conf, "status": st,
                    "verified": i < limit, **{k: v for k, v in facts.items() if k != "registered"}}
            ctx.run.store.set_entity_data(ctx.scan_id, e["id"], data)
            results.append((conf, st, e["value"], sigs))

        strong = [r for r in results if r[1] == "wahrscheinlich zugehörig"]
        possible = [r for r in results if r[1] == "möglich"]
        ctx.log(f"{len(results)} Domain-Kandidaten: {len(strong)} wahrscheinlich, {len(possible)} möglich")
        if not (strong or possible):
            return

        def line(r):
            reasons = sorted({s["reason"].split(":")[0] for s in r[3]})
            return f"{r[0]} % · " + "; ".join(reasons)

        ctx.finding("info", f"{len(strong)} weitere Domains wahrscheinlich der Organisation zugehörig"
                    + (f", {len(possible)} möglich" if possible else ""),
                    "Diese Domains liegen außerhalb des Scan-Umfangs. Unbekannte Domains sind ein typischer "
                    "blinder Fleck: vergessene Kampagnen-Sites, Altlasten nach Übernahmen oder Länder-Domains.",
                    category="Zuordnung", kind="related_domains",
                    evidence={f"Wahrscheinlich (≥ {STRONG} %)": {r[2]: line(r) for r in sorted(strong, reverse=True)[:60]},
                              f"Möglich ({POSSIBLE}–{STRONG - 1} %)": {r[2]: line(r) for r in sorted(possible, reverse=True)[:60]},
                              "Referenz": {"Nameserver": sorted(ref["ns"]), "Mailserver": mx[:4],
                                           "Microsoft-365-Tenant": tenant}},
                    recommendation=("Kandidaten mit dem Domain-Inventar abgleichen. Bestätigte Domains als eigene "
                                    "Scans anlegen (Übersicht → Zugehörige Domains → Scan) und ins Monitoring "
                                    "aufnehmen; nicht mehr benötigte Domains geordnet stilllegen."))
