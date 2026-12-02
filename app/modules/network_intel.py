"""Registrierung, Netzbetreiber und Dienste: RDAP, RIPEstat, Shodan InternetDB."""
from __future__ import annotations

from datetime import datetime, timezone

from ..core.module import Module
from ..core.scope import host_in_root

RISKY_PORTS = {
    21: "FTP", 23: "Telnet", 445: "SMB", 1433: "MS-SQL", 1521: "Oracle DB", 2375: "Docker-API (ungeschützt)",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB", 161: "SNMP", 389: "LDAP", 5985: "WinRM", 5986: "WinRM",
}


# Registry-RDAP-Server für TLDs, die rdap.org (IANA-Bootstrap) nicht auflöst
RDAP_FALLBACK = {
    "de": "https://rdap.denic.de/domain/{}",
}


def cpe_label(cpe: str) -> str:
    """'cpe:/a:apache:http_server:2.4.41' oder 'cpe:2.3:a:apache:http_server:2.4.41:*…' → 'apache http_server 2.4.41'."""
    parts = cpe.split(":")
    if len(parts) > 2 and parts[1] == "2.3":
        fields = parts[3:6]          # vendor, product, version
    elif len(parts) > 2 and parts[1].startswith("/"):
        fields = parts[2:5]          # CPE 2.2 (InternetDB): vendor, product, version
    else:
        return cpe
    label = " ".join(x for x in fields if x and x not in ("*", "-"))
    return label or cpe


class Rdap(Module):
    name = "rdap"
    title = "RDAP / WHOIS"
    description = "Registrar, Registrierungs-/Ablaufdatum, DNSSEC, Status"
    category = "Infrastruktur"
    consumes = ("domain",)
    notes = "Bei .de liefert DENIC bewusst nur Minimaldaten."

    async def run(self, ent, ctx):
        headers = {"Accept": "application/rdap+json"}
        r = await ctx.http.get(f"https://rdap.org/domain/{ent.value}", headers=headers)
        tld = ent.value.rsplit(".", 1)[-1]
        if r.status_code == 404 and tld in RDAP_FALLBACK:
            # rdap.org kennt nicht alle ccTLDs (z. B. .de) → direkt beim Registry-RDAP fragen
            r = await ctx.http.get(RDAP_FALLBACK[tld].format(ent.value), headers=headers)
        if r.status_code != 200:
            ctx.log(f"RDAP HTTP {r.status_code}", "warn")
            return
        j = r.json()
        events = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", [])}
        registrar = None
        for e in j.get("entities", []):
            if "registrar" in e.get("roles", []):
                for item in (e.get("vcardArray") or [None, []])[1]:
                    if item[0] == "fn":
                        registrar = item[3]
        info = {
            "registrar": registrar,
            "registered": events.get("registration"),
            "expires": events.get("expiration"),
            "last_changed": events.get("last changed"),
            "status": j.get("status", []),
            "nameservers": [n.get("ldhName", "").lower().rstrip(".") for n in j.get("nameservers", [])],
            "dnssec": (j.get("secureDNS") or {}).get("delegationSigned"),
        }
        ctx.update(ent, {"rdap": info})
        if info["dnssec"] is False:
            ctx.finding("low", "DNSSEC nicht aktiviert",
                        "DNS-Antworten sind nicht signiert (Schutz gegen Cache-Poisoning fehlt).", category="DNS",
                        kind="dnssec_missing",
                        evidence={"Quelle": "RDAP", "secureDNS.delegationSigned": False,
                                  "Registrar": info["registrar"], "Nameserver": info["nameservers"]})
        if info["expires"]:
            try:
                exp = datetime.fromisoformat(info["expires"].replace("Z", "+00:00"))
                days = (exp - datetime.now(timezone.utc)).days
                if days < 30:
                    ctx.finding("high" if days < 7 else "medium", f"Domain läuft in {days} Tagen ab",
                                "Verlängerung prüfen – abgelaufene Domains werden gezielt weiterregistriert.",
                                category="DNS", kind="domain_expiring",
                                evidence={"Quelle": "RDAP", "Ablaufdatum": info["expires"],
                                          "Registrar": info["registrar"], "Status": info["status"]})
            except ValueError:
                pass


class RipeStat(Module):
    name = "ripestat"
    title = "RIPEstat (ASN/Netzblock)"
    description = "Zuordnung IP → Netzblock → AS/Betreiber (Hosting, Cloud, eigenes Netz)"
    category = "Infrastruktur"
    consumes = ("ip",)

    async def run(self, ent, ctx):
        j = await ctx.http.get_json("https://stat.ripe.net/data/prefix-overview/data.json",
                                    params={"resource": ent.value, "sourceapp": "osint-radar"})
        data = j.get("data", {})
        prefix = data.get("resource")
        asns = data.get("asns", [])
        holder = asns[0]["holder"] if asns else None
        ctx.update(ent, {"prefix": prefix, "asn": [f"AS{a['asn']}" for a in asns], "holder": holder})
        if prefix:
            nb = ctx.emit("netblock", prefix, {"holder": holder}, rel="in_netblock")
            for a in asns:
                ctx.emit("asn", str(a["asn"]), {"holder": a.get("holder")}, rel="announced_by", parent=nb)


class InternetDb(Module):
    name = "internetdb"
    title = "Shodan InternetDB"
    description = "Offene Ports, CPEs, bekannte CVEs, Tags je IP – ohne API-Key"
    category = "Exposure"
    consumes = ("ip",)
    notes = "Laut Shodan kostenlos für nicht-kommerzielle Nutzung – für den Firmeneinsatz Lizenz klären."

    async def run(self, ent, ctx):
        if ":" in ent.value:  # InternetDB kennt nur IPv4
            return
        r = await ctx.http.get(f"https://internetdb.shodan.io/{ent.value}")
        if r.status_code == 404:
            return
        r.raise_for_status()
        j = r.json()
        ports, vulns, tags = j.get("ports", []), j.get("vulns", []), j.get("tags", [])
        ctx.update(ent, {"ports": ports, "vulns": vulns, "tags": tags, "cpes": j.get("cpes", [])})
        for p in ports:
            ctx.emit("service", f"{ent.value}:{p}", {"port": p, "ip": ent.value}, rel="open_port")
        for cpe in j.get("cpes", []):
            label = cpe_label(cpe)
            ctx.emit("technology", label, {"cpe": cpe, "kind": "Dienst (CPE)"}, rel="runs")
        for h in j.get("hostnames", []):
            ctx.emit("hostname", h, rel="hostname_on_ip")
        for cve in vulns[:50]:
            ctx.emit("vulnerability", cve, {}, rel="potentially_affected")

        # Shared Hosting: Fremde Domains auf derselben IP → Befunde betreffen primär den Hoster
        foreign = sorted({h for h in j.get("hostnames", []) if not host_in_root(h.lower(), ctx.root)})
        shared_note = ""
        if foreign:
            ctx.update(ent, {"shared_hosting": True, "foreign_hostnames": foreign[:20]})
            shared_note = (f"Shared Hosting – die IP bedient auch fremde Domains ({', '.join(foreign[:3])}"
                           f"{' …' if len(foreign) > 3 else ''}). Befund betrifft primär den Hoster; "
                           "prüfen, ob Ihre Anwendung betroffen ist. ")

        ev_base = {"Quelle": f"https://internetdb.shodan.io/{ent.value}",
                   "Hostnamen auf der IP": j.get("hostnames", [])[:20], "Shared Hosting": bool(foreign)}
        risky = {p: RISKY_PORTS[p] for p in ports if p in RISKY_PORTS}
        if risky:
            sev = "high" if set(risky) & {23, 445, 3389, 2375, 6379, 9200, 27017, 11211, 5900} else "medium"
            ctx.finding(sev, f"Kritische Dienste offen auf {ent.value}",
                        ", ".join(f"{p}/{n}" for p, n in risky.items())
                        + " – sollten nicht direkt aus dem Internet erreichbar sein.", category="Exposure",
                        kind="risky_services",
                        evidence={**ev_base, "Kritische Ports": [f"{p}/{n}" for p, n in risky.items()],
                                  "Alle offenen Ports": ports, "Erkannte Dienste (CPE)": j.get("cpes", [])})
        if vulns:
            ctx.finding("medium" if foreign else "high", f"{len(vulns)} potenzielle CVEs auf {ent.value}",
                        shared_note + "Laut Shodan (versionsbasiert, nicht verifiziert): " + ", ".join(vulns[:10])
                        + (" …" if len(vulns) > 10 else ""), category="Schwachstellen",
                        kind="potential_cves",
                        evidence={**ev_base, "CVEs": sorted(vulns), "Erkannte Dienste (CPE)": j.get("cpes", []),
                                  "Offene Ports": ports})
        if "eol-product" in tags or "eol-os" in tags:
            ctx.finding("low" if foreign else "medium", f"End-of-Life-Software auf {ent.value}",
                        shared_note + "Shodan markiert ein Produkt/Betriebssystem ohne Herstellersupport.",
                        category="Schwachstellen", kind="eol_software",
                        evidence={**ev_base, "Shodan-Tags": tags, "Erkannte Dienste (CPE)": j.get("cpes", [])})
        if "self-signed" in tags:
            ctx.finding("low", f"Selbstsigniertes Zertifikat auf {ent.value}", "", category="TLS",
                        kind="cert_selfsigned", evidence={**ev_base, "Shodan-Tags": tags, "Offene Ports": ports})
