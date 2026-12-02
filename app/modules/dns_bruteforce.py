from __future__ import annotations

import asyncio

import dns.asyncresolver
import dns.exception
import dns.resolver

from ..core.module import Module

WORDS = """www mail webmail smtp imap pop owa autodiscover exchange outlook remote vpn sslvpn gateway
portal citrix rdp rdweb sso login auth adfs sts intranet extranet portal2 api api2 dev test staging stage
uat qa demo beta sandbox preprod backup files ftp sftp share cloud nextcloud owncloud git gitlab jenkins
ci jira confluence wiki docs help support status monitor grafana kibana elk prometheus zabbix nagios
admin cpanel plesk webmin db mysql sql shop store crm erp sap hr bewerbung karriere jobs mdm proxy
firewall fw ns1 ns2 dns mx mx1 mx2 relay mta lync sip meet teams video cdn static assets img media
m mobile app apps old new web web1 web2 server srv host cloud1 k8s docker registry vault""".split()


class DnsBruteforce(Module):
    name = "dns_bruteforce"
    title = "DNS-Wortliste (aktiv)"
    description = "Prüft ~140 typische Subdomain-Namen per DNS – findet Hosts ohne öffentliche Spuren"
    category = "Subdomains"
    consumes = ("domain",)
    active = True
    default_enabled = False
    notes = "Fragt die Nameserver des Ziels direkt ab. Nur für eigene/beauftragte Domains."

    async def run(self, ent, ctx):
        r = dns.asyncresolver.Resolver()
        r.lifetime = 5
        # Wildcard-Erkennung: wenn Zufallsname auflöst, sind Ergebnisse wertlos
        try:
            await r.resolve(f"osint-radar-wildcard-check-7f3a.{ent.value}", "A")
            ctx.log("Wildcard-DNS erkannt – Wortliste übersprungen", "warn")
            return
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            pass
        sem = asyncio.Semaphore(20)

        async def probe(w):
            async with sem:
                try:
                    await r.resolve(f"{w}.{ent.value}", "A")
                    ctx.emit("hostname", f"{w}.{ent.value}", rel="bruteforce")
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers,
                        dns.exception.Timeout):
                    pass
        await asyncio.gather(*(probe(w) for w in WORDS))
