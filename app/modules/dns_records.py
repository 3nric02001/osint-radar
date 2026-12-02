from __future__ import annotations

import dns.asyncresolver
import dns.exception
import dns.resolver
import dns.reversename

from ..core.module import Module

# CNAME-Ziele, die bei verwaisten Einträgen häufig Subdomain-Takeover erlauben
TAKEOVER_SUFFIXES = (
    "azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net",
    "blob.core.windows.net", "azureedge.net", "herokuapp.com", "herokudns.com", "github.io",
    "s3.amazonaws.com", "s3-website", "elasticbeanstalk.com", "cloudfront.net", "pantheonsite.io",
    "zendesk.com", "myshopify.com", "ghost.io", "surge.sh", "bitbucket.io", "wpengine.com",
    "netlify.app", "netlify.com", "fly.dev", "readthedocs.io", "helpscoutdocs.com", "webflow.io",
)

# TXT-Verifizierungstoken → genutzte SaaS-Dienste
TXT_SAAS = {
    "ms=": "Microsoft 365", "google-site-verification": "Google Workspace/Search Console",
    "atlassian-domain-verification": "Atlassian", "docusign": "DocuSign",
    "facebook-domain-verification": "Meta Business", "apple-domain-verification": "Apple",
    "adobe-idp-site-verification": "Adobe", "zoom": "Zoom", "stripe-verification": "Stripe",
    "slack-domain-verification": "Slack", "dropbox-domain-verification": "Dropbox",
    "hubspot": "HubSpot", "salesforce": "Salesforce", "mailchimp": "Mailchimp",
    "sendinblue": "Brevo/Sendinblue", "_globalsign": "GlobalSign", "teamviewer": "TeamViewer",
    "webexdomainverification": "Webex", "onetrust": "OneTrust", "cisco-ci-domain-verification": "Cisco",
    "knowbe4": "KnowBe4", "mongodb-site-verification": "MongoDB Atlas", "openai-domain-verification": "OpenAI",
}

MX_PROVIDER = {
    "mail.protection.outlook.com": "Microsoft 365 / Exchange Online", "google.com": "Google Workspace",
    "googlemail.com": "Google Workspace", "pphosted.com": "Proofpoint", "mimecast": "Mimecast",
    "messagelabs.com": "Broadcom/Symantec", "iphmx.com": "Cisco Secure Email", "hornetsecurity": "Hornetsecurity",
    "retarus": "Retarus", "ionos": "IONOS", "kundenserver.de": "IONOS", "strato.de": "STRATO",
    "secureserver.net": "GoDaddy", "zoho": "Zoho Mail", "nospamproxy": "NoSpamProxy",
}


def _resolver() -> dns.asyncresolver.Resolver:
    r = dns.asyncresolver.Resolver()
    r.lifetime = 8
    r.timeout = 4
    return r


async def resolves(name: str) -> bool:
    r = _resolver()
    for t in ("A", "AAAA", "CNAME"):
        try:
            await r.resolve(name, t)
            return True
        except dns.resolver.NXDOMAIN:
            return False
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            continue
    return False


class DnsRecords(Module):
    name = "dns"
    title = "DNS-Records"
    description = "A/AAAA/CNAME/MX/NS/TXT/SOA/CAA, Mail-Provider, SaaS-Verifizierungen, Takeover-Check"
    category = "Infrastruktur"
    consumes = ("domain", "hostname")

    async def run(self, ent, ctx):
        r = _resolver()
        is_root = ent.type == "domain"
        types = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"] if is_root else ["A", "AAAA", "CNAME"]
        records: dict[str, list[str]] = {}
        unreachable = False
        for t in types:
            try:
                ans = await r.resolve(ent.value, t)
            except dns.resolver.NXDOMAIN:
                ctx.update(ent, {"resolves": False})
                return
            except dns.resolver.NoAnswer:
                continue
            except (dns.resolver.NoNameservers, dns.exception.Timeout):
                unreachable = True
                continue
            records[t] = [a.to_text() for a in ans]

            if t in ("A", "AAAA"):
                for a in ans:
                    ctx.emit("ip", a.to_text(), rel="resolves_to")
            elif t == "CNAME":
                target = ans[0].target.to_text().rstrip(".").lower()
                ctx.emit("hostname", target, rel="cname")
                if ent.in_scope and target.endswith(TAKEOVER_SUFFIXES) and not await resolves(target):
                    ctx.finding("high", "Mögliches Subdomain-Takeover",
                                f"{ent.value} zeigt per CNAME auf {target}, das nicht mehr auflöst. "
                                "Ressource beim Anbieter prüfen oder DNS-Eintrag entfernen.",
                                category="DNS", kind="subdomain_takeover",
                                evidence={"CNAME": f"{ent.value} → {target}",
                                          f"Auflösung von {target}": "NXDOMAIN / keine Adresse",
                                          "Anbieter-Suffix": next(x for x in TAKEOVER_SUFFIXES if target.endswith(x))})
            elif t == "MX":
                for a in ans:
                    mx = a.exchange.to_text().rstrip(".").lower()
                    ctx.emit("hostname", mx, {"role": "mx"}, rel="mx")
                    for key, provider in MX_PROVIDER.items():
                        if key in mx:
                            ctx.update(ent, {"mail_provider": provider})
                            ctx.emit("technology", provider, {"kind": "Mail"}, rel="uses")
            elif t == "NS":
                for a in ans:
                    ctx.emit("hostname", a.to_text().rstrip("."), {"role": "ns"}, rel="ns")
            elif t == "TXT":
                saas = set()
                for txt in records[t]:
                    low = txt.lower()
                    for key, svc in TXT_SAAS.items():
                        if key in low:
                            saas.add(svc)
                for svc in sorted(saas):
                    ctx.emit("technology", svc, {"kind": "SaaS (DNS-Verifizierung)"}, rel="uses")
                if saas:
                    ctx.update(ent, {"saas": sorted(saas)})

        if records:
            ctx.update(ent, {"dns": records, "resolves": True})
        elif not is_root and not unreachable:
            # Name existiert, hat aber keine A/AAAA/CNAME-Daten (NODATA) → löst nicht auf
            ctx.update(ent, {"resolves": False})
        if is_root and "CAA" not in records:
            ctx.finding("low", "Kein CAA-Record",
                        "Ohne CAA darf jede Zertifizierungsstelle Zertifikate für die Domain ausstellen.",
                        category="DNS", kind="no_caa",
                        evidence={"Abfrage": f"CAA {ent.value}", "Ergebnis": "kein Record",
                                  "Vorhandene Records": {k: v for k, v in records.items() if k in ("A", "MX", "NS")}})


class ReverseDns(Module):
    name = "ptr"
    title = "Reverse-DNS (PTR)"
    description = "PTR-Record je IP – verrät oft Hoster, Standort oder interne Namensschemata"
    category = "Infrastruktur"
    consumes = ("ip",)

    async def run(self, ent, ctx):
        try:
            ans = await _resolver().resolve(dns.reversename.from_address(ent.value), "PTR")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            return
        for a in ans:
            name = a.to_text().rstrip(".").lower()
            ctx.update(ent, {"ptr": [name]})
            ctx.emit("hostname", name, rel="ptr")
