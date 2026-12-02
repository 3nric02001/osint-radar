from __future__ import annotations

import dns.asyncresolver
import dns.exception
import dns.resolver

from ..core.module import Module

DKIM_SELECTORS = ["default", "selector1", "selector2", "google", "k1", "k2", "mail", "dkim", "s1", "s2",
                  "smtp", "mx", "key1", "mandrill", "everlytickey1", "sig1", "hs1", "zmail", "amazonses"]


class DnsUnreachable(Exception):
    pass


async def txt(name: str) -> list[str]:
    r = dns.asyncresolver.Resolver()
    r.lifetime = 6
    try:
        ans = await r.resolve(name, "TXT")
        return [b"".join(a.strings).decode(errors="replace") for a in ans]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.resolver.NoNameservers, dns.exception.Timeout) as e:
        # Kein "fehlt"-Befund, wenn DNS gar nicht erreichbar ist – sonst Fehlalarme
        raise DnsUnreachable(str(e)) from e


class EmailSecurity(Module):
    name = "email_security"
    title = "E-Mail-Sicherheit (SPF/DMARC/DKIM/MTA-STS)"
    description = "Spoofing-Schutz der Domain – zentral gegen CEO-Fraud und Phishing im eigenen Namen"
    category = "E-Mail"
    consumes = ("domain",)

    async def run(self, ent, ctx):
        try:
            await self._run(ent, ctx)
        except DnsUnreachable as e:
            ctx.log(f"DNS nicht erreichbar – Prüfung abgebrochen ({e})", "warn")

    async def _run(self, ent, ctx):
        d = ent.value
        res: dict = {}
        cat = "E-Mail-Sicherheit"

        spf = [t for t in await txt(d) if t.lower().startswith("v=spf1")]
        res["spf"] = spf[0] if spf else None
        if not spf:
            ctx.finding("high", "Kein SPF-Record", "Absender-Spoofing der Domain wird nicht eingeschränkt.", category=cat,
                        kind="spf_missing", evidence={"Abfrage": f"TXT {d}", "Ergebnis": "kein Record mit v=spf1"})
        elif len(spf) > 1:
            ctx.finding("medium", "Mehrere SPF-Records", "Ungültig nach RFC 7208 – SPF schlägt fehl.", category=cat,
                        kind="spf_multiple", evidence={"Abfrage": f"TXT {d}", "SPF-Records": spf})
        else:
            terms = spf[0].lower().split()
            # "all" ohne Qualifier ist gleichbedeutend mit "+all" (RFC 7208, 4.6.2)
            if "+all" in terms or "all" in terms:
                ctx.finding("high", "SPF erlaubt alle Absender (+all)", spf[0], category=cat,
                            kind="spf_all", evidence={"Abfrage": f"TXT {d}", "SPF-Record": spf[0]})
            elif "?all" in terms:
                ctx.finding("medium", "SPF neutral (?all)", spf[0], category=cat,
                            kind="spf_neutral", evidence={"Abfrage": f"TXT {d}", "SPF-Record": spf[0]})
            elif "~all" in terms:
                ctx.finding("info", "SPF Softfail (~all)", "In Kombination mit DMARC reject üblich.", category=cat,
                            kind="spf_softfail", evidence={"Abfrage": f"TXT {d}", "SPF-Record": spf[0]})

        dmarc = [t for t in await txt(f"_dmarc.{d}") if t.lower().startswith("v=dmarc1")]
        res["dmarc"] = dmarc[0] if dmarc else None
        if not dmarc:
            ctx.finding("high", "Kein DMARC-Record",
                        "Empfänger erhalten keine Richtlinie für gefälschte Mails mit Ihrer Domain.", category=cat,
                        kind="dmarc_missing",
                        evidence={"Abfrage": f"TXT _dmarc.{d}", "Ergebnis": "kein Record mit v=DMARC1"})
        else:
            tags = {k.strip().lower(): v.strip() for k, _, v in
                    (p.partition("=") for p in dmarc[0].split(";") if "=" in p)}
            policy = tags.get("p", "").lower()
            res["dmarc_policy"] = policy
            ev = {"Abfrage": f"TXT _dmarc.{d}", "DMARC-Record": dmarc[0]}
            if policy == "none":
                ctx.finding("medium", "DMARC nur im Monitoring (p=none)",
                            "Gefälschte Mails werden nicht abgewiesen. Ziel: quarantine/reject.", category=cat,
                            kind="dmarc_none", evidence=ev)
            if tags.get("pct", "100") != "100":
                ctx.finding("low", f"DMARC nur auf {tags['pct']} % angewendet", dmarc[0], category=cat,
                            kind="dmarc_pct", evidence=ev)
            if "rua" not in tags:
                ctx.finding("low", "DMARC ohne Reporting (rua)", "Keine Sicht auf Missbrauch der Domain.", category=cat,
                            kind="dmarc_no_rua", evidence=ev)

        found = []
        for sel in DKIM_SELECTORS:
            if any("p=" in t for t in await txt(f"{sel}._domainkey.{d}")):
                found.append(sel)
        res["dkim_selectors"] = found

        res["mta_sts"] = bool(await txt(f"_mta-sts.{d}"))
        res["tls_rpt"] = bool(await txt(f"_smtp._tls.{d}"))
        res["bimi"] = bool(await txt(f"default._bimi.{d}"))
        if not res["mta_sts"]:
            ctx.finding("info", "Kein MTA-STS", "Transportverschlüsselung eingehender Mails nicht erzwungen.",
                        category=cat, kind="mta_sts_missing",
                        evidence={"Abfrage": f"TXT _mta-sts.{d}", "Ergebnis": "kein Record",
                                  "TLS-RPT (_smtp._tls)": "vorhanden" if res["tls_rpt"] else "fehlt"})
        ctx.update(ent, {"email_security": res})
