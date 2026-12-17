"""Verdichtet die Rohdaten eines Scans zu einer Exposure-Übersicht auf Organisationsebene."""
from __future__ import annotations

from collections import Counter

from .attribution import is_confirmed
from .models import SEVERITY_RANK

HIGH_VALUE_ROLES = {"Geschäftsführung", "Finanzen", "IT/Administration", "IT-Sicherheit", "Assistenz", "Personal"}
RISKY_PORTS = {21, 23, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}


def build_summary(store, scan_id: str) -> dict:
    ents = store.get_entities(scan_id)
    findings = store.get_findings(scan_id)
    counts = Counter(e["type"] for e in ents if e["in_scope"])

    sev = Counter(f["severity"] for f in findings)
    ports = Counter()
    vulns = set()
    for e in ents:
        if e["type"] == "ip" and e["in_scope"]:
            for p in e["data"].get("ports", []):
                ports[p] += 1
            vulns.update(e["data"].get("vulns", []))

    all_persons = [e for e in ents if e["type"] == "person"]
    persons = [e for e in all_persons if is_confirmed(e)]
    roles = Counter(e["data"].get("role_category", "Sonstige") for e in persons)
    high_value = sum(n for r, n in roles.items() if r in HIGH_VALUE_ROLES)
    platforms = Counter(e["data"].get("platform", "?") for e in persons)

    root = next((e for e in ents if e["type"] == "domain" and e["data"].get("root")), None)
    root_data = root["data"] if root else {}

    techs = sorted({e["value"] for e in ents if e["type"] == "technology"})
    socials = [{"platform": e["data"].get("platform"), "url": e["value"]}
               for e in ents if e["type"] == "social_account"]
    emails = [e for e in ents if e["type"] == "email" and e["in_scope"]]
    leaked_emails = [e["value"] for e in emails
                     if e["data"].get("breaches") or e["data"].get("leak_sources") or e["data"].get("infostealer")]
    breaches = sorted({e["value"] for e in ents if e["type"] == "breach"})

    darkweb = build_darkweb(ents, root_data)

    # Einfacher, transparenter Score (0–100). Bewusst simpel – als Trendindikator gedacht.
    score = 0
    score += min(sev.get("critical", 0) * 15 + sev.get("high", 0) * 8 + sev.get("medium", 0) * 3
                 + sev.get("low", 0) * 1, 60)
    score += min(sum(n for p, n in ports.items() if p in RISKY_PORTS) * 4, 15)
    score += min(high_value * 1, 15)
    score += min(len(leaked_emails) * 2, 10)
    score += min(darkweb["infostealer"].get("employees", 0) * 2 + len(darkweb["ransomware_claims"]) * 10, 15)
    score = min(score, 100)

    return {
        "score": score,
        "counts": dict(counts),
        "severity": {s: sev.get(s, 0) for s in ("critical", "high", "medium", "low", "info")},
        "top_ports": ports.most_common(15),
        "risky_ports": sorted(p for p in ports if p in RISKY_PORTS),
        "vulns": sorted(vulns)[:100],
        "vuln_count": len(vulns),
        "email_security": root_data.get("email_security", {}),
        "email_pattern": root_data.get("email_pattern"),
        "registration": root_data.get("rdap", {}),
        "mail_provider": root_data.get("mail_provider"),
        "saas": root_data.get("saas", []),
        "technologies": techs[:80],
        "people": {
            "total": len(persons),
            "roles": roles.most_common(),
            "high_value_targets": high_value,
            "platforms": platforms.most_common(),
            "names_stored": any(not e["value"].startswith("P-") for e in all_persons),
            "unconfirmed": len(all_persons) - len(persons),
            "avg_confidence": round(sum(e["data"].get("confidence", 0) for e in persons) / len(persons))
            if persons and all("confidence" in e["data"] for e in persons) else None,
        },
        "social_accounts": socials[:50],
        "emails": {"total": len(emails), "leaked": len(leaked_emails)},
        "breaches": breaches,
        "darkweb": darkweb,
        "discovery": build_discovery(ents),
        "top_findings": sorted(findings, key=lambda f: -SEVERITY_RANK.get(f["severity"], 0))[:15],
    }


def build_discovery(ents: list[dict]) -> dict:
    """Discovery & Zuordnung: zugehörige Domains, Firmenverbund, Cloud-Anbieter, eigene Netze."""
    related = [e for e in ents if e["type"] == "related_domain"
               and e["data"].get("status") in ("wahrscheinlich zugehörig", "möglich")]
    related.sort(key=lambda e: (-e["data"].get("confidence", 0), e["value"]))
    cloud = Counter((e["data"].get("cloud") or {}).get("provider") for e in ents
                    if e["type"] == "ip" and e["in_scope"] and e["data"].get("cloud"))
    return {
        "related_domains": [{"domain": e["value"], "confidence": e["data"].get("confidence", 0),
                             "status": e["data"]["status"],
                             "reasons": sorted({s.get("reason", "").split(":")[0]
                                                for s in e["data"].get("signals", [])})[:5]}
                            for e in related[:60]],
        "related_candidates": sum(1 for e in ents if e["type"] == "related_domain"),
        "related_orgs": [{"name": e["value"], "relation": e["data"].get("relation"),
                          "country": e["data"].get("country"), "source": e["data"].get("source")}
                         for e in ents if e["type"] == "related_org"][:80],
        "cloud": cloud.most_common(),
        "org_netblocks": sum(1 for e in ents if e["type"] in ("netblock", "asn") and e["data"].get("owner_match")),
        "public_buckets": sum(1 for e in ents if e["type"] == "cloud_bucket"
                              and e["data"].get("status") == "öffentlich lesbar"),
    }


def build_darkweb(ents: list[dict], root_data: dict) -> dict:
    """Darkweb-/Untergrund-Kennzahlen (Module aus app/modules/darkweb.py)."""
    mentions = [e for e in ents if e["type"] == "darkweb_mention"]
    claims = [e["data"] for e in mentions if e["data"].get("kind") == "ransomware_claim"]
    stealer = root_data.get("infostealer", {})
    return {
        "infostealer": {k: stealer.get(k) for k in ("employees", "users", "third_parties", "last_employee",
                                                     "last_user", "families", "employee_login_hosts")
                        if stealer.get(k) is not None},
        "stealer_emails": sum(1 for e in ents if e["type"] == "email" and e["data"].get("infostealer")),
        "ransomware_claims": [{k: c.get(k) for k in ("group", "victim", "date", "claim_online")} for c in claims],
        "ransomware_mentions": sum(1 for e in mentions if e["data"].get("kind") == "ransomware_mention"),
        "onion_mentions": sum(1 for e in mentions if e["value"].startswith("http") and ".onion" in e["value"]
                              and not e["data"].get("kind")),
        "intelx": root_data.get("intelx", {}),
    }
