"""Normalisierung und Scope-Regeln.

Nur Entitäten im Scope werden weiter angereichert. Alles andere (z. B. fremde Domains auf
einem Shared-Hosting-IP) wird zwar gespeichert, aber nicht weiter verfolgt.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9_-]{1,63}(?<!-)\.)+[a-z]{2,63}$")
EMAIL_RE = re.compile(r"^[a-z0-9._%+'-]+@([a-z0-9-]+\.)+[a-z]{2,63}$")


def normalize(etype: str, value: str) -> str | None:
    v = (value or "").strip()
    if not v:
        return None
    if etype in {"domain", "hostname", "related_domain"}:
        v = v.lower().rstrip(".")
        while v.startswith("*."):
            v = v[2:]
        return v if HOST_RE.match(v) else None
    if etype in {"email", "email_candidate"}:
        v = v.lower().strip(".")
        return v if EMAIL_RE.match(v) else None
    if etype == "ip":
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            return None
    if etype == "netblock":
        try:
            return str(ipaddress.ip_network(v, strict=False))
        except ValueError:
            return None
    if etype == "asn":
        v = v.upper()
        return v if v.startswith("AS") else f"AS{v}"
    return v


def host_in_root(host: str, root: str) -> bool:
    return host == root or host.endswith("." + root)


def in_scope(etype: str, value: str, root: str, parent_in_scope: bool) -> bool:
    if etype == "related_domain":
        return False  # Kandidaten werden nicht automatisch gescannt (Zuordnung erst prüfen)
    if etype in {"domain", "hostname"}:
        return host_in_root(value, root)
    if etype in {"email", "email_candidate"}:
        return host_in_root(value.split("@", 1)[1], root)
    if etype == "url":
        host = (urlparse(value).hostname or "").lower()
        return host_in_root(host, root)
    if etype == "ip":
        try:
            if not ipaddress.ip_address(value).is_global:
                return False
        except ValueError:
            return False
        return parent_in_scope
    # Abgeleitete Typen (Technologie, Port, CVE, Person …) erben den Scope der Quelle
    return parent_in_scope
