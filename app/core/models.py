from __future__ import annotations

from dataclasses import dataclass, field
import hashlib

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # info=0 … critical=4

# Entitätstypen und ihre Anzeige in der GUI
ENTITY_TYPES = {
    "domain": "Domain",
    "hostname": "Hostname",
    "ip": "IP-Adresse",
    "asn": "Autonomes System",
    "netblock": "Netzblock",
    "service": "Offener Port",
    "vulnerability": "Schwachstelle (CVE)",
    "certificate": "Zertifikat",
    "technology": "Technologie",
    "url": "URL",
    "email": "E-Mail",
    "email_candidate": "E-Mail (abgeleitet)",
    "person": "Person",
    "organization": "Organisation",
    "social_account": "Social-Media-Konto",
    "breach": "Datenleck",
    "repository": "Code-Repository",
    "document": "Dokument",
    "darkweb_mention": "Darkweb-Fund",
    "related_domain": "Zugehörige Domain (Kandidat)",
    "related_org": "Verbundene Organisation",
    "tracking_id": "Tracking-/Analytics-ID",
    "cloud_bucket": "Cloud-Speicher",
}


@dataclass
class Entity:
    type: str
    value: str
    data: dict = field(default_factory=dict)
    source: str = ""
    depth: int = 0
    in_scope: bool = True

    @property
    def id(self) -> str:
        return f"{self.type}:{self.value}"


@dataclass
class Finding:
    severity: str
    title: str
    detail: str
    module: str
    entity_id: str
    category: str = "Allgemein"
    # Detailansicht: Art des Befunds (Schlüssel im Katalog app/core/remediation.py), strukturierte
    # Evidenz {Bezeichnung: Wert | Liste | Dict}, Empfehlung zur Behebung und Referenzen [{title, url}]
    kind: str = ""
    evidence: dict = field(default_factory=dict)
    recommendation: str = ""
    references: list = field(default_factory=list)

    @property
    def fid(self) -> str:
        raw = f"{self.module}|{self.entity_id}|{self.title}"
        return hashlib.sha1(raw.encode()).hexdigest()[:16]
