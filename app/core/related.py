"""Zugehörige Domains (weitere Root-Domains der Organisation) mit nachvollziehbarer Konfidenz.

EASM-Werkzeuge bewerten, ob ein gefundenes Asset wirklich zur Organisation gehört („Attribution“).
Discovery-Module melden Kandidaten mit einem Signal (Quelle, Grund, Punkte) über `add_related()`.
Am Scan-Ende prüft das Modul `related_domains` jeden Kandidaten zusätzlich per DNS/Microsoft-Tenant und
berechnet daraus Konfidenz und Status.

Kandidaten liegen bewusst außerhalb des Scan-Umfangs: Sie werden nicht automatisch weiter gescannt,
weil eine falsche Zuordnung sonst fremde Organisationen träfe. Der Analyst legt dafür eigene Scans an.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from .attribution import OrgProfile, fold, registrable_label
from .scope import host_in_root, normalize

if TYPE_CHECKING:
    from .engine import ModuleContext

SECOND_LEVEL = {"co", "com", "org", "net", "ac", "gv", "or", "gov", "edu", "ne", "go"}

# Plattformen, deren Subdomains Kunden gehören, nicht dem Plattformbetreiber – nie als Kandidat werten
PLATFORM_SUFFIXES = (
    "amazonaws.com", "cloudfront.net", "azurewebsites.net", "azureedge.net", "windows.net", "cloudapp.net",
    "azure.com", "trafficmanager.net", "googleapis.com", "appspot.com", "googleusercontent.com", "web.app",
    "firebaseapp.com", "herokuapp.com", "github.io", "gitlab.io", "netlify.app", "vercel.app", "pages.dev",
    "workers.dev", "fastly.net", "akamaiedge.net", "akamaized.net", "edgekey.net", "edgesuite.net",
    "outlook.com", "office.com", "office365.com", "sharepoint.com", "onmicrosoft.com", "microsoft.com",
    "google.com", "gstatic.com", "googletagmanager.com", "google-analytics.com", "doubleclick.net",
    "facebook.com", "facebook.net", "linkedin.com", "twitter.com", "x.com", "instagram.com", "youtube.com",
    "xing.com", "kununu.com", "wikipedia.org", "wikimedia.org", "apple.com", "cloudflare.com",
    "jsdelivr.net", "unpkg.com", "bootstrapcdn.com", "jquery.com", "fonts.net", "typekit.net", "w3.org",
    "schema.org", "hubspot.com", "hs-scripts.com", "usercentrics.eu", "cookiebot.com", "onetrust.com",
    "shopify.com", "myshopify.com", "wixsite.com", "wordpress.com", "squarespace.com", "zendesk.com",
    # Anmeldedienste (Weiterleitungen auf den IdP sagen nichts über weitere eigene Domains)
    "microsoftonline.com", "windows.net", "b2clogin.com", "live.com", "okta.com", "oktapreview.com", "auth0.com",
    "onelogin.com", "pingidentity.com", "pingone.com", "pingone.eu", "duosecurity.com", "accounts.google.com",
    "ondemand.com", "successfactors.com", "successfactors.eu", "sapsf.com", "sapsf.eu", "service-now.com",
    "salesforce.com", "force.com", "my.site.com", "sslip.io", "nip.io",
)

STRONG, POSSIBLE = 70, 40     # Konfidenzschwellen für „wahrscheinlich“ bzw. „möglich“
MAX_SCORE = 100


def registrable_domain(host: str) -> str:
    """shop.muster.de → muster.de; a.muster.co.uk → muster.co.uk (grobe Heuristik ohne Public-Suffix-Liste)."""
    parts = (host or "").lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in SECOND_LEVEL and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_platform(host: str) -> bool:
    h = (host or "").lower()
    return any(h == s or h.endswith("." + s) for s in PLATFORM_SUFFIXES)


def name_tokens(root: str, org: str = "") -> set[str]:
    """Unterscheidungskräftige Namensbestandteile: Domain-Label (muster-ag → musterag, muster) + Kernname."""
    toks: set[str] = set()
    label = registrable_label(root)
    if label:
        toks.add(label.replace("-", ""))
        toks.update(t for t in label.split("-") if len(t) >= 4)
    prof = OrgProfile.build(org, root) if org else None
    if prof and prof.core and not prof.generic:
        toks.add("".join(prof.core))
        toks.update(t for t in prof.core if len(t) >= 5)
    return {t for t in toks if len(t) >= 4}


def looks_related(domain: str, tokens: set[str]) -> bool:
    """Enthält das Label der Domain einen der Namensbestandteile (muster-shop.de bei muster.de)?"""
    label = fold(registrable_label(domain)).replace(" ", "")
    return bool(label) and any(t in label for t in tokens)


def add_related(ctx: "ModuleContext", host: str, reason: str, points: int, source: str = "",
                parent=None) -> object | None:
    """Meldet eine mögliche weitere Domain der Organisation. Hosts unter der Root-Domain und Plattform-
    Domains werden ignoriert. Mehrere Signale für dieselbe Domain werden zusammengeführt."""
    dom = normalize("domain", registrable_domain(host or ""))
    if not dom or host_in_root(dom, ctx.root) or is_platform(dom) or is_platform(host or ""):
        return None
    sig = {"reason": reason, "points": int(points), "source": source or ctx.module.name}
    if host and host.lower() != dom:
        sig["host"] = host.lower()
    return ctx.emit("related_domain", dom, {"signals": [sig], "status": "Kandidat"}, rel="related_domain",
                    parent=parent)


def score(signals: list[dict]) -> int:
    """Konfidenz 0–100: Summe der Punkte je Grund (gleiche Gründe zählen einmal, der höchste Wert)."""
    best: dict[str, int] = {}
    for s in signals:
        key = s.get("reason", "").split(":")[0]
        best[key] = max(best.get(key, 0), int(s.get("points", 0)))
    return max(0, min(MAX_SCORE, sum(best.values())))


def status(confidence: int) -> str:
    if confidence >= STRONG:
        return "wahrscheinlich zugehörig"
    if confidence >= POSSIBLE:
        return "möglich"
    return "schwach"
