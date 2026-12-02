"""theHarvester als externes Modul: zusätzliche passive Quellen für Hosts, E-Mails und URLs.

Die Standardquellen ergänzen die eingebauten Module, statt sie zu doppeln (crt.sh, Certspotter,
HackerTarget, OTX und urlscan fragen wir schon selbst ab). Über THEHARVESTER_SOURCES anpassbar.

Ergebnisse laufen über ctx.emit() und landen dedupliziert in den bestehenden Entitäten
(gleicher Hostname = gleiche Entität, Quelle wird in data.sources ergänzt).
Scope: Nur Hosts/E-Mails/URLs unterhalb der Root-Domain werden übernommen.
Datenschutz: Personenlisten (linkedin_people, twitter_people, people) werden bewusst verworfen –
Personen-Exposure kommt ausschließlich aus dem pseudonymisierenden people-Modul.
"""
from __future__ import annotations

import json
import os
import tempfile
from urllib.parse import urlparse

from ..core import tools
from ..core.module import Module
from ..core.scope import host_in_root, normalize

DEFAULT_SOURCES = "baidu,commoncrawl,duckduckgo,rapiddns,robtex,subdomaincenter,thc,waybackarchive,yahoo"
IGNORED_PEOPLE_KEYS = ("linkedin_people", "twitter_people", "people", "linkedin_links")


def split_host(entry: str) -> tuple[str, str]:
    """theHarvester liefert Hosts als „host“ oder „host:ip“ (ggf. mehrere IPs, kommagetrennt)."""
    host, _, ip = str(entry).partition(":")
    return host.strip(), ip.strip()


class TheHarvester(Module):
    name = "theharvester"
    title = "theHarvester"
    description = "Zusätzliche passive Quellen (Suchmaschinen, Common Crawl, RapidDNS …) für Hosts, E-Mails, URLs"
    category = "Subdomains"
    consumes = ("domain",)
    requires_binary = "theHarvester"
    notes = ("Quellen per THEHARVESTER_SOURCES wählbar. Personenlisten werden verworfen. "
             "Eigene API-Keys in ~/.theHarvester/api-keys.yaml.")
    timeout = 900

    async def run(self, ent, ctx):
        if ent.value != ctx.root:
            return
        sources = os.getenv("THEHARVESTER_SOURCES", DEFAULT_SOURCES).replace(" ", "")
        limit = os.getenv("THEHARVESTER_LIMIT", "500")
        with tempfile.TemporaryDirectory(prefix="osint-harvester-") as tmp:
            out = os.path.join(tmp, "result")
            res = await tools.run_tool(
                ["theHarvester", "-d", ent.value, "-b", sources, "-l", limit, "-q", "-f", out],
                timeout=self.timeout - 30, cwd=tmp)
            try:
                with open(out + ".json", encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                ctx.log(f"theHarvester ohne Ergebnisdatei (Code {res.returncode}): {res.tail()}", "warn")
                return
        self.ingest(data, ent, ctx)

    def ingest(self, data: dict, ent, ctx) -> None:
        root = ctx.root
        known = {e["value"] for e in ctx.entities("hostname")} | {root}
        new_hosts = known_hosts = skipped = 0
        seen: set[str] = set()
        for entry in data.get("hosts", []) or []:
            raw_host, ips = split_host(entry)
            host = normalize("hostname", raw_host)
            if not host or not host_in_root(host, root):
                skipped += 1
                continue
            if host in seen:
                continue
            seen.add(host)
            if host in known:
                known_hosts += 1
            else:
                new_hosts += 1
            h = ctx.emit("hostname", host, {"sources": ["theHarvester"]}, rel="theharvester")
            for ip in filter(None, (i.strip() for i in ips.split(","))):
                if h:
                    ctx.emit("ip", ip, rel="resolved_to (theHarvester)", parent=h)

        emails = 0
        for addr in data.get("emails", []) or []:
            e = normalize("email", addr)
            if e and host_in_root(e.split("@", 1)[1], root):
                ctx.emit("email", e, {"found_on": "theHarvester"}, rel="mentioned_email")
                emails += 1

        urls = 0
        for u in data.get("interesting_urls", []) or []:
            host = (urlparse(str(u)).hostname or "").lower()
            if host and host_in_root(host, root):
                ctx.emit("url", str(u), {"kind": "theHarvester"}, rel="harvested_url")
                urls += 1

        dropped_people = sum(len(data.get(k) or []) for k in IGNORED_PEOPLE_KEYS)
        ctx.log(f"theHarvester: {new_hosts} neue + {known_hosts} bekannte Hosts, {emails} E-Mails, {urls} URLs"
                + (f", {skipped} Hosts außerhalb des Scopes verworfen" if skipped else "")
                + (f", {dropped_people} Personeneinträge verworfen (Datenschutz)" if dropped_people else ""))
