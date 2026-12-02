from __future__ import annotations

import re
from urllib.parse import urlparse

from ..core.module import Module

SENSITIVE_EXT = re.compile(r"\.(env|sql|bak|old|backup|log|pem|key|p12|pfx|conf|cfg|ini|sqlite|db|swp|git)(\?|$)", re.I)
DOC_EXT = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|csv|zip|7z|tar|gz)(\?|$)", re.I)
INTERESTING_PATH = re.compile(
    r"/(admin|wp-admin|wp-login|login|signin|sso|auth|api|graphql|swagger|openapi|phpmyadmin|jenkins|"
    r"grafana|kibana|\.git|backup|test|dev|staging|upload|owa|ecp|remote|vpn|citrix|portal)(/|\?|$)", re.I)


class Wayback(Module):
    name = "wayback"
    title = "Wayback Machine (Archiv-URLs)"
    description = "Historische URLs: vergessene Hosts, Admin-Pfade, Dokumente, sensible Dateien"
    category = "Web"
    consumes = ("domain",)
    timeout = 300

    async def run(self, ent, ctx):
        r = await ctx.http.get("https://web.archive.org/cdx/search/cdx", timeout=120, params={
            "url": f"*.{ent.value}/*", "output": "json", "fl": "original", "collapse": "urlkey", "limit": "20000"})
        if r.status_code != 200:
            ctx.log(f"Wayback HTTP {r.status_code}", "warn")
            return
        rows = r.json()[1:]
        hosts, sensitive, docs, interesting = set(), [], [], []
        for (url,) in rows:
            host = (urlparse(url).hostname or "").lower()
            if host:
                hosts.add(host)
            path = urlparse(url).path
            if SENSITIVE_EXT.search(path):
                sensitive.append(url)
            elif DOC_EXT.search(path):
                docs.append(url)
            elif INTERESTING_PATH.search(path):
                interesting.append(url)
        for h in hosts:
            ctx.emit("hostname", h, rel="archived")
        for u in sensitive[:100]:
            ctx.emit("url", u, {"kind": "sensibel"}, rel="archived_url")
        for u in interesting[:150]:
            ctx.emit("url", u, {"kind": "Admin/Login/API"}, rel="archived_url")
        for u in docs[:200]:
            ctx.emit("document", u, {"kind": "archiviertes Dokument"}, rel="archived_doc")
        ctx.update(ent, {"wayback": {"urls": len(rows), "hosts": len(hosts), "sensitive": len(sensitive),
                                     "documents": len(docs)}})
        if sensitive:
            ctx.finding("medium", f"{len(sensitive)} archivierte URLs mit sensiblen Dateiendungen",
                        "z. B. " + ", ".join(sensitive[:5]) + " – prüfen, ob noch erreichbar/im Archiv abrufbar.",
                        category="Web", kind="archive_sensitive",
                        evidence={"Quelle": "Wayback Machine (CDX)", "Archivierte URLs gesamt": len(rows),
                                  "Sensible URLs": sensitive[:50]})
        if docs:
            ctx.finding("info", f"{len(docs)} archivierte Dokumente",
                        "Dokument-Metadaten (Autor, Software, Benutzernamen) können interne Infos verraten.",
                        category="Web", kind="archive_docs",
                        evidence={"Quelle": "Wayback Machine (CDX)", "Dokumente (Auszug)": docs[:40]})
