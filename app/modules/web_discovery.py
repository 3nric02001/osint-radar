"""Web-Crawling für Discovery: Links und JavaScript → Hosts, Tracking-IDs → weitere Domains, Favicon-Hash."""
from __future__ import annotations

import base64
import hashlib
import re
from collections import defaultdict
from urllib.parse import urljoin, urlparse

from ..core.module import Module
from ..core.related import add_related, looks_related, name_tokens
from ..core.scope import host_in_root

URL_HOST_RE = re.compile(r"(?:https?:)?//([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)",
                         re.I)
SCRIPT_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)
ICON_RE = re.compile(r"<link[^>]+rel=[\"'][^\"']*icon[^\"']*[\"'][^>]*>", re.I)
HREF_RE = re.compile(r"href=[\"']([^\"']+)[\"']", re.I)

# Tracking-/Werbe-IDs, die über mehrere Websites desselben Betreibers hinweg gleich sind
TRACKING_RES = [
    ("Google Analytics (Universal)", re.compile(r"\b(UA-\d{4,10}-\d{1,4})\b")),
    ("Google Analytics 4", re.compile(r"\b(G-[A-Z0-9]{8,12})\b")),
    ("Google Tag Manager", re.compile(r"\b(GTM-[A-Z0-9]{5,8})\b")),
    ("Google Ads", re.compile(r"\b(AW-\d{9,11})\b")),
    ("Google AdSense", re.compile(r"\b(ca-pub-\d{10,20})\b")),
    ("Meta Pixel", re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]")),
    ("Hotjar", re.compile(r"hjid\s*[:=]\s*(\d{5,10})")),
]
PIVOTABLE = ("UA-", "GTM-", "ca-pub-", "G-")


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 (x86, 32 Bit, vorzeichenbehaftet) – wie mmh3.hash, für den Shodan-Favicon-Hash."""
    c1, c2, length, h = 0xCC9E2D51, 0x1B873593, len(data), seed & 0xFFFFFFFF
    rounded = length & ~3
    for i in range(0, rounded, 4):
        k = int.from_bytes(data[i:i + 4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    k = 0
    tail = length & 3
    if tail == 3:
        k ^= data[rounded + 2] << 16
    if tail >= 2:
        k ^= data[rounded + 1] << 8
    if tail >= 1:
        k ^= data[rounded]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


def favicon_hash(content: bytes) -> int:
    return murmur3_32(base64.encodebytes(content))


def tracking_ids(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for kind, rx in TRACKING_RES:
        for m in rx.finditer(text):
            out.setdefault(m.group(1), kind)
    return out


class WebLinks(Module):
    name = "web_links"
    title = "Web-Crawling (Links, JavaScript, Tracking-IDs)"
    description = ("Hostnamen aus Links und JavaScript, Tracking-IDs (Analytics, Tag Manager, AdSense) und "
                   "Favicon-Hash – Grundlage für das Finden weiterer Sites")
    category = "Web"
    consumes = ("domain", "hostname")
    active = True
    notes = "Eine Seitenabfrage pro Host (max. 40 je Scan); auf der Hauptdomain zusätzlich bis zu 8 Skripte + Favicon."
    max_hosts = 40
    max_scripts = 8

    def __init__(self):
        self._used: dict[str, int] = defaultdict(int)

    def _hosts(self, ctx, text: str, source: str, parent, tokens) -> int:
        n = 0
        for m in URL_HOST_RE.finditer(text):
            host = m.group(1).lower().rstrip(".")
            if host_in_root(host, ctx.root):
                if ctx.emit("hostname", host, rel="web_link", parent=parent):
                    n += 1
            elif looks_related(host, tokens):
                add_related(ctx, host, f"Verlinkt von eigener Website: {source}", 20, parent=parent)
        return n

    async def run(self, ent, ctx):
        from .web import _host_resolves
        if not ent.in_scope or self._used[ctx.scan_id] >= self.max_hosts or not await _host_resolves(ent.value):
            return
        self._used[ctx.scan_id] += 1
        resp = None
        for scheme in ("https", "http"):
            try:
                resp = await ctx.http.get(f"{scheme}://{ent.value}/", timeout=12, retries=0)
                break
            except Exception:
                continue
        if resp is None or "html" not in resp.headers.get("content-type", ""):
            return
        body = resp.text[:500_000]
        final = str(resp.url)
        tokens = name_tokens(ctx.root, ctx.org)
        final_host = (urlparse(final).hostname or "").lower()
        if final_host and not host_in_root(final_host, ctx.root):
            # Eigene Seite leitet auf eine andere Domain um – starkes Zeichen für gemeinsamen Betreiber
            add_related(ctx, final_host, f"Weiterleitung von {ent.value}", 50)
        found = self._hosts(ctx, body, ent.value, ent, tokens)

        texts = [body]
        if ent.value == ctx.root or ent.value == f"www.{ctx.root}":
            texts += await self._scripts(ctx, body, final, ent, tokens)
            await self._favicon(ctx, body, final, ent)
        ids: dict[str, str] = {}
        for t in texts:
            ids.update(tracking_ids(t))
        for tid, kind in ids.items():
            ctx.emit("tracking_id", tid, {"kind": kind, "seen_on": [ent.value]}, rel="uses_tracking_id")
        ctx.update(ent, {"web_links": {"hosts": found, "tracking_ids": sorted(ids)}})

    async def _scripts(self, ctx, body, base, ent, tokens) -> list[str]:
        out = []
        srcs = [urljoin(base, s) for s in SCRIPT_RE.findall(body)]
        own = [s for s in srcs if host_in_root((urlparse(s).hostname or "").lower(), ctx.root)]
        for src in own[: self.max_scripts]:
            try:
                status, content = await ctx.http.download(src, 2_000_000, timeout=15)
            except Exception:
                continue
            if status == 200 and content:
                js = content.decode("utf-8", "ignore")
                self._hosts(ctx, js, src, ent, tokens)
                out.append(js)
        return out

    async def _favicon(self, ctx, body, base, ent):
        href = None
        for tag in ICON_RE.findall(body):
            m = HREF_RE.search(tag)
            if m:
                href = urljoin(base, m.group(1))
                break
        url = href or urljoin(base, "/favicon.ico")
        try:
            status, content = await ctx.http.download(url, 500_000, timeout=15)
        except Exception:
            return
        if status != 200 or not content:
            return
        h = favicon_hash(content)
        ctx.update(ent, {"favicon": {
            "url": url, "mmh3": h, "md5": hashlib.md5(content).hexdigest(),
            # Suchen nach gleichem Favicon finden weitere (auch vergessene) Systeme der Organisation
            "pivots": {
                "Shodan": f"https://www.shodan.io/search?query=http.favicon.hash%3A{h}",
                "Censys": f"https://search.censys.io/search?resource=hosts&q=services.http.response.favicons.md5_hash%3A{hashlib.md5(content).hexdigest()}",
                "FOFA": "https://fofa.info/result?qbase64="
                        + base64.b64encode(f'icon_hash="{h}"'.encode()).decode(),
            }}})


class TrackingPivot(Module):
    name = "tracking_pivot"
    title = "Tracking-ID-Pivot (HackerTarget)"
    description = "Weitere Domains mit derselben Analytics-/Tag-Manager-/AdSense-ID – meist derselbe Betreiber"
    category = "Zuordnung"
    consumes = ("tracking_id",)
    notes = "HackerTarget ohne Key: ca. 50 Abfragen/Tag (gemeinsam mit dem Modul hackertarget); max. 5 IDs je Scan."
    max_ids = 5

    def __init__(self):
        self._used: dict[str, int] = defaultdict(int)

    async def run(self, ent, ctx):
        if not ent.value.startswith(PIVOTABLE) or self._used[ctx.scan_id] >= self.max_ids:
            return
        self._used[ctx.scan_id] += 1
        r = await ctx.http.get("https://api.hackertarget.com/analyticslookup/", params={"q": ent.value})
        text = r.text.strip()
        if r.status_code != 200 or not text or "API count exceeded" in text or text.startswith("error") \
                or "no results" in text.lower():
            if "count exceeded" in text:
                ctx.log("HackerTarget: Tageskontingent erschöpft", "warn")
            return
        domains = {line.split(",")[0].strip().lower() for line in text.splitlines() if line.strip()}
        ctx.update(ent, {"shared_with": len(domains)})
        if len(domains) > 200:      # z. B. Agentur-/Plattform-ID über viele Kunden → kein Zuordnungssignal
            return
        for d in domains:
            add_related(ctx, d, f"Gleiche Tracking-ID: {ent.value}", 45, parent=ent)
