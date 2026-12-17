"""Gemeinsamer HTTP-Client mit Rate-Limit pro Host und einfachen Retries."""
from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from urllib.parse import urlparse

import httpx

# Mindestabstand zwischen zwei Requests pro Host (Sekunden) – schont freie APIs
HOST_INTERVAL = {
    "crt.sh": 3.0,
    "api.certspotter.com": 2.0,
    "web.archive.org": 2.0,
    "api.hackertarget.com": 2.0,
    "urlscan.io": 2.5,
    "otx.alienvault.com": 1.0,
    "api.github.com": 7.0,          # Code-Suche: max. 10 Anfragen/Minute
    "internetdb.shodan.io": 0.3,
    "stat.ripe.net": 0.3,
    "rdap.org": 1.0,
    "haveibeenpwned.com": 2.0,
    "api.xposedornot.com": 2.0,
    "api.search.brave.com": 1.1,
}
DEFAULT_INTERVAL = 0.2


class Http:
    def __init__(self, user_agent: str, timeout: float):
        self.client = httpx.AsyncClient(
            timeout=timeout,
            headers={"User-Agent": user_agent, "Accept": "application/json, text/html;q=0.9, */*;q=0.8"},
            follow_redirects=True,
            limits=httpx.Limits(max_connections=50, max_keepalive_connections=20),
        )
        self._last: dict[str, float] = {}
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._sleep = asyncio.sleep  # in Tests austauschbar

    async def _throttle(self, host: str) -> None:
        interval = HOST_INTERVAL.get(host, DEFAULT_INTERVAL)
        async with self._locks[host]:
            wait = self._last.get(host, 0) + interval - time.monotonic()
            if wait > 0:
                await self._sleep(wait)
            self._last[host] = time.monotonic()

    async def request(self, method: str, url: str, retries: int = 2, **kw) -> httpx.Response:
        host = urlparse(url).hostname or ""
        last_exc: Exception | None = None
        for attempt in range(retries + 1):
            await self._throttle(host)
            try:
                r = await self.client.request(method, url, **kw)
                if r.status_code in (429, 502, 503, 504) and attempt < retries:
                    retry_after = r.headers.get("retry-after", "")
                    delay = float(retry_after) if retry_after.isdigit() else 3 * (attempt + 1)
                    await self._sleep(min(delay, 30))
                    continue
                return r
            except (httpx.TimeoutException, httpx.TransportError) as e:
                last_exc = e
                if isinstance(e, (httpx.ConnectError, httpx.ConnectTimeout)):
                    await self._drop_broken_tunnels(url)
                if attempt < retries:
                    await self._sleep(2 * (attempt + 1))
        raise last_exc or RuntimeError(f"Request fehlgeschlagen: {url}")

    async def _drop_broken_tunnels(self, url: str) -> int:
        """Räumt Proxy-Tunnel auf, die httpcore nach einem gescheiterten TLS-Handshake im Pool stehen lässt.

        Hinter einem HTTPS_PROXY baut httpcore erst den CONNECT-Tunnel auf und danach TLS. Scheitert TLS
        (Zertifikatsfehler, Timeout), bleibt die Verbindung als „ACTIVE“ im Pool und wird nie wieder frei
        (httpcore 1.0.9). Bei vielen Zielhosts mit kaputtem Zertifikat ist der Pool dann voll und jede
        weitere Anfrage endet in PoolTimeout. Wir schließen deshalb nach einem Verbindungsfehler alle
        nicht verbundenen Tunnel zum selben Ziel; der Pool entfernt geschlossene Verbindungen selbst.
        """
        parsed = urlparse(url)
        host = (parsed.hostname or "").encode("ascii", "ignore")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        closed = 0
        for transport in list(getattr(self.client, "_mounts", {}).values()):
            pool = getattr(transport, "_pool", None)
            for conn in list(getattr(pool, "_connections", []) or []):
                if type(conn).__name__ != "AsyncTunnelHTTPConnection" or getattr(conn, "_connected", True):
                    continue
                origin = getattr(conn, "_remote_origin", None)
                if origin is None or origin.host != host or origin.port != port:
                    continue
                try:
                    await conn.aclose()
                    closed += 1
                except Exception:
                    pass
        return closed

    async def get(self, url: str, **kw) -> httpx.Response:
        return await self.request("GET", url, **kw)

    async def get_json(self, url: str, **kw):
        r = await self.get(url, **kw)
        r.raise_for_status()
        return r.json()

    async def download(self, url: str, max_bytes: int, **kw) -> tuple[int, bytes | None]:
        """Lädt eine Datei mit Größenlimit (Streaming). Liefert (Status, Inhalt).

        Inhalt ist None bei Status != 200 oder wenn die Datei größer als max_bytes ist –
        der Download wird dann sofort abgebrochen, statt die ganze Datei zu ziehen.
        """
        await self._throttle(urlparse(url).hostname or "")
        async with self.client.stream("GET", url, **kw) as r:
            if r.status_code != 200:
                return r.status_code, None
            length = r.headers.get("content-length", "")
            if length.isdigit() and int(length) > max_bytes:
                return 413, None
            buf = bytearray()
            async for chunk in r.aiter_bytes():
                buf += chunk
                if len(buf) > max_bytes:
                    return 413, None
            return 200, bytes(buf)

    async def close(self) -> None:
        await self.client.aclose()
