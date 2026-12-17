"""Cloud-Zuordnung: IPs → Cloud-/CDN-Anbieter (offizielle IP-Listen) und öffentlich lesbare Cloud-Speicher."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from collections import defaultdict

from ..core.module import Module
from ..core.related import name_tokens
from ..core.scope import host_in_root

AZURE_PAGE = "https://www.microsoft.com/en-us/download/details.aspx?id=56519"
AZURE_JSON_RE = re.compile(r"https://download\.microsoft\.com/download/[^\"']+?ServiceTags_Public_\d+\.json")
CACHE_SECONDS = 24 * 3600


class RangeIndex:
    """Präfixe nach erstem Oktett (IPv4) bzw. ersten 16 Bit (IPv6) indiziert; Treffer = längstes Präfix."""

    def __init__(self):
        self.buckets: dict[tuple[int, int], list] = defaultdict(list)
        self.wide: list = []
        self.count = 0

    def add(self, prefix: str, provider: str, region: str = "", service: str = "") -> None:
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return
        entry = (net, provider, region or "", service or "")
        self.count += 1
        if net.version == 4 and net.prefixlen >= 8:
            self.buckets[(4, int(net.network_address) >> 24)].append(entry)
        elif net.version == 6 and net.prefixlen >= 16:
            self.buckets[(6, int(net.network_address) >> 112)].append(entry)
        else:
            self.wide.append(entry)

    def lookup(self, ip: str) -> dict | None:
        addr = ipaddress.ip_address(ip)
        key = (4, int(addr) >> 24) if addr.version == 4 else (6, int(addr) >> 112)
        best = None
        for net, provider, region, service in self.buckets.get(key, []) + self.wide:
            if addr.version == net.version and addr in net and (best is None or net.prefixlen > best[0].prefixlen):
                best = (net, provider, region, service)
        if not best:
            return None
        return {"provider": best[1], "region": best[2], "service": best[3], "prefix": str(best[0])}


async def _load_ranges(http, log) -> RangeIndex:
    idx = RangeIndex()

    async def aws():
        j = await http.get_json("https://ip-ranges.amazonaws.com/ip-ranges.json", timeout=60)
        specific = {}
        for p in j.get("prefixes", []):
            # „AMAZON“ umfasst alle Dienste; konkreter Dienst (EC2, CLOUDFRONT …) hat Vorrang
            if p.get("service") != "AMAZON" or p["ip_prefix"] not in specific:
                specific[p["ip_prefix"]] = p
        for p in j.get("ipv6_prefixes", []):
            if p.get("service") != "AMAZON" or p["ipv6_prefix"] not in specific:
                specific[p["ipv6_prefix"]] = p
        for prefix, p in specific.items():
            provider = "AWS CloudFront" if p.get("service") == "CLOUDFRONT" else "AWS"
            idx.add(prefix, provider, p.get("region", ""), p.get("service", ""))

    async def gcp():
        j = await http.get_json("https://www.gstatic.com/ipranges/cloud.json", timeout=60)
        for p in j.get("prefixes", []):
            idx.add(p.get("ipv4Prefix") or p.get("ipv6Prefix", ""), "Google Cloud", p.get("scope", ""),
                    p.get("service", ""))

    async def cloudflare():
        for u in ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"):
            r = await http.get(u, timeout=30)
            if r.status_code == 200:
                for line in r.text.split():
                    idx.add(line.strip(), "Cloudflare", "", "CDN/Proxy")

    async def fastly():
        j = await http.get_json("https://api.fastly.com/public-ip-list", timeout=30)
        for p in j.get("addresses", []) + j.get("ipv6_addresses", []):
            idx.add(p, "Fastly", "", "CDN")

    async def oracle():
        j = await http.get_json("https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json", timeout=60)
        for reg in j.get("regions", []):
            for c in reg.get("cidrs", []):
                idx.add(c.get("cidr", ""), "Oracle Cloud", reg.get("region", ""), ",".join(c.get("tags", [])))

    async def azure():
        page = await http.get(AZURE_PAGE, timeout=30)
        m = AZURE_JSON_RE.search(page.text)
        if not m:
            raise RuntimeError("Download-Link der Azure Service Tags nicht gefunden")
        j = await http.get_json(m.group(0), timeout=120)
        for tag in j.get("values", []):
            props = tag.get("properties", {})
            # Nur regionale bzw. dienstbezogene Tags; „AzureCloud“ ohne Region wäre zu grob
            if tag.get("name") == "AzureCloud":
                continue
            for p in props.get("addressPrefixes", []):
                idx.add(p, "Microsoft Azure", props.get("region", ""), props.get("systemService", "") or tag["name"])

    results = await asyncio.gather(aws(), gcp(), cloudflare(), fastly(), oracle(), azure(), return_exceptions=True)
    for name, res in zip(("AWS", "Google Cloud", "Cloudflare", "Fastly", "Oracle", "Azure"), results):
        if isinstance(res, Exception):
            log(f"IP-Liste {name} nicht geladen: {type(res).__name__}: {res}", "warn")
    return idx


_CACHE: dict = {"index": None, "loaded": 0.0, "lock": None}


async def shared_index(http, log) -> RangeIndex:
    """Gemeinsamer, einmal pro Tag geladener Index (auch für andere Module, z. B. reverse_pdns)."""
    if _CACHE["lock"] is None:
        _CACHE["lock"] = asyncio.Lock()
    async with _CACHE["lock"]:
        if _CACHE["index"] is None or time.time() - _CACHE["loaded"] > CACHE_SECONDS:
            _CACHE["index"] = await _load_ranges(http, log)
            _CACHE["loaded"] = time.time()
            log(f"{_CACHE['index'].count} Cloud-Präfixe geladen")
    return _CACHE["index"]


class CloudRanges(Module):
    name = "cloud_ranges"
    title = "Cloud-/CDN-Zuordnung"
    description = "Ordnet IPs anhand der offiziellen IP-Listen AWS, Azure, Google Cloud, Oracle, Cloudflare, Fastly zu"
    category = "Infrastruktur"
    consumes = ("ip",)
    notes = "Lädt die IP-Listen einmal pro Tag (zusammen ca. 10 MB)."

    async def run(self, ent, ctx):
        idx = await shared_index(ctx.http, ctx.log)
        hit = idx.lookup(ent.value)
        if not hit:
            return
        ctx.update(ent, {"cloud": hit})
        label = hit["provider"] + (f" ({hit['region']})" if hit["region"] else "")
        ctx.emit("technology", hit["provider"], {"kind": "Cloud/CDN"}, rel="hosted_on")
        ctx.log(f"{ent.value}: {label}")


# ---------------------------------------------------------------------------- Cloud-Speicher
SUFFIXES = ("", "-backup", "-backups", "-dev", "-test", "-staging", "-prod", "-data", "-files", "-public",
            "-assets", "-static", "-media", "-uploads", "-logs", "-web")
AZURE_CONTAINERS = ("public", "files", "uploads", "images", "assets", "backup", "data", "media", "$web")
S3_HOST_RE = re.compile(r"^(?P<b>[a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3[.-](?:website[.-])?(?:[a-z0-9-]+\.)?amazonaws\.com$")
AZURE_HOST_RE = re.compile(r"^(?P<b>[a-z0-9]{3,24})\.(?:blob|web)\.core\.windows\.net$")
S3_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")


class CloudStorage(Module):
    name = "cloud_storage"
    title = "Cloud-Speicher (S3, Azure Blob, GCS)"
    description = ("Öffentlich lesbare Buckets/Container: per CNAME verknüpfte und typische Namen der Organisation "
                   "(z. B. firma-backup)")
    category = "Exposure"
    consumes = ("domain",)
    notes = ("Fragt nur die Cloud-Anbieter ab, nicht Ihre Systeme. Bei geratenen Namen ist die Zuordnung zur "
             "Organisation unbestätigt.")
    timeout = 300

    async def _s3(self, ctx, bucket) -> tuple[str, str]:
        url = f"https://{bucket}.s3.amazonaws.com/"
        r = await ctx.http.get(url, params={"max-keys": "5"}, timeout=15, retries=0)
        body = r.text[:4000]
        if r.status_code == 200 and "<ListBucketResult" in body:
            return "öffentlich lesbar", url
        if r.status_code == 404 or "NoSuchBucket" in body:
            return "", url
        if r.status_code in (301, 307, 400, 403):
            return "vorhanden (nicht öffentlich)", url
        return "", url

    async def _gcs(self, ctx, bucket) -> tuple[str, str]:
        url = f"https://storage.googleapis.com/storage/v1/b/{bucket}/o"
        r = await ctx.http.get(url, params={"maxResults": "5"}, timeout=15, retries=0)
        if r.status_code == 200:
            return "öffentlich lesbar", f"https://storage.googleapis.com/{bucket}/"
        if r.status_code in (401, 403):
            return "vorhanden (nicht öffentlich)", f"https://storage.googleapis.com/{bucket}/"
        return "", ""

    async def _azure(self, ctx, account) -> tuple[str, str]:
        from .dns_records import resolves
        host = f"{account}.blob.core.windows.net"
        if not await resolves(host):
            return "", ""
        for c in AZURE_CONTAINERS:
            url = f"https://{host}/{c}"
            try:
                r = await ctx.http.get(url, params={"restype": "container", "comp": "list", "maxresults": "5"},
                                       timeout=15, retries=0)
            except Exception:
                continue
            if r.status_code == 200 and "<EnumerationResults" in r.text[:2000]:
                return "öffentlich lesbar", url
        return "vorhanden (nicht öffentlich)", f"https://{host}/"

    def _record(self, ctx, provider, name, state, url, via, parent=None):
        ent = ctx.emit("cloud_bucket", f"{provider}:{name}",
                       {"provider": provider, "name": name, "status": state, "url": url, "attribution": via},
                       rel="stores_in", parent=parent)
        if state != "öffentlich lesbar":
            return
        linked = via.startswith("CNAME")
        ctx.finding("high" if linked else "medium",
                    f"Öffentlich lesbarer Cloud-Speicher: {provider} {name}",
                    ("Der Inhalt lässt sich ohne Anmeldung auflisten. " if linked else
                     "Der Inhalt lässt sich ohne Anmeldung auflisten. Der Name wurde aus dem Firmennamen "
                     "abgeleitet – zuerst prüfen, ob der Speicher Ihrer Organisation gehört. "),
                    entity=ent, category="Exposure", kind="public_bucket",
                    evidence={"Anbieter": provider, "Name": name, "Abruf": url, "Zuordnung": via})

    async def run(self, ent, ctx):
        if ent.value != ctx.root:
            return
        bases = sorted(name_tokens(ctx.root, ctx.org) | {ctx.root.replace(".", "-")})
        names = sorted({f"{b}{s}" for b in bases for s in SUFFIXES})[:60]
        found = 0
        for n in names:
            for provider, fn in (("AWS S3", self._s3), ("Google Cloud Storage", self._gcs),
                                 ("Azure Blob", self._azure)):
                if provider == "Azure Blob":
                    n_az = n.replace("-", "")
                    if not 3 <= len(n_az) <= 24 or (n_az != n and n_az in names):
                        continue
                    n_use = n_az
                else:
                    if not S3_NAME_RE.match(n):
                        continue
                    n_use = n
                try:
                    state, url = await fn(ctx, n_use)
                except Exception:
                    continue
                if state:
                    found += 1
                    self._record(ctx, provider, n_use, state, url, "Name geraten (unbestätigt)")
        ctx.log(f"{found} Speicher unter {len(names)} geprüften Namen gefunden")

    async def finalize(self, ctx):
        """Speicher, auf die eigene Hosts per CNAME zeigen (oder deren Namen in DNS-Daten stehen)."""
        seen = set()
        for e in ctx.entities("hostname"):
            m_s3, m_az = S3_HOST_RE.match(e["value"]), AZURE_HOST_RE.match(e["value"])
            if not (m_s3 or m_az):
                continue
            parents = [r for r in ctx.run.store.get_neighbors(ctx.scan_id, f"hostname:{e['value']}")
                       if r.get("type") in ("hostname", "domain") and host_in_root(r.get("value", ""), ctx.root)]
            via = f"CNAME von {parents[0]['value']}" if parents else "im Scan gefunden"
            if m_s3 and (m_s3.group("b"), "s3") not in seen:
                seen.add((m_s3.group("b"), "s3"))
                bucket = m_s3.group("b")
                if "." in bucket:   # Bucket-Namen mit Punkt passen nicht zum TLS-Zertifikat → Pfad-Stil
                    url = f"https://s3.amazonaws.com/{bucket}/"
                    try:
                        r = await ctx.http.get(url, params={"max-keys": "5"}, timeout=15, retries=0)
                        state = "öffentlich lesbar" if r.status_code == 200 and "<ListBucketResult" in r.text[:4000] \
                            else ("vorhanden (nicht öffentlich)" if r.status_code in (301, 403) else "")
                    except Exception:
                        continue
                else:
                    try:
                        state, url = await self._s3(ctx, bucket)
                    except Exception:
                        continue
                if state:
                    self._record(ctx, "AWS S3", bucket, state, url, via, parent=ctx.entity("hostname", e["value"]))
            if m_az and (m_az.group("b"), "az") not in seen:
                seen.add((m_az.group("b"), "az"))
                try:
                    state, url = await self._azure(ctx, m_az.group("b"))
                except Exception:
                    continue
                if state:
                    self._record(ctx, "Azure Blob", m_az.group("b"), state, url, via,
                                 parent=ctx.entity("hostname", e["value"]))
