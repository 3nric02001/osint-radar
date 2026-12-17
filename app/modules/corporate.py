"""Firmenverbund und Netze der Organisation: GLEIF (LEI-Register), Wikidata, RIPE-Datenbank, Netzblock-Sweep."""
from __future__ import annotations

import ipaddress
from collections import defaultdict
from urllib.parse import urlparse

from ..core.attribution import OrgProfile, fold
from ..core.module import Module
from ..core.related import add_related, name_tokens
from ..core.scope import host_in_root

GLEIF = "https://api.gleif.org/api/v1"
WDQS = "https://query.wikidata.org/sparql"
RIPE_FTS = "https://apps.db.ripe.net/db-web-ui/api/rest/fulltextsearch/select"

GLEIF_RELATIONS = (("direct-parent", "Muttergesellschaft"), ("ultimate-parent", "Konzernmutter"),
                   ("direct-children", "Tochtergesellschaft"), ("ultimate-children", "Konzerngesellschaft"))


def _gleif_record(rec: dict) -> dict:
    ent = (rec.get("attributes") or {}).get("entity") or {}
    return {"lei": rec.get("id"), "name": (ent.get("legalName") or {}).get("name", ""),
            "country": (ent.get("legalAddress") or {}).get("country", ""),
            "city": (ent.get("legalAddress") or {}).get("city", ""),
            "status": ent.get("status", "")}


class Gleif(Module):
    name = "gleif"
    title = "Firmenverbund (GLEIF/LEI)"
    description = "Mutter- und Tochtergesellschaften aus dem offiziellen LEI-Register – grenzt die Organisation ab"
    category = "Zuordnung"
    consumes = ("organization",)
    notes = "Nur Unternehmen mit LEI (Pflicht u. a. für Finanzmarkt-Teilnehmer); Konzernbeziehungen nur, wenn gemeldet."
    max_children = 200

    async def _find(self, ctx, name: str) -> dict | None:
        prof = OrgProfile.build(name, ctx.root)
        candidates = []
        for params in ({"filter[entity.legalName]": name, "page[size]": 10},
                       {"filter[fulltext]": name, "page[size]": 20}):
            r = await ctx.http.get(f"{GLEIF}/lei-records", params=params, timeout=40)
            if r.status_code != 200:
                continue
            for rec in r.json().get("data", []):
                info = _gleif_record(rec)
                m = prof.match(info["name"])
                if m.level in ("legal", "core") and not m.conflict:
                    candidates.append((m.level == "legal", fold(info["name"]) == fold(name),
                                       info["status"] == "ACTIVE", info))
            if candidates:
                break
        if not candidates:
            return None
        candidates.sort(key=lambda c: c[:3], reverse=True)
        return candidates[0][3]

    async def run(self, ent, ctx):
        org = await self._find(ctx, ent.value)
        if not org:
            ctx.log(f"Kein passender LEI-Eintrag für „{ent.value}“")
            return
        ctx.update(ent, {"lei": org["lei"], "legal_name": org["name"], "country": org["country"]})
        seen: set[str] = {org["lei"]}
        for rel, label in GLEIF_RELATIONS:
            size = self.max_children if "children" in rel else 1
            r = await ctx.http.get(f"{GLEIF}/lei-records/{org['lei']}/{rel}", params={"page[size]": size},
                                   timeout=40)
            if r.status_code != 200:
                continue
            data = r.json().get("data")
            for rec in data if isinstance(data, list) else [data] if data else []:
                info = _gleif_record(rec)
                if not info["name"] or info["lei"] in seen:
                    continue
                seen.add(info["lei"])
                ctx.emit("related_org", info["name"], {"relation": label, "lei": info["lei"],
                                                       "country": info["country"], "city": info["city"],
                                                       "source": "GLEIF"}, rel=label.lower())
        ctx.log(f"LEI {org['lei']} ({org['name']}): {len(seen) - 1} verbundene Gesellschaften")


def _sparql_uri_variants(root: str) -> str:
    urls = [f"{s}://{h}{p}" for s in ("https", "http") for h in (root, f"www.{root}") for p in ("/", "")]
    return " ".join(f"<{u}>" for u in urls)


class Wikidata(Module):
    name = "wikidata"
    title = "Wikidata (Konzern, Websites)"
    description = "Offizielle Websites der Organisation, ihrer Töchter und Mutter → weitere Domains"
    category = "Zuordnung"
    consumes = ("domain",)
    notes = "Gemeinschaftlich gepflegte Daten; Einträge können veraltet sein."

    async def _query(self, ctx, q: str) -> list[dict]:
        r = await ctx.http.get(WDQS, params={"query": q, "format": "json"},
                               headers={"Accept": "application/sparql-results+json"}, timeout=60)
        if r.status_code != 200:
            ctx.log(f"Wikidata HTTP {r.status_code}", "warn")
            return []
        return r.json().get("results", {}).get("bindings", [])

    async def _item(self, ctx) -> str | None:
        rows = await self._query(ctx, f"SELECT ?item WHERE {{ VALUES ?w {{ {_sparql_uri_variants(ctx.root)} }} "
                                      "?item wdt:P856 ?w . } LIMIT 5")
        if not rows and ctx.org:
            search = ctx.org.replace('"', " ")
            rows = await self._query(ctx, (
                "SELECT ?item ?w WHERE { SERVICE wikibase:mwapi { bd:serviceParam wikibase:endpoint "
                f'"www.wikidata.org"; wikibase:api "EntitySearch"; mwapi:search "{search}"; mwapi:language "de"; '
                'mwapi:limit "10" . ?item wikibase:apiOutputItem mwapi:item . } ?item wdt:P856 ?w . }'))
            rows = [r for r in rows
                    if host_in_root((urlparse(r["w"]["value"]).hostname or "").lower(), ctx.root)]
        return rows[0]["item"]["value"].rsplit("/", 1)[-1] if rows else None

    async def run(self, ent, ctx):
        if ent.value != ctx.root:
            return
        qid = await self._item(ctx)
        if not qid:
            ctx.log("Kein Wikidata-Eintrag mit dieser Website gefunden")
            return
        ctx.update(ent, {"wikidata": qid})
        rows = await self._query(ctx, (
            "SELECT ?rel ?other ?otherLabel ?site WHERE { "
            f"VALUES ?item {{ wd:{qid} }} "
            '{ ?item wdt:P856 ?site . BIND("self" AS ?rel) BIND(?item AS ?other) } '
            'UNION { ?item wdt:P355 ?other . BIND("Tochtergesellschaft" AS ?rel) } '
            'UNION { ?other wdt:P749 ?item . BIND("Tochtergesellschaft" AS ?rel) } '
            'UNION { ?item wdt:P749 ?other . BIND("Muttergesellschaft" AS ?rel) } '
            'UNION { ?item wdt:P1830 ?other . BIND("Beteiligung" AS ?rel) } '
            'UNION { ?item wdt:P1716 ?other . BIND("Marke" AS ?rel) } '
            "OPTIONAL { ?other wdt:P856 ?site } "
            'SERVICE wikibase:label { bd:serviceParam wikibase:language "de,en". } } LIMIT 500'))
        orgs = 0
        for row in rows:
            rel = row["rel"]["value"]
            site = row.get("site", {}).get("value", "")
            host = (urlparse(site).hostname or "").lower()
            name = row.get("otherLabel", {}).get("value", "")
            if rel == "self":
                if host and not host_in_root(host, ctx.root):
                    add_related(ctx, host, f"Offizielle Website laut Wikidata: {qid}", 60)
                continue
            other_qid = row["other"]["value"].rsplit("/", 1)[-1]
            if name and name != other_qid:
                orgs += 1
                ctx.emit("related_org", name, {"relation": rel, "wikidata": other_qid, "website": site,
                                               "source": "Wikidata"}, rel=rel.lower())
            if host and not host_in_root(host, ctx.root):
                add_related(ctx, host, f"Website von {rel} laut Wikidata: {name or other_qid}", 45)
        ctx.log(f"Wikidata {qid}: {orgs} verbundene Organisationen/Marken")


def _ripe_docs(j: dict) -> list[dict]:
    out = []
    for d in (j.get("result") or {}).get("docs", []):
        fields: dict[str, str] = {}
        for s in (d.get("doc") or {}).get("strs", []):
            st = s.get("str") or {}
            if st.get("name"):
                fields[st["name"]] = (fields.get(st["name"], "") + " " + st.get("value", "")).strip()
        out.append(fields)
    return out


class OrgNetblocks(Module):
    name = "org_netblocks"
    title = "Eigene Netzblöcke und AS (RIPE-Datenbank)"
    description = "IP-Bereiche und autonome Systeme, die auf den Firmennamen registriert sind"
    category = "Zuordnung"
    consumes = ("domain",)
    notes = "Volltextsuche in der RIPE-Datenbank (Europa); Treffer über den Namen – bei sehr allgemeinen Namen aus."
    rows = 100

    async def run(self, ent, ctx):
        if ent.value != ctx.root:
            return
        tokens = sorted((t for t in name_tokens(ctx.root, ctx.org) if len(t) >= 5), key=len, reverse=True)[:2]
        if not tokens:
            ctx.log("Name zu kurz/allgemein für die Netzblock-Suche – übersprungen")
            return
        found = []
        for token in tokens:
            r = await ctx.http.get(RIPE_FTS, params={"q": token, "start": 0, "rows": self.rows},
                                   headers={"Accept": "application/json"}, timeout=40)
            if r.status_code != 200:
                ctx.log(f"RIPE-Datenbank HTTP {r.status_code}", "warn")
                continue
            for f in _ripe_docs(r.json()):
                otype = f.get("object-type", "")
                text = fold(" ".join(f.get(k, "") for k in ("netname", "descr", "as-name", "org-name")))
                if otype not in ("inetnum", "inet6num", "aut-num") or not any(t in text.replace(" ", "") or t in text
                                                                               for t in tokens):
                    continue
                info = {"owner_match": True, "netname": f.get("netname") or f.get("as-name", ""),
                        "descr": f.get("descr", "")[:200], "country": f.get("country", ""), "source": "RIPE-DB"}
                key = f.get("lookup-key", "")
                if otype == "aut-num":
                    if ctx.emit("asn", key, {**info, "holder": info["descr"] or info["netname"]}, rel="registered_to"):
                        found.append(f"{key} ({info['netname']})")
                    continue
                for cidr in self._cidrs(key)[:4]:
                    if ctx.emit("netblock", cidr, {**info, "holder": info["descr"] or info["netname"]},
                                rel="registered_to"):
                        found.append(f"{cidr} ({info['netname']})")
        found = sorted(set(found))
        ctx.update(ent, {"org_netblocks": len(found)})
        if found:
            ctx.finding("info", f"{len(found)} Netzblöcke/AS auf die Organisation registriert",
                        "IP-Bereiche aus der RIPE-Datenbank, deren Netzname oder Beschreibung den Firmennamen "
                        "enthält. Mit dem Netz-Inventar abgleichen: unbekannte Bereiche sind oft vergessene "
                        "Standorte oder Altlasten.", category="Infrastruktur", kind="org_netblocks",
                        evidence={"Suchbegriffe": tokens, "Netzblöcke/AS": found[:100],
                                  "Quelle": "RIPE-Datenbank (Volltextsuche)"})

    @staticmethod
    def _cidrs(key: str) -> list[str]:
        if " - " in key:
            a, _, b = key.partition(" - ")
            try:
                return [str(n) for n in ipaddress.summarize_address_range(ipaddress.ip_address(a.strip()),
                                                                          ipaddress.ip_address(b.strip()))]
            except ValueError:
                return []
        return [key] if key else []


class NetblockSweep(Module):
    name = "netblock_sweep"
    title = "Netzblock-Sweep (InternetDB)"
    description = "Fragt jede IP eigener Netzblöcke passiv bei Shodan InternetDB ab – findet Systeme ohne DNS-Namen"
    category = "Infrastruktur"
    consumes = ("netblock",)
    default_enabled = False
    notes = ("Nur Netzblöcke, die auf die Organisation registriert sind, IPv4 bis /22. Dauert ca. 5 Minuten je "
             "1.000 IPs; Obergrenze NETBLOCK_SWEEP_MAX. Shodan InternetDB: nicht-kommerzielle Nutzung.")
    timeout = 1800

    def __init__(self):
        self._used: dict[str, int] = defaultdict(int)

    async def run(self, ent, ctx):
        if not ent.data.get("owner_match"):
            return
        try:
            net = ipaddress.ip_network(ent.value)
        except ValueError:
            return
        if net.version != 4 or net.prefixlen < 22 or not net.is_global:
            return
        hits = 0
        cap = getattr(ctx.settings, "netblock_sweep_max", 1024)
        for addr in (net.hosts() if net.prefixlen < 31 else iter(net)):
            if self._used[ctx.scan_id] >= cap:
                ctx.log(f"Obergrenze NETBLOCK_SWEEP_MAX ({cap}) erreicht", "warn")
                break
            self._used[ctx.scan_id] += 1
            try:
                r = await ctx.http.get(f"https://internetdb.shodan.io/{addr}", timeout=15, retries=1)
            except Exception:
                continue
            if r.status_code == 200 and (r.json().get("ports") or r.json().get("hostnames")):
                hits += 1
                ctx.emit("ip", str(addr), {"netblock": ent.value}, rel="in_netblock (Sweep)")
        ctx.update(ent, {"sweep": {"ips_with_services": hits}})
        ctx.log(f"{ent.value}: {hits} IPs mit Diensten")
