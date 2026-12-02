"""Darkweb- und Leak-Intelligence: Infostealer-Logs, Ransomware-Leak-Sites, Onion-Suchindizes.

Grundsätze (siehe README, Abschnitt „Darkweb"):
- Bevorzugt aggregierende Threat-Intel-Quellen (Hudson Rock, ransomware.live, Ahmia, IntelX), die
  Untergrundforen, Leak-Sites und Stealer-Märkte bereits beobachten.
- Direkter Tor-Zugriff nur, wenn TOR_PROXY gesetzt ist, und dann ausschließlich für Suchanfragen an
  Onion-Suchmaschinen und (optional) einen Erreichbarkeits-Check gemeldeter Leak-Posts.
- Es werden **niemals** Passwörter, Cookies, Dumps oder Datei-Samples heruntergeladen oder gespeichert.
  Gespeichert werden nur Metadaten: Anzahl, Datum, Quelle, Art der Daten, Onion-URL und Titel.
- E-Mail-Adressen in Findings werden ohne STORE_PERSON_NAMES maskiert (m***@firma.de).
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from urllib.parse import quote, urlparse

import httpx

from ..core import http as http_core
from ..core.module import Module
from ..core.scope import host_in_root
from .people import org_tokens

CATEGORY = "Darkweb"

# Freie APIs schonen (wird nur ergänzt, nicht überschrieben)
for _host, _sec in {"cavalier.hudsonrock.com": 1.5, "api.ransomware.live": 1.5, "ahmia.fi": 3.0,
                    "leakcheck.io": 1.5, "free.intelx.io": 1.5, "2.intelx.io": 1.0}.items():
    http_core.HOST_INTERVAL.setdefault(_host, _sec)

HUDSON = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"
RANSOMWARE_LIVE = "https://api.ransomware.live/v2"
AHMIA_CLEAR = "https://ahmia.fi"
# Offizielle Onion-Adresse von Ahmia (wird auf ahmia.fi selbst als echte Adresse ausgewiesen)
AHMIA_ONION = "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion"
ONION_RE = re.compile(r"\b(?:https?://)?([a-z2-7]{56}\.onion)(/[^\s\"'<>]*)?", re.I)
TOR_UA = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"  # wie Tor Browser


# --------------------------------------------------------------------------- Hilfsfunktionen
def is_root(ent, ctx) -> bool:
    return ent.type == "domain" and ent.value == ctx.root


def mask_email(addr: str, ctx) -> str:
    """Ohne STORE_PERSON_NAMES nur maskiert in Findings: m***@firma.de."""
    if getattr(ctx.settings, "store_person_names", False) or "@" not in addr:
        return addr
    local, _, dom = addr.partition("@")
    return f"{local[:1]}***@{dom}"


def parse_date(value) -> datetime | None:
    if not value:
        return None
    s = str(value).strip().replace("Z", "+00:00")
    for fmt in (None, "%Y-%m-%d", "%Y-%m", "%b. %d, %Y, %I:%M %p", "%b. %d, %Y"):
        try:
            d = datetime.fromisoformat(s) if fmt is None else datetime.strptime(s, fmt)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def days_ago(value) -> int | None:
    d = parse_date(value)
    return (datetime.now(timezone.utc) - d).days if d else None


def origin(url: str) -> str | None:
    """Nur Schema + Host – Pfade aus Stealer-Logs können Tokens enthalten und werden verworfen."""
    try:
        p = urlparse(url if "://" in url else f"https://{url}")
    except ValueError:
        return None
    return f"{p.scheme}://{p.hostname}" if p.hostname else None


def search_terms(ent, ctx) -> list[str]:
    if ent.type == "organization":
        return [ent.value]
    return [ent.value] if is_root(ent, ctx) else []


def text_matches(term: str, *texts: str) -> bool:
    """Treffer nur, wenn der Suchbegriff (bzw. bei Firmennamen alle Kernbegriffe) im Text vorkommt."""
    blob = " ".join(t for t in texts if t).lower()
    if "." in term and " " not in term:          # Domain: als ganzes Wort (st.com ≠ test.com)
        return re.search(r"(?<![a-z0-9-])" + re.escape(term.lower()) + r"(?![a-z0-9-])", blob) is not None
    tokens = org_tokens(term) or [term.lower()]
    return all(t in blob for t in tokens)


_tor_clients: dict[str, httpx.AsyncClient] = {}


def tor_client(settings) -> httpx.AsyncClient:
    """Eigener Client über den Tor-SOCKS-Proxy (socks5h: auch DNS läuft über Tor).

    Bewusst ohne den konfigurierten User-Agent, damit keine Firmenkontakte über Tor gesendet werden.
    """
    proxy = settings.tor_proxy
    if proxy not in _tor_clients:
        _tor_clients[proxy] = httpx.AsyncClient(
            proxy=proxy, timeout=float(getattr(settings, "tor_timeout", 60)), follow_redirects=True,
            headers={"User-Agent": TOR_UA, "Accept-Language": "en-US,en;q=0.5"})
    return _tor_clients[proxy]


# --------------------------------------------------------------------------- Ahmia-Parser
AHMIA_TOKEN_RE = re.compile(r'<input type="hidden" name="(\w+)" value="(\w+)"')
AHMIA_RESULT_RE = re.compile(r'<li class="result">(.*?)</li>', re.S)
TAG_RE = re.compile(r"<[^>]+>")


def _clean(s: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(TAG_RE.sub(" ", s or ""))).strip()


def parse_ahmia(page: str) -> list[dict]:
    out = []
    for block in AHMIA_RESULT_RE.findall(page):
        url = re.search(r"redirect_url=([^\"'&]+)", block)
        onion = ONION_RE.search(html.unescape(url.group(1)) if url else block)
        if not onion:
            continue
        title = re.search(r"<h4>(.*?)</h4>", block, re.S)
        snippet = re.search(r"<p>(.*?)</p>", block, re.S)
        seen = re.search(r'data-timestamp="([^"]+)"', block)
        out.append({"url": f"http://{onion.group(1).lower()}{onion.group(2) or ''}",
                    "title": _clean(title.group(1) if title else "")[:200],
                    "snippet": _clean(snippet.group(1) if snippet else "")[:300],
                    "last_seen": seen.group(1) if seen else None})
    return out


def parse_generic(page: str) -> list[dict]:
    """Für frei konfigurierte Onion-Suchmaschinen: jeder Onion-Link + umgebender Text als Snippet."""
    out, seen = [], set()
    for m in re.finditer(r"<a[^>]+href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", page, re.S | re.I):
        onion = ONION_RE.search(html.unescape(m.group(1)))
        if not onion:
            continue
        url = f"http://{onion.group(1).lower()}{onion.group(2) or ''}"
        if url in seen:
            continue
        seen.add(url)
        ctx_text = _clean(page[m.end():m.end() + 600])
        out.append({"url": url, "title": _clean(m.group(2))[:200], "snippet": ctx_text[:300], "last_seen": None})
    return out


def record_mentions(ctx, ent, hits: list[dict], term: str, source: str) -> list[dict]:
    relevant = [h for h in hits if text_matches(term, h["title"], h["snippet"], h["url"])]
    for h in relevant[:50]:
        ctx.emit("darkweb_mention", h["url"],
                 {"source": source, "title": h["title"], "snippet": h["snippet"][:200],
                  "last_seen": h.get("last_seen"), "term": term}, rel="mentioned_on")
    return relevant


# --------------------------------------------------------------------------- Infostealer
class InfostealerDomain(Module):
    name = "infostealer"
    title = "Infostealer-Logs (Hudson Rock)"
    description = ("Mitarbeitenden- und Kundenkonten Ihrer Domain in Infostealer-Logs aus Untergrund-"
                   "Märkten (kostenlose Hudson-Rock-Cavalier-API, nur Statistik, keine Passwörter)")
    category = CATEGORY
    consumes = ("domain",)
    notes = "Hudson Rock Free OSINT Tools – Nutzung gemäß deren AGB, nur eigene Domains abfragen."

    async def run(self, ent, ctx):
        if not is_root(ent, ctx):
            return
        r = await ctx.http.get(f"{HUDSON}/search-by-domain", params={"domain": ent.value})
        if r.status_code != 200:
            ctx.log(f"Hudson Rock HTTP {r.status_code}", "warn")
            return
        d = r.json()
        employees, users, third = int(d.get("employees") or 0), int(d.get("users") or 0), int(d.get("third_parties") or 0)
        data = d.get("data") or {}
        emp_hosts: dict[str, int] = {}
        for item in data.get("employees_urls") or []:
            o = origin(item.get("url", ""))
            if o:
                emp_hosts[o] = emp_hosts.get(o, 0) + int(item.get("occurrence") or 1)
        families = {k: v for k, v in (d.get("stealerFamilies") or {}).items() if k != "total"}
        top_fam = sorted(families.items(), key=lambda kv: -kv[1])[:5]
        pw = d.get("employeePasswords") or {}
        summary = {
            "employees": employees, "users": users, "third_parties": third,
            "last_employee": d.get("last_employee_compromised"), "last_user": d.get("last_user_compromised"),
            "families": dict(top_fam),
            "employee_password_strength": {k: (pw.get(k) or {}).get("perc") for k in ("too_weak", "weak", "medium", "strong")} if pw.get("has_stats") else None,
            "employee_login_hosts": sorted(emp_hosts, key=lambda h: -emp_hosts[h])[:30],
            "source": "Hudson Rock",
        }
        ctx.update(ent, {"infostealer": summary})
        if not (employees or users):
            ctx.log("Keine Infostealer-Treffer für die Domain")
            return
        for o in summary["employee_login_hosts"]:
            host = urlparse(o).hostname
            if host and host_in_root(host, ctx.root):
                ctx.emit("hostname", host, {"infostealer_hits": emp_hosts[o]}, rel="in_stealer_logs")
        if employees:
            age = days_ago(summary["last_employee"])
            sev = "critical" if age is not None and age <= 365 else "high"
            detail = (f"{employees} kompromittierte Rechner von Mitarbeitenden (letzter Fund: "
                      f"{(summary['last_employee'] or '?')[:10]}). Betroffene Anmeldeseiten: "
                      + ", ".join(summary["employee_login_hosts"][:8])
                      + (f". Stealer-Familien: {', '.join(f'{k} ({v})' for k, v in top_fam)}" if top_fam else "")
                      + ". Sofort: Passwörter/Sessions der betroffenen Konten zurücksetzen, MFA und "
                        "Gerätezustand prüfen, Token für SSO/VPN widerrufen.")
            ctx.finding(sev, f"Mitarbeitenden-Zugangsdaten in Infostealer-Logs ({employees} Geräte)",
                        detail, category=CATEGORY, kind="infostealer_employees",
                        evidence={"Quelle": "Hudson Rock Cavalier (search-by-domain)",
                                  "Betroffene Geräte (Mitarbeitende)": employees,
                                  "Letzter Fund": summary["last_employee"],
                                  "Betroffene Anmeldeseiten": summary["employee_login_hosts"],
                                  "Stealer-Familien": summary["families"],
                                  "Passwortstärke (Anteil %)": summary["employee_password_strength"],
                                  "Hinweis": "Passwörter, Rechnernamen und IPs werden nicht abgerufen/gespeichert."})
        if users:
            ctx.finding("medium", f"Kunden-/Nutzerkonten Ihrer Dienste in Infostealer-Logs ({users})",
                        f"Letzter Fund: {(summary['last_user'] or '?')[:10]}. Risiko für Account-Übernahmen – "
                        "Credential-Stuffing-Schutz, MFA-Angebot und Session-Invalidierung prüfen.",
                        category=CATEGORY, kind="infostealer_users",
                        evidence={"Quelle": "Hudson Rock Cavalier (search-by-domain)", "Betroffene Nutzerkonten": users,
                                  "Letzter Fund": summary["last_user"], "Drittanbieter-Konten": third})


class InfostealerEmail(Module):
    name = "infostealer_email"
    title = "Infostealer-Check je Adresse (Hudson Rock)"
    description = "Prüft gefundene Firmenadressen auf infizierte Rechner (nur Anzahl + Datum)"
    category = CATEGORY
    consumes = ("email",)
    notes = "Nur Adressen im Scope. Passwörter, Rechnernamen und IPs aus der Antwort werden verworfen."

    async def run(self, ent, ctx):
        if not ent.in_scope:
            return
        r = await ctx.http.get(f"{HUDSON}/search-by-email", params={"email": ent.value})
        if r.status_code != 200:
            ctx.log(f"Hudson Rock HTTP {r.status_code}", "warn")
            return
        stealers = r.json().get("stealers") or []
        if not stealers:
            return
        dates = sorted(str(s.get("date_compromised") or "")[:10] for s in stealers if s.get("date_compromised"))
        info = {"hits": len(stealers), "last": dates[-1] if dates else None,
                "families": sorted({s.get("stealer_family") for s in stealers if s.get("stealer_family")})}
        ctx.update(ent, {"infostealer": info})
        age = days_ago(info["last"])
        sev = "critical" if age is not None and age <= 365 else "high"
        ctx.finding(sev, f"{mask_email(ent.value, ctx)} auf {len(stealers)} infizierten Rechner(n)",
                    f"Letzter Fund {info['last'] or '?'}. Passwort ändern, Sessions widerrufen, Gerät prüfen.",
                    category=CATEGORY, kind="infostealer_email",
                    evidence={"Quelle": "Hudson Rock Cavalier (search-by-email)", "Adresse": mask_email(ent.value, ctx),
                              "Infizierte Rechner": len(stealers), "Funddaten": dates[-10:],
                              "Stealer-Familien": info["families"]})


class LeakCheckEmail(Module):
    name = "leakcheck"
    title = "LeakCheck: Datenarten je Adresse"
    description = "Kostenlose Public-API: in welchen Leaks (inkl. Combolisten) eine Firmenadresse steckt"
    category = CATEGORY
    consumes = ("email",)
    notes = "LeakCheck Public API (frei, ohne Key). Es werden nur Quellenname, Datum und Feldnamen gespeichert."

    async def run(self, ent, ctx):
        if not ent.in_scope:
            return
        r = await ctx.http.get("https://leakcheck.io/api/public", params={"check": ent.value})
        if r.status_code != 200:
            ctx.log(f"LeakCheck HTTP {r.status_code}", "warn")
            return
        d = r.json()
        if not d.get("success") or not d.get("found"):
            return
        sources = [s for s in d.get("sources") or [] if isinstance(s, dict)]
        fields = d.get("fields") or []
        ctx.update(ent, {"leak_sources": [f"{s.get('name')} ({s.get('date') or '?'})" for s in sources[:30]],
                         "leak_fields": fields})
        for s in sources[:30]:
            if s.get("name"):
                ctx.emit("breach", s["name"], {"date": s.get("date")}, rel="exposed_in")
        sev = "high" if "password" in fields else "medium"
        ctx.finding(sev, f"{mask_email(ent.value, ctx)} in {d.get('found')} Leak-Quellen",
                    "Betroffene Datenarten: " + (", ".join(fields[:15]) or "?")
                    + (" – enthält Passwörter (Klartext/Hash), Passwort-Wiederverwendung ausschließen."
                       if "password" in fields else ""), category=CATEGORY, kind="leakcheck_email",
                    evidence={"Quelle": "LeakCheck Public API", "Adresse": mask_email(ent.value, ctx),
                              "Leak-Quellen": [f"{s.get('name')} ({s.get('date') or '?'})" for s in sources[:30]],
                              "Betroffene Datenarten": fields})


# --------------------------------------------------------------------------- Ransomware-Leak-Sites
class RansomwareLeaks(Module):
    name = "ransomware_live"
    title = "Ransomware-Leak-Sites (ransomware.live)"
    description = ("Wurde Ihre Organisation (oder ein Partner, der Sie erwähnt) auf einer Erpresser-"
                   "Leak-Site gelistet? Aggregiert >300 Tor-Leak-Sites")
    category = CATEGORY
    consumes = ("domain", "organization")
    notes = ("ransomware.live API v2 (frei, Fair-Use). Mit TOR_CHECK_LEAKSITES=true wird zusätzlich nur "
             "geprüft, ob der Leak-Post über Tor noch erreichbar ist (Inhalt wird verworfen).")

    async def run(self, ent, ctx):
        for term in search_terms(ent, ctx):
            r = await ctx.http.get(f"{RANSOMWARE_LIVE}/searchvictims/{quote(term, safe='')}")
            if r.status_code == 404:
                continue
            if r.status_code != 200:
                ctx.log(f"ransomware.live HTTP {r.status_code}", "warn")
                continue
            victims = r.json()
            if not isinstance(victims, list):
                continue
            mentions = [m for v in victims if (m := await self._handle(v, term, ent, ctx))]
            if mentions:
                ctx.finding("high", f"„{term}“ in {len(mentions)} Ransomware-Leak(s) Dritter erwähnt",
                            "; ".join(mentions[:15]) + ". Möglicherweise Lieferanten/Partner/Kunden – prüfen, ob "
                            "Daten Ihrer Organisation betroffen sind (Verträge, Zugänge, geteilte Konten).",
                            category=CATEGORY, kind="ransomware_third_party",
                            evidence={"Quelle": "ransomware.live (searchvictims)", "Suchbegriff": term,
                                      "Erwähnungen (Opfer, Gruppe, Datum)": mentions[:30]})

    async def _handle(self, v: dict, term: str, ent, ctx) -> str | None:
        victim = (v.get("victim") or v.get("post_title") or "").strip()
        vdom = (v.get("domain") or v.get("website") or "").lower()
        vhost = urlparse(vdom if "://" in vdom else f"http://{vdom}").hostname or ""
        desc = v.get("description") or ""
        if ent.type == "domain":
            direct = bool(vhost) and host_in_root(vhost, ctx.root)
            mention = not direct and text_matches(term, desc)
        else:
            direct = text_matches(term, victim)
            mention = not direct and text_matches(term, desc)
        if not (direct or mention):
            return None
        when = (v.get("attackdate") or v.get("discovered") or "")[:10]
        group = v.get("group") or v.get("group_name") or "?"
        data = {"kind": "ransomware_claim" if direct else "ransomware_mention", "group": group,
                "victim": victim, "date": when, "country": v.get("country"),
                "ransomware_live": v.get("url"), "source": "ransomware.live"}
        claim = v.get("claim_url") or v.get("post_url")
        if claim and getattr(ctx.settings, "tor_proxy", "") and getattr(ctx.settings, "tor_check_leaksites", False):
            data["claim_online"] = await self._check_online(claim, ctx)
        value = claim or v.get("url") or f"{group}:{victim}"
        e = ctx.emit("darkweb_mention", value, data, rel="listed_on")
        if direct:
            ctx.finding("critical", f"Auf Ransomware-Leak-Site gelistet: {victim} ({group}, {when})",
                        f"Gruppe {group} führt „{victim}“ als Opfer. Details: {v.get('url') or '–'}. "
                        "Incident-Response einleiten bzw. Abgleich mit bekanntem Vorfall, Datenumfang klären, "
                        "Meldepflichten (Art. 33 DSGVO, NIS2) prüfen.", entity=e, category=CATEGORY,
                        kind="ransomware_listed",
                        evidence={"Quelle": "ransomware.live", "Gruppe": group, "Opfer": victim, "Datum": when,
                                  "Land": v.get("country"), "Domain im Eintrag": vdom,
                                  "ransomware.live": v.get("url"), "Leak-Post (Onion)": claim,
                                  "Post über Tor erreichbar": data.get("claim_online")})
            return None
        return f"{victim} ({group}, {when})"

    async def _check_online(self, url: str, ctx) -> bool | None:
        try:
            r = await tor_client(ctx.settings).get(url)
            return r.status_code < 400
        except httpx.HTTPError as e:
            ctx.log(f"Tor-Check {urlparse(url).hostname}: {type(e).__name__}", "warn")
            return None


# --------------------------------------------------------------------------- Onion-Suche
class AhmiaSearch(Module):
    name = "ahmia"
    title = "Onion-Suchindex (Ahmia, ohne Tor)"
    description = "Durchsucht den Ahmia-Index von Tor-Hidden-Services nach Domain und Firmenname"
    category = CATEGORY
    consumes = ("domain", "organization")
    notes = "Ahmia filtert Missbrauchsinhalte. Gespeichert werden nur Onion-URL, Titel und Snippet."

    async def run(self, ent, ctx):
        terms = search_terms(ent, ctx)
        if not terms:
            return
        home = await ctx.http.get(f"{AHMIA_CLEAR}/", headers={"Accept": "text/html"})
        tok = AHMIA_TOKEN_RE.search(home.text) if home.status_code == 200 else None
        for term in terms:
            params = {"q": term}
            if tok:
                params[tok.group(1)] = tok.group(2)
            r = await ctx.http.get(f"{AHMIA_CLEAR}/search/", params=params, headers={"Accept": "text/html"})
            if r.status_code != 200:
                ctx.log(f"Ahmia HTTP {r.status_code}", "warn")
                continue
            hits = record_mentions(ctx, ent, parse_ahmia(r.text), term, "Ahmia")
            if hits:
                ctx.finding("medium", f"„{term}“ auf {len(hits)} Onion-Seiten erwähnt (Ahmia)",
                            "; ".join(f"{h['title'] or '?'} – {h['url']}" for h in hits[:8])
                            + " – manuell sichten (Leak-Angebote, Zugangs-Verkäufe, Phishing-Kits).",
                            category=CATEGORY, kind="onion_mentions",
                            evidence={"Quelle": "Ahmia (Clearnet-Index)", "Suchbegriff": term,
                                      "Treffer": [{"Titel": h["title"] or "?", "URL": h["url"],
                                                   "Ausschnitt": h["snippet"][:200]} for h in hits[:15]]})


class TorSearch(Module):
    name = "tor_search"
    title = "Direktsuche im Tor-Netzwerk"
    description = ("Fragt Onion-Suchmaschinen direkt über Tor nach Domain und Firmenname ab "
                   "(Ahmia-Onion + eigene Engines aus TOR_SEARCH_ENGINES)")
    category = CATEGORY
    consumes = ("domain", "organization")
    requires_any = ("tor_proxy",)
    key_note = "Tor-SOCKS-Proxy (docker compose --profile tor)"
    notes = ("Nur Suchergebnisseiten werden abgerufen, keine Treffer-Seiten, keine Downloads. "
             "Kein Login in Foren/Märkten.")
    timeout = 600

    def engines(self, settings) -> list[tuple[str, str]]:
        out = [("Ahmia (onion)", AHMIA_ONION + "/search/?q={q}")]
        for item in (getattr(settings, "tor_search_engines", "") or "").split(","):
            name, _, tpl = item.strip().partition("=")
            if tpl and "{q}" in tpl and ".onion" in tpl:
                out.append((name.strip(), tpl.strip()))
        return out

    async def run(self, ent, ctx):
        terms = search_terms(ent, ctx)
        if not terms:
            return
        client = tor_client(ctx.settings)
        for name, tpl in self.engines(ctx.settings):
            extra = ""
            if tpl.startswith(AHMIA_ONION):
                try:
                    home = await client.get(AHMIA_ONION + "/")
                    tok = AHMIA_TOKEN_RE.search(home.text)
                    extra = f"&{tok.group(1)}={tok.group(2)}" if tok else ""
                except httpx.HTTPError as e:
                    ctx.log(f"{name}: {type(e).__name__} – Tor-Proxy erreichbar?", "warn")
                    continue
            for term in terms:
                url = tpl.replace("{q}", quote(term)) + extra
                try:
                    r = await client.get(url)
                except httpx.HTTPError as e:
                    ctx.log(f"{name}: {type(e).__name__}", "warn")
                    continue
                if r.status_code != 200:
                    ctx.log(f"{name} HTTP {r.status_code}", "warn")
                    continue
                parsed = parse_ahmia(r.text) if "Ahmia" in name else parse_generic(r.text)
                hits = record_mentions(ctx, ent, parsed, term, name)
                ctx.log(f"{name}: {len(hits)} relevante Treffer für „{term}“")
                if hits:
                    ctx.finding("medium", f"„{term}“ auf {len(hits)} Onion-Seiten gefunden ({name})",
                                "; ".join(f"{h['title'] or '?'} – {h['url']}" for h in hits[:8])
                                + " – manuell und isoliert sichten (Tor Browser/Sandbox).", category=CATEGORY,
                                kind="onion_mentions",
                                evidence={"Quelle": name, "Suchbegriff": term,
                                          "Treffer": [{"Titel": h["title"] or "?", "URL": h["url"],
                                                       "Ausschnitt": h["snippet"][:200]} for h in hits[:15]]})


# --------------------------------------------------------------------------- IntelX (Gratis-Key)
class IntelX(Module):
    name = "intelx"
    title = "Intelligence X (Darknet, Pastes, Leaks)"
    description = "Metadaten-Suche in Darknet-, Paste- und Leak-Archiven von Intelligence X"
    category = CATEGORY
    consumes = ("domain",)
    requires_any = ("intelx_api_key",)
    key_note = "kostenloser Key (Free-Tier, free.intelx.io)"
    notes = "Es werden nur Treffer-Metadaten (Name, Datum, Bucket) gespeichert, keine Inhalte abgerufen."
    timeout = 300

    async def run(self, ent, ctx):
        if not is_root(ent, ctx):
            return
        base = (getattr(ctx.settings, "intelx_api_url", "") or "https://free.intelx.io").rstrip("/")
        headers = {"x-key": ctx.settings.intelx_api_key}
        r = await ctx.http.request("POST", f"{base}/intelligent/search", headers=headers, json={
            "term": ent.value, "buckets": [], "lookuplevel": 0, "maxresults": 100, "timeout": 0,
            "datefrom": "", "dateto": "", "sort": 4, "media": 0, "terminate": []})
        if r.status_code != 200:
            ctx.log(f"IntelX HTTP {r.status_code}", "warn")
            return
        sid = r.json().get("id")
        records: list[dict] = []
        for _ in range(10):
            res = await ctx.http.get(f"{base}/intelligent/search/result", headers=headers,
                                     params={"id": sid, "limit": 100})
            if res.status_code != 200:
                break
            body = res.json()
            records += body.get("records") or []
            if body.get("status") in (1, 2) or len(records) >= 100:
                break
            if body.get("status") == 3:
                await ctx.http._sleep(2)
        buckets: dict[str, int] = {}
        for rec in records:
            b = rec.get("bucketh") or rec.get("bucket") or "?"
            buckets[b] = buckets.get(b, 0) + 1
            if str(rec.get("bucket", "")).startswith(("darknet", "leaks", "pastes")):
                ctx.emit("darkweb_mention", f"intelx:{rec.get('systemid')}",
                         {"source": "IntelX", "title": (rec.get("name") or "")[:200], "bucket": b,
                          "date": (rec.get("date") or "")[:10]}, rel="mentioned_on")
        ctx.update(ent, {"intelx": {"total": len(records), "buckets": buckets}})
        dark = sum(n for b, n in buckets.items() if "dark" in b.lower() or "tor" in b.lower())
        leaks = sum(n for b, n in buckets.items() if "leak" in b.lower() or "paste" in b.lower())
        if dark or leaks:
            ctx.finding("high" if dark else "medium",
                        f"Domain in Intelligence X: {dark} Darknet-, {leaks} Leak/Paste-Treffer",
                        ", ".join(f"{b}: {n}" for b, n in sorted(buckets.items(), key=lambda kv: -kv[1]))
                        + " – Treffer im IntelX-Portal sichten.", category=CATEGORY, kind="intelx",
                        evidence={"Quelle": "Intelligence X", "Treffer gesamt": len(records), "Buckets": buckets,
                                  "Treffer (Auszug)": [f"{(rec.get('date') or '')[:10]} · "
                                                       f"{rec.get('bucketh') or rec.get('bucket')} · "
                                                       f"{(rec.get('name') or '')[:120]}" for rec in records[:20]]})
