"""Personen-Check: Exposure-Selbstauskunft für eine einzelne Person – nur mit deren Einwilligung.

Bewusst getrennt von den Domain-Scans:
- Ergebnisse liegen ausschließlich im Arbeitsspeicher, gehören dem anlegenden Benutzer und werden
  nach PERSON_CHECK_TTL_MINUTES (oder per „Verwerfen“) gelöscht. Kein Eintrag in der Scan-Tabelle,
  daher auch kein Export, keine Zeitpläne, kein Diff, keine Webhooks.
- Ins Audit-Protokoll (SQLite) kommen nur Metadaten: wer, wann, Zweck, Einwilligungsnachweis, welche
  Quellen, Anzahl Treffer und ein gesalzener Hash der Eingaben – nie die Zielwerte selbst.
- Quellen: Leak-/Darkweb-APIs (XposedOrNot, LeakCheck, Hudson Rock, optional HIBP/IntelX) und
  Erwähnungen im Suchindex (SearXNG/Brave). Kein Abruf von LinkedIn/Instagram/Facebook & Co.
- Passwörter, Cookies, Rechnernamen oder IPs aus Antworten werden verworfen, nie gespeichert.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from urllib.parse import urlparse

from . import attribution as att
from .search import SearchUnavailable, web_search

log = logging.getLogger("osint.person_check")

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")
USERNAME_RE = re.compile(r"^[\w.-]{2,40}$")
HUDSON = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"
# Plattformen, deren Inhalte wir nicht abrufen – Treffer im Suchindex werden nur als Link + Titel gezeigt.
SOCIAL_HOSTS = ("linkedin.com", "xing.com", "instagram.com", "facebook.com", "x.com", "twitter.com",
                "tiktok.com")


class CheckRejected(ValueError):
    """Eingaben ungültig – Text ist für die Anzeige gedacht."""


def mask_email(addr: str) -> str:
    local, _, dom = addr.partition("@")
    return f"{local[:1]}***@{dom}" if dom else "***"


def target_hash(salt: str, *parts: str) -> str:
    """Gesalzener Hash der Eingaben fürs Audit-Log (Nachweis ohne Klartext)."""
    raw = "|".join(p.strip().lower() for p in parts)
    return hmac.new(salt.encode(), raw.encode(), hashlib.sha256).hexdigest()[:24]


def validate(email: str, name: str = "", username: str = "") -> tuple[str, str, str]:
    email, name, username = email.strip().lower(), " ".join(name.split()), username.strip().lstrip("@")
    if not EMAIL_RE.match(email):
        raise CheckRejected("Bitte eine gültige E-Mail-Adresse angeben")
    if name and (len(name) > 80 or len(name.split()) < 2):
        raise CheckRejected("Name bitte als Vor- und Nachname (max. 80 Zeichen)")
    if username and not USERNAME_RE.match(username):
        raise CheckRejected("Benutzername: 2–40 Zeichen, nur Buchstaben, Ziffern, Punkt, Binde- und Unterstrich")
    return email, name, username


@dataclass
class PersonCheck:
    id: str
    owner: str
    email: str
    name: str
    username: str
    org: str
    purpose: str
    created: float
    expires: float
    status: str = "running"            # running | done | error
    sources: list[dict] = field(default_factory=list)    # {source, status, note}
    findings: list[dict] = field(default_factory=list)   # {severity, title, detail, source}
    breaches: list[dict] = field(default_factory=list)   # {name, date, source}
    # {title, url, snippet, query, social, confidence, verdict, reasons, flags}
    mentions: list[dict] = field(default_factory=list)
    task: asyncio.Task | None = field(default=None, repr=False)

    def public(self, full: bool = True) -> dict:
        d = {"id": self.id, "email_masked": mask_email(self.email), "status": self.status,
             "created": self.created, "expires": self.expires, "purpose": self.purpose,
             "hits": len(self.findings)}
        if full:
            d.update({"email": self.email, "name": self.name, "username": self.username, "org": self.org,
                      "sources": self.sources, "findings": self.findings, "breaches": self.breaches,
                      "mentions": self.mentions})
        return d


class _SearchCtx:
    """Minimaler Kontext für core.search.web_search (erwartet settings, http, log)."""

    def __init__(self, check: PersonCheck, settings, http):
        self.settings, self.http, self._check = settings, http, check

    def log(self, msg: str, level: str = "info") -> None:
        log.debug("Personen-Check %s: %s", self._check.id, msg)


class PersonCheckRunner:
    """Hält laufende/fertige Checks im Speicher und führt die Abfragen aus."""

    def __init__(self, store, http, settings):
        self.store, self.http, self.settings = store, http, settings
        self.checks: dict[str, PersonCheck] = {}

    # ---- Konfiguration --------------------------------------------------------
    @property
    def ttl(self) -> float:
        return float(getattr(self.settings, "person_check_ttl_minutes", 30)) * 60

    @property
    def max_per_hour(self) -> int:
        return int(getattr(self.settings, "person_check_max_per_hour", 20))

    @property
    def timeout(self) -> float:
        return float(getattr(self.settings, "person_check_timeout", 180))

    # ---- Verwaltung ---------------------------------------------------------------
    def purge(self, now: float | None = None) -> int:
        now = time.time() if now is None else now
        gone = [cid for cid, c in self.checks.items() if c.expires <= now]
        for cid in gone:
            self.discard(cid)
        return len(gone)

    def discard(self, cid: str) -> bool:
        c = self.checks.pop(cid, None)
        if not c:
            return False
        if c.task and not c.task.done():
            c.task.cancel()
        # Referenzen auf personenbezogene Daten sofort lösen
        c.email = c.name = c.username = c.org = ""
        c.findings.clear(), c.breaches.clear(), c.mentions.clear(), c.sources.clear()
        return True

    def get(self, cid: str, owner: str) -> PersonCheck | None:
        self.purge()
        c = self.checks.get(cid)
        return c if c and c.owner == owner else None

    def list(self, owner: str) -> list[PersonCheck]:
        self.purge()
        return sorted((c for c in self.checks.values() if c.owner == owner), key=lambda c: -c.created)

    def shutdown(self) -> None:
        for cid in list(self.checks):
            self.discard(cid)

    # ---- Start ----------------------------------------------------------------------
    def start(self, *, owner: str, email: str, name: str, username: str, purpose: str,
              consent: bool, consent_ref: str, org: str = "") -> PersonCheck:
        if not consent:
            raise CheckRejected("Ohne bestätigte Einwilligung der Person ist kein Check möglich.")
        if len(consent_ref.strip()) < 5:
            raise CheckRejected("Bitte den Einwilligungsnachweis angeben (z. B. Ticket, Formular, Datum).")
        if len(purpose.strip()) < 5:
            raise CheckRejected("Bitte den Zweck angeben.")
        email, name, username = validate(email, name, username)
        self.purge()
        recent = self.store.count_person_checks(owner, time.time() - 3600)
        if recent >= self.max_per_hour:
            raise CheckRejected(f"Limit erreicht: höchstens {self.max_per_hour} Personen-Checks pro Stunde.")
        now = time.time()
        org = " ".join(org.split())[:120]
        c = PersonCheck(uuid.uuid4().hex[:12], owner, email, name, username, org, purpose.strip()[:300],
                        now, now + self.ttl)
        self.checks[c.id] = c
        self.store.add_person_check_audit(
            check_id=c.id, user=owner, purpose=c.purpose, consent_ref=consent_ref.strip()[:300],
            target_hash=target_hash(getattr(self.settings, "pseudonym_salt", ""), email, name, username),
            fields=[k for k, v in (("email", email), ("name", name), ("username", username), ("org", org)) if v])
        c.task = asyncio.create_task(self._run(c))
        return c

    async def _run(self, c: PersonCheck) -> None:
        steps = [self._xposedornot, self._leakcheck, self._hudson, self._hibp, self._intelx, self._mentions]
        try:
            await asyncio.wait_for(asyncio.gather(*(self._step(s, c) for s in steps)), timeout=self.timeout)
            c.status = "done"
        except asyncio.TimeoutError:
            c.sources.append({"source": "Gesamt", "status": "error", "note": "Zeitlimit erreicht"})
            c.status = "done"
        except asyncio.CancelledError:
            raise
        except Exception as e:  # pragma: no cover – Sicherheitsnetz
            log.warning("Personen-Check %s fehlgeschlagen: %s", c.id, type(e).__name__)
            c.status = "error"
        self.store.finish_person_check_audit(c.id, c.status, len(c.findings),
                                             [s["source"] for s in c.sources if s["status"] != "skipped"])

    async def _step(self, fn, c: PersonCheck) -> None:
        label = fn.__doc__.strip().splitlines()[0] if fn.__doc__ else fn.__name__
        try:
            res = await fn(c)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            res = ("error", f"{type(e).__name__}")
        status, note = res if isinstance(res, tuple) else (res, "")
        c.sources.append({"source": label, "status": status, "note": note})

    def _add(self, c: PersonCheck, severity: str, title: str, detail: str, source: str) -> None:
        c.findings.append({"severity": severity, "title": title, "detail": detail, "source": source})

    def _breach(self, c: PersonCheck, name: str, date: str | None, source: str) -> None:
        if not any(b["name"].lower() == name.lower() for b in c.breaches):
            c.breaches.append({"name": name, "date": date or "", "source": source})

    # ---- Quellen ----------------------------------------------------------------------
    async def _xposedornot(self, c: PersonCheck):
        """XposedOrNot"""
        r = await self.http.get(f"https://api.xposedornot.com/v1/check-email/{c.email}")
        if r.status_code == 404:
            return "ok", "kein Treffer"
        if r.status_code != 200:
            return "error", f"HTTP {r.status_code}"
        names = [b for g in r.json().get("breaches", []) for b in (g if isinstance(g, list) else [g])]
        for n in names[:50]:
            self._breach(c, str(n), None, "XposedOrNot")
        if names:
            self._add(c, "medium", f"Adresse in {len(names)} bekannten Datenlecks",
                      ", ".join(map(str, names[:15])) + " – Passwörter dieser Dienste ändern, nirgends "
                      "wiederverwenden, MFA aktivieren.", "XposedOrNot")
        return "ok", f"{len(names)} Leaks"

    async def _leakcheck(self, c: PersonCheck):
        """LeakCheck"""
        r = await self.http.get("https://leakcheck.io/api/public", params={"check": c.email})
        if r.status_code != 200:
            return "error", f"HTTP {r.status_code}"
        d = r.json()
        if not d.get("success") or not d.get("found"):
            return "ok", "kein Treffer"
        sources = [s for s in d.get("sources") or [] if isinstance(s, dict)]
        fields = [str(f) for f in d.get("fields") or []]
        for s in sources[:50]:
            if s.get("name"):
                self._breach(c, str(s["name"]), s.get("date"), "LeakCheck")
        sev = "high" if "password" in fields else "medium"
        self._add(c, sev, f"In {d.get('found')} Leak-Quellen (inkl. Combolisten)",
                  "Betroffene Datenarten: " + (", ".join(fields[:15]) or "?")
                  + (". Enthält Passwörter (Klartext oder Hash) – betroffene Passwörter überall ersetzen."
                     if "password" in fields else ""), "LeakCheck")
        return "ok", f"{d.get('found')} Quellen"

    async def _hudson(self, c: PersonCheck):
        """Hudson Rock (Infostealer)"""
        r = await self.http.get(f"{HUDSON}/search-by-email", params={"email": c.email})
        if r.status_code != 200:
            return "error", f"HTTP {r.status_code}"
        stealers = r.json().get("stealers") or []
        if not stealers:
            return "ok", "kein Treffer"
        dates = sorted(str(s.get("date_compromised") or "")[:10] for s in stealers if s.get("date_compromised"))
        fams = sorted({str(s.get("stealer_family")) for s in stealers if s.get("stealer_family")})
        self._add(c, "critical", f"Adresse auf {len(stealers)} mit Infostealer infizierten Rechner(n)",
                  f"Letzter Fund {dates[-1] if dates else '?'}"
                  + (f", Schadsoftware: {', '.join(fams)}" if fams else "")
                  + ". Gerät bereinigen bzw. neu aufsetzen, danach alle gespeicherten Passwörter ändern und "
                    "aktive Sitzungen abmelden.", "Hudson Rock")
        return "ok", f"{len(stealers)} Gerät(e)"

    async def _hibp(self, c: PersonCheck):
        """Have I Been Pwned"""
        key = getattr(self.settings, "hibp_api_key", "")
        if not key:
            return "skipped", "kein HIBP_API_KEY"
        r = await self.http.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{c.email}",
                                params={"truncateResponse": "false"}, headers={"hibp-api-key": key})
        if r.status_code == 404:
            return "ok", "kein Treffer"
        if r.status_code != 200:
            return "error", f"HTTP {r.status_code}"
        items = r.json()
        for b in items[:50]:
            self._breach(c, b.get("Title") or b.get("Name", "?"), b.get("BreachDate"), "HIBP")
        if items:
            classes = sorted({dc for b in items for dc in b.get("DataClasses", [])})
            self._add(c, "high" if "Passwords" in classes else "medium",
                      f"HIBP: {len(items)} Datenlecks", "Datenarten: " + ", ".join(classes[:15]), "HIBP")
        return "ok", f"{len(items)} Leaks"

    async def _intelx(self, c: PersonCheck):
        """Intelligence X"""
        key = getattr(self.settings, "intelx_api_key", "")
        if not key:
            return "skipped", "kein INTELX_API_KEY"
        base = (getattr(self.settings, "intelx_api_url", "") or "https://free.intelx.io").rstrip("/")
        headers = {"x-key": key}
        r = await self.http.request("POST", f"{base}/intelligent/search", headers=headers, json={
            "term": c.email, "buckets": [], "lookuplevel": 0, "maxresults": 50, "timeout": 0,
            "datefrom": "", "dateto": "", "sort": 4, "media": 0, "terminate": []})
        if r.status_code != 200:
            return "error", f"HTTP {r.status_code}"
        sid = r.json().get("id")
        records: list[dict] = []
        for _ in range(6):
            res = await self.http.get(f"{base}/intelligent/search/result", headers=headers,
                                      params={"id": sid, "limit": 50})
            if res.status_code != 200:
                break
            body = res.json()
            records += body.get("records") or []
            if body.get("status") in (1, 2) or len(records) >= 50:
                break
            await self.http._sleep(2)
        buckets: dict[str, int] = {}
        for rec in records:
            b = rec.get("bucketh") or rec.get("bucket") or "?"
            buckets[b] = buckets.get(b, 0) + 1
        if records:
            dark = sum(n for b, n in buckets.items() if "dark" in b.lower() or "tor" in b.lower())
            self._add(c, "high" if dark else "medium", f"Intelligence X: {len(records)} Treffer",
                      ", ".join(f"{b}: {n}" for b, n in sorted(buckets.items(), key=lambda kv: -kv[1]))
                      + " (nur Metadaten, Inhalte wurden nicht abgerufen)", "IntelX")
        return "ok", f"{len(records)} Treffer"

    async def _mentions(self, c: PersonCheck):
        """Suchindex-Erwähnungen"""
        if not (getattr(self.settings, "searxng_url", "") or getattr(self.settings, "brave_api_key", "")):
            return "skipped", "keine Suche konfiguriert"
        org = att.org_for_email(c.email, c.org)
        queries = [(f'"{c.email}"', c.email)]
        if c.name:
            if org and org.name:
                queries.append((f'"{c.name}" "{org.name}"', c.name))
            elif org and org.domain:
                queries.append((f'"{c.name}" "{org.domain}"', c.name))
            queries.append((f'"{c.name}"', c.name))
        if c.username:
            queries.append((f'"{c.username}"', c.username))
        ctx = _SearchCtx(c, self.settings, self.http)
        seen: set[str] = set()
        hi, _ = att.thresholds(self.settings)
        for q, term in queries:
            try:
                results = await web_search(ctx, q)
            except SearchUnavailable as e:
                return "error", str(e)[:120]
            for res in results:
                url = (res.get("url") or "").split("#")[0]
                blob = f"{res.get('title', '')} {res.get('snippet', '')} {url}".lower()
                if not url or url in seen or term.lower() not in blob:
                    continue
                seen.add(url)
                host = (urlparse(url).hostname or "").lower()
                a = att.assess_mention(title=res.get("title") or "", snippet=res.get("snippet") or "", url=url,
                                       email=c.email, name=c.name, username=c.username, org=org)
                c.mentions.append({"title": (res.get("title") or "")[:200], "url": url,
                                   "snippet": (res.get("snippet") or "")[:300], "query": term,
                                   "social": any(host == h or host.endswith("." + h) for h in SOCIAL_HOSTS),
                                   "confidence": a.confidence, "reasons": a.reasons, "flags": a.flags,
                                   "verdict": "confirmed" if a.confidence >= hi else "unconfirmed"})
                if len(c.mentions) >= 60:
                    break
        c.mentions.sort(key=lambda m: -m["confidence"])
        email_hits = sum(1 for m in c.mentions if m["query"] == c.email)
        if email_hits:
            self._add(c, "low", f"Adresse auf {email_hits} öffentlich indexierten Seite(n)",
                      "Öffentlich genannte Adressen landen in Spam-/Phishing-Listen – Fundstellen prüfen und "
                      "ggf. Entfernung beantragen.", "Suchindex")
        likely = [m for m in c.mentions if m["verdict"] == "confirmed" and m["query"] != c.email]
        if likely:
            self._add(c, "info", f"{len(likely)} Fundstelle(n) mit belastbarem Bezug zur Person",
                      "Name zusammen mit Adresse, Benutzername oder Firmenbezug im selben Treffer. "
                      f"{len(c.mentions) - len(likely) - email_hits} weitere Treffer nur namensgleich "
                      "(unbestätigt, mögliche Namensvettern).", "Suchindex")
        return "ok", f"{len(c.mentions)} Fundstellen, {len([m for m in c.mentions if m['verdict'] == 'confirmed'])} belastbar"
