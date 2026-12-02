# OSINT-Radar

Exposure-Analyse aus offenen Quellen für die **Cyber Defense**. Du gibst eine Domain (und optional
einen Firmennamen) ein. Das Tool trägt passiv zusammen, was ein Angreifer in der Aufklärungsphase
über die Organisation herausfinden würde, und bewertet es: Infrastruktur, offene Dienste,
E-Mail-Spoofing-Schutz, Leaks, Mitarbeitenden-Exposure und Social-Media-Präsenz.

Alles läuft **ohne kostenpflichtige Zugänge**. Optionale Gratis-Keys (GitHub, urlscan, OTX) erweitern
die Abdeckung.

## Schnellstart (Docker, z. B. als LXC/VM im Proxmox)

```bash
cp .env.example .env
# PSEUDONYM_SALT und searxng/settings.yml → secret_key setzen:
openssl rand -hex 32
docker compose up -d --build
# GUI: http://127.0.0.1:8000
```

Ohne Docker:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env    # SEARXNG_URL auf eigene Instanz zeigen lassen
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Beim ersten Start einen Benutzer anlegen (siehe [Anmeldung](#anmeldung)):

```bash
docker compose exec radar python -m app.cli user add admin      # ohne Docker: python -m app.cli user add admin
```

## Anmeldung

GUI und API sind standardmäßig (`AUTH_MODE=local`) nur nach Anmeldung erreichbar.

- **Benutzer** liegen in derselben SQLite-Datei. Passwörter werden mit scrypt gehasht (mind. 12 Zeichen).
  Den ersten Benutzer legst du per CLI an oder über `OSINT_ADMIN_USER`/`OSINT_ADMIN_PASSWORD` in der
  `.env` (wird nur angelegt, solange es noch keinen Benutzer gibt – danach die Zeilen wieder entfernen).
- **Browser:** Session-Cookie `HttpOnly`, `SameSite=Strict`, `Secure` bei HTTPS (`COOKIE_SECURE=auto`).
  Gültig `SESSION_HOURS` (12 h), nach `SESSION_IDLE_MINUTES` (120) ohne Aktivität abgelaufen. In der
  DB steht nur der SHA-256 des Tokens. Schreibende Anfragen brauchen zusätzlich das CSRF-Token
  (Header `X-CSRF-Token`), und Anfragen mit fremdem `Origin` werden in jedem Modus abgewiesen.
- **Login-Drossel:** nach `LOGIN_MAX_FAILURES` (5) Fehlversuchen pro IP bzw. Benutzername innerhalb von
  `LOGIN_WINDOW_MINUTES` (15) antwortet der Login mit 429.
- **API-Tokens** für Skripte und Automatisierung: `Authorization: Bearer osr_…`. Anlegen per CLI oder
  im Browser über `POST /api/auth/tokens`. Das Token wird nur einmal angezeigt.
- **Sicherheits-Header:** Content-Security-Policy ohne Inline-Skripte, `X-Frame-Options: DENY`,
  `nosniff`, `Cache-Control: no-store` für die API.

```bash
python -m app.cli user add <name>            # Passwort wird abgefragt (oder --password-stdin)
python -m app.cli user passwd <name>         # beendet alle Sessions des Benutzers
python -m app.cli user del <name>            # inkl. Sessions und Tokens
python -m app.cli user list
python -m app.cli token add <name> --label "Nightly-Skript"
python -m app.cli token list | token del <id>

curl -H "Authorization: Bearer osr_…" http://127.0.0.1:8000/api/scans
```

**Zugriff aus dem LAN:** Die App selbst ist jetzt abgesichert, Passwort und Cookie gehen ohne TLS aber im
Klartext über das Netz. Deshalb TLS davor setzen (Caddy, Traefik, nginx) und die App mit
`--proxy-headers --forwarded-allow-ips=<Proxy-IP>` starten, damit HTTPS und Client-IP erkannt werden.
Den Port in `docker-compose.yml` nur an die Adresse binden, über die der Proxy zugreift.

**Andere Modi:**

| `AUTH_MODE` | Wann |
|---|---|
| `local` | Standard. Eigene Benutzer wie oben. |
| `proxy` | Authelia, Authentik, oauth2-proxy o. ä. authentifizieren bereits. Der Benutzername kommt aus `AUTH_PROXY_HEADER` (Standard `Remote-User`) und wird nur von Adressen in `AUTH_TRUSTED_PROXIES` akzeptiert. API-Tokens funktionieren zusätzlich. |
| `none` | Keine Anmeldung, z. B. für rein lokale Nutzung auf 127.0.0.1. Beim Start wird gewarnt. |

## Datenpunkte und Quellen

| Bereich | Modul | Quelle | Key |
|---|---|---|---|
| Subdomains | crtsh, certspotter | Certificate Transparency | – |
| | hackertarget, otx, urlscan | Passive DNS / Scan-Archive | optional gratis |
| | subfinder | ~40 passive Quellen gebündelt (im Docker-Image enthalten) | optional |
| | dns_bruteforce *(aktiv, Standard aus)* | Wortliste gegen die Nameserver | – |
| Infrastruktur | dns, ptr | DNS inkl. MX-Provider, SaaS-Verifizierungstoken, Takeover-Check | – |
| | rdap | Registrar, Ablaufdatum, DNSSEC | – |
| | ripestat | IP → Netzblock → AS/Betreiber | – |
| Exposure | internetdb | Shodan InternetDB: Ports, CPEs, CVEs, Tags | – |
| Web *(aktiv)* | web | Titel, Technologien, Security-Header, **VPN-/Admin-Portale** | – |
| | tls | Zertifikat: SANs, Ablauf, Selbstsignierung | – |
| | wayback | Archiv-URLs: sensible Dateien, Admin-Pfade, Dokumente | – |
| E-Mail | email_security | SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI | – |
| Organisation & Personen | org_web *(aktiv)* | **Impressum**: Geschäftsführung, HRB, Gericht, USt-IdNr., E-Mails | – |
| | people | LinkedIn/XING-Profile **über den Suchindex** → Rollenkategorien | SearXNG |
| | social | Firmenkonten auf LinkedIn, Instagram, Facebook, X, YouTube, GitHub, Kununu | SearXNG |
| | email_mentions | „@domain" im Web, indexierte Dokumente | SearXNG |
| | email_pattern | Ableitung des Adressschemas (vorname.nachname@ …) | – |
| Leaks | hibp_domain | Wurde ein eigener Dienst geleakt? | – |
| | xposedornot | Firmen-E-Mails in bekannten Leaks | – |
| | github | Domain in öffentlichem Code (Configs, Credentials) | gratis Token |
| | hibp_accounts | Leak-Prüfung je Adresse (ausführlicher) | kostenpflichtig |

„Aktiv" bedeutet, dass das Modul Systeme des Ziels direkt anspricht, also normale Web- oder
TLS-Anfragen wie bei einem Browserbesuch stellt. Alle anderen Module fragen nur Dritte ab.

## Wie Personen-Daten entstehen (und warum so)

- **Kein Scraping** von LinkedIn, XING, Instagram oder Facebook. Das verstößt gegen deren AGB und
  funktioniert ohne Login ohnehin kaum. Stattdessen nutzt das Tool Suchanfragen wie
  `site:linkedin.com/in "Firma"` über ein **selbst gehostetes SearXNG** und wertet nur Titel und
  Snippet der Treffer aus.
- Die Google Custom Search API nimmt keine Neukunden mehr an und wird am 01.01.2027 abgeschaltet.
  Deshalb ist SearXNG der Standard. Optional kann die Brave Search API genutzt werden.
- **Pseudonymisierung als Standard:** Personen werden als `P-<hash>` mit Initialen und
  Rollenkategorie gespeichert. Für die Bewertung „Wie viele Leute aus Finanzen/IT/GF sind
  öffentlich identifizierbar?" reicht das. Mit `STORE_PERSON_NAMES=true` werden Klarnamen,
  Rollen und abgeleitete E-Mail-Adressen gespeichert, etwa für die Zielgruppenplanung einer
  Phishing-Simulation.
- Scans werden nach `RETENTION_DAYS` automatisch gelöscht. Zu jedem Scan wird der **Zweck**
  gespeichert, außerdem muss vor dem Start die **Berechtigung** bestätigt werden.

**Vor dem produktiven Einsatz:** Datenschutzbeauftragten und, falls vorhanden, Betriebsrat einbinden
(§ 87 Abs. 1 Nr. 6 BetrVG), Eintrag im Verarbeitungsverzeichnis anlegen und die Rechtsgrundlage
dokumentieren (meist Art. 6 Abs. 1 lit. f DSGVO).

**Lizenzhinweis:** Shodan InternetDB ist laut Shodan nur für nicht-kommerzielle Nutzung frei. Für
den Firmeneinsatz die Lizenz klären oder das Modul deaktivieren.

## Architektur

```
app/
  main.py            FastAPI: REST-API + GUI-Auslieferung
  config.py          Einstellungen aus .env
  core/
    engine.py        Orchestrator: Entität → passende Module → neue Entitäten (bis nichts Neues mehr kommt)
    scope.py         Normalisierung + Scope (nur <domain> und daraus abgeleitete IPs werden weiterverfolgt)
    store.py         SQLite: scans, entities, relations, findings, logs
    http.py          Gemeinsamer Client, Rate-Limit pro Host, Retries
    search.py        SearXNG / Brave
    report.py        Verdichtung zur Exposure-Übersicht + Score
    module.py        Basisklasse
    auth.py          Benutzer, Passwort-Hashing, Sessions, API-Tokens, Login-Drossel
  web_auth.py        Auth-Middleware (Login, CSRF, Sicherheits-Header) + /api/auth/*
  cli.py             Benutzer und API-Tokens verwalten
    launch.py        Gemeinsamer Startpfad für manuelle und geplante Scans
    scheduler.py     Zeitpläne (SQLite), Ausführung im App-Prozess, Auswertung + Webhook
    diff.py          Vergleich zweier Scans: neue/verschwundene Assets, neue/behobene Findings, Score
  schedules_api.py   REST-Endpunkte für Zeitpläne und Scan-Vergleich
  modules/*.py       Plugins – werden automatisch geladen
  static/            GUI (Vanilla JS + Cytoscape, ohne Build-Schritt)
```

### Eigenes Modul schreiben

Neue Datei unter `app/modules/` anlegen. Sie wird beim Start automatisch erkannt:

```python
from ..core.module import Module

class MeinModul(Module):
    name = "mein_modul"
    title = "Mein Modul"
    description = "Was es tut"
    category = "Infrastruktur"
    consumes = ("hostname",)              # auf welche Entitäten es reagiert
    requires_any = ("mein_api_key",)      # optional: Attribut in config.Settings

    async def run(self, ent, ctx):
        data = await ctx.http.get_json(f"https://api.example/{ent.value}")
        for ip in data["ips"]:
            ctx.emit("ip", ip, rel="resolves_to")      # landet automatisch im Graph & ggf. in der Queue
        ctx.finding("medium", "Titel", "Details", category="Exposure")
```

Gute Kandidaten für die Erweiterung sind theHarvester als externer Aufruf (wie bei subfinder),
Metadaten-Auswertung archivierter Dokumente (exiftool), Typosquatting-Erkennung (dnstwist) und
ein Scheduler für wiederkehrende Scans mit Diff zum letzten Lauf.

## Tests

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest
```

Die Suite läuft komplett offline: HTTP geht über `httpx.MockTransport` (Fixture `web`, unbekannte
URLs lassen den Test scheitern), dnspython wird über die Fixture `fake_dns` auf eine Tabelle
umgebogen, und ein Socket-Wächter blockiert jeden echten Verbindungsaufbau. Für ein neues Modul
reicht meist ein Test nach dem Muster in `tests/test_mod_*.py`:

```python
async def test_mein_modul(web, store, module_ctx):
    web.add("https://api.example.org/lookup", json={...})
    ctx, ent = module_ctx(MeinModul())            # Root-Domain example.de
    await MeinModul().run(ent, ctx)
    assert ...store.get_entities("scan1", "hostname")...
```

## Wiederkehrende Scans und Änderungsvergleich

Im Formular „Neuer Scan“ den Haken **Wiederkehrend ausführen** setzen, Intervall (täglich bis
30 Tage) und Benachrichtigung wählen. Der erste Lauf startet sofort, danach im gewählten Takt.
Zweck und Berechtigungsbestätigung gelten für den Zeitplan und werden jedem Lauf mitgegeben.
Unter **Zeitpläne** lassen sich Zeitpläne pausieren, sofort ausführen, testen und löschen.

- Der Scheduler läuft im App-Prozess (kein Cron, keine Zusatzabhängigkeit) und prüft alle
  `SCHEDULER_TICK_SECONDS` Sekunden, was fällig ist. Pro Zeitplan läuft höchstens ein Scan
  gleichzeitig. War die App offline, werden verpasste Läufe nicht nachgeholt, sondern es gibt einen
  Lauf und danach wieder den normalen Takt.
- Nach jedem Lauf wird mit dem **vorherigen abgeschlossenen Lauf desselben Zeitplans** verglichen
  (ersatzweise mit dem letzten abgeschlossenen Scan desselben Ziels): neue/verschwundene Hosts, IPs,
  offene Ports, CVEs, Technologien u. a., neue/behobene Findings, geänderte Schweregrade und die
  Score-Änderung. Personen werden nur als Anzahl verglichen.
- Der Tab **Änderungen** zeigt diesen Vergleich für jeden Scan, auch für manuelle. Die Basis lässt
  sich dort frei wählen.
- **Benachrichtigung per Webhook** (optional): `NOTIFY_WEBHOOK_URL` als Standard oder eine URL pro
  Zeitplan. Modi: *bei Änderungen* (Standard), *nur bei neuen Findings*, *nach jedem Lauf*, *nie*.
  Gesendet wird JSON mit `text` (Slack, Mattermost, Rocket.Chat) bzw. `content` (Discord) plus
  strukturierten Feldern (`stats`, `new_hosts`, `new_findings`, …). Personenbezogene Entitäten
  werden darin maskiert. Webhook-URLs gibt die API nur gekürzt aus.
- **Aufbewahrung:** `RETENTION_DAYS` gilt auch bei Dauerbetrieb (Prüfung alle 6 Stunden). Ein
  Intervall länger als die Aufbewahrungsfrist wird abgelehnt, weil sonst der Vorlauf zum Vergleich
  fehlt. Gelöschte Zeitpläne lassen ihre Scans bis zum Ablauf der Frist stehen.
- Scans, die beim Beenden der App noch liefen, werden beim nächsten Start als „error“ markiert.

## API

| Methode | Pfad | |
|---|---|---|
| POST | `/api/auth/login` · `/api/auth/logout` | Anmelden (`username`, `password`) / Abmelden |
| GET | `/api/auth/me` | angemeldeter Benutzer + CSRF-Token |
| POST | `/api/auth/password` | Passwort ändern (`current`, `new`) |
| GET · POST · DELETE | `/api/auth/tokens` · `/api/auth/tokens/{id}` | eigene API-Tokens |
| GET | `/api/modules` | verfügbare Module |
| POST | `/api/scans` | Scan starten (`target`, `org`, `purpose`, `authorized`, `modules`, `max_depth`) |
| GET | `/api/scans/{id}` | Status, Zähler, Exposure-Übersicht |
| GET | `/api/scans/{id}/findings` · `/entities` · `/graph` · `/logs` | Details |
| GET | `/api/scans/{id}/export.json` · `/export.csv?what=findings\|entities` | Export |
| GET | `/api/scans/{id}/diff?base=<id>` | Vergleich mit vorherigem Lauf (oder `base`) |
| GET | `/api/scans/{id}/diff/payload` | Vorschau des Webhook-Inhalts |
| GET · POST | `/api/schedules` | Zeitpläne auflisten / anlegen (wie Scan + `interval_hours`, `notify_on`, `webhook_url`, `run_now`, `name`, `enabled`) |
| GET · PATCH · DELETE | `/api/schedules/{id}` | Details inkl. Laufhistorie / ändern / löschen |
| POST | `/api/schedules/{id}/run` · `/test-webhook` | Sofort ausführen / Test-Nachricht senden |

Alle Endpunkte außer Login/Status brauchen eine Anmeldung (Session-Cookie + `X-CSRF-Token` bei
schreibenden Anfragen, oder `Authorization: Bearer osr_…`). Interaktive Doku unter `/docs`.
