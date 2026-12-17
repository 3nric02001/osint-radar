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
| | theharvester | Zusätzliche passive Quellen (Suchmaschinen, Common Crawl, RapidDNS …), dedupliziert; Personenlisten werden verworfen | optional |
| | dns_bruteforce *(aktiv, Standard aus)* | Wortliste gegen die Nameserver | – |
| | virustotal, securitytrails | Passive DNS in der Breite | gratis Key |
| | reverse_pdns | Reverse Passive DNS je eigener IP (Mnemonic, Robtex): vergessene Hosts, weitere Domains | – |
| Infrastruktur | dns, ptr | DNS inkl. MX-Provider, SaaS-Verifizierungstoken, Takeover-Check | – |
| | rdap | Registrar, Ablaufdatum, DNSSEC | – |
| | ripestat | IP → Netzblock → AS/Betreiber | – |
| | cloud_ranges | IP → AWS/Azure/Google Cloud/Oracle/Cloudflare/Fastly (offizielle IP-Listen, Region, Dienst) | – |
| | netblock_sweep *(Standard aus)* | Jede IP eigener Netzblöcke (bis /22) passiv über Shodan InternetDB – Systeme ohne DNS-Namen | – |
| Zuordnung | m365_tenant | Microsoft-365-Tenant-ID, Markenname, Föderation (ADFS-Host) | – |
| | crtsh_org | Zertifikate mit dem Firmennamen im Subject (O=) → eigene Hosts und weitere Domains (Reverse-WHOIS-Ersatz) | – |
| | gleif | Mutter-/Tochtergesellschaften aus dem LEI-Register | – |
| | wikidata | Offizielle Websites der Organisation, Töchter, Mutter und Marken | – |
| | org_netblocks | IP-Bereiche und AS, die auf den Firmennamen registriert sind (RIPE-Datenbank) | – |
| | tracking_pivot | Weitere Domains mit derselben Analytics-/Tag-Manager-/AdSense-ID (HackerTarget) | – |
| | related_domains | Führt alle Hinweise auf weitere Domains zusammen, prüft Nameserver, Mailserver und M365-Tenant → Konfidenz 0–100 | – |
| Exposure | internetdb | Shodan InternetDB: Ports, CPEs, CVEs, Tags | – |
| Web *(aktiv)* | web | Titel, Technologien, Security-Header, **VPN-/Admin-Portale** | – |
| | tls | Zertifikat: SANs, Ablauf, Selbstsignierung | – |
| | wayback | Archiv-URLs: sensible Dateien, Admin-Pfade, Dokumente | – |
| | web_links | Hosts aus Links und JavaScript, Tracking-IDs, Weiterleitungen, Favicon-Hash mit Pivot-Links (Shodan/Censys/FOFA) | – |
| E-Mail | email_security | SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI | – |
| Organisation & Personen | org_web *(aktiv)* | **Impressum**: Geschäftsführung, HRB, Gericht, USt-IdNr., E-Mails | – |
| | people | LinkedIn/XING-Profile **über den Suchindex** → Rollenkategorien | SearXNG |
| | social | Firmenkonten auf LinkedIn, Instagram, Facebook, X, YouTube, GitHub, Kununu | SearXNG |
| | email_mentions | „@domain" im Web, indexierte Dokumente | SearXNG |
| | email_pattern | Ableitung des Adressschemas (vorname.nachname@ …) | – |
| | doc_metadata *(aktiv)* | **Dokument-Metadaten** (exiftool): Autoren, Benutzerkennungen, AD-Domäne, Software, interne Server aus öffentlichen PDFs/Office-Dateien | SearXNG optional |
| Exposure | cloud_storage | Öffentlich lesbare S3-/Azure-Blob-/GCS-Speicher: per CNAME verknüpft oder aus dem Firmennamen abgeleitet | – |
| Threat Intel | typosquat | **Lookalike-Domains** (dnstwist): registrierte Tippfehler-/Homoglyph-Varianten, v. a. mit Mailserver | – |
| Leaks | hibp_domain | Wurde ein eigener Dienst geleakt? | – |
| | xposedornot | Firmen-E-Mails in bekannten Leaks | – |
| | github | Domain in öffentlichem Code (Configs, Credentials) | gratis Token |
| | hibp_accounts | Leak-Prüfung je Adresse (ausführlicher) | kostenpflichtig |
| Darkweb | infostealer | Hudson Rock: Mitarbeitenden-/Kundengeräte mit Infostealer-Infektion, betroffene Login-Seiten | – |
| | infostealer_email | Hudson Rock je gefundener Firmenadresse (nur Anzahl + Datum) | – |
| | leakcheck | LeakCheck Public API: Leak-Quellen und Datenarten je Adresse | – |
| | ransomware_live | Ransomware-Leak-Sites (>300 Gruppen) – eigene Listung oder Erwähnung bei Dritten | – |
| | ahmia | Ahmia-Index der Tor-Hidden-Services (über das Clearnet) | – |
| | tor_search *(Tor)* | Direktsuche über Tor: Ahmia-Onion + eigene Onion-Suchmaschinen | Tor-Proxy |
| | intelx | Intelligence X: Darknet-, Paste- und Leak-Archive (nur Metadaten) | gratis Key |

Die externen Programme subfinder, theHarvester, dnstwist und exiftool sind im Docker-Image enthalten.
Fehlt eines (z. B. bei lokaler Installation ohne Docker), wird das Modul in der GUI als nicht
verfügbar angezeigt und nicht gestartet. Limits und Quellen stehen in `.env.example`.

„Aktiv" bedeutet, dass das Modul Systeme des Ziels direkt anspricht, also normale Web- oder
TLS-Anfragen wie bei einem Browserbesuch stellt. Alle anderen Module fragen nur Dritte ab.

### Zugehörige Domains (Attribution)

EASM-Werkzeuge finden nicht nur Subdomains, sondern auch weitere Root-Domains der Organisation (Länder-Domains,
Kampagnen-Sites, Altlasten aus Übernahmen). OSINT-Radar sammelt dafür Hinweise aus mehreren Modulen und bewertet
jeden Kandidaten mit Punkten je Grund (gleiche Gründe zählen einmal):

| Signal | Punkte |
|---|---|
| Offizielle Website laut Wikidata | 60 |
| Im TLS-Zertifikat eines eigenen Hosts (SAN) | 55 |
| CT-Zertifikat auf den Firmennamen (O=) · Weiterleitung von eigener Seite | 50 |
| Gleiche Tracking-ID · Website einer Tochter/Mutter laut Wikidata | 45 |
| Gleicher Microsoft-365-Tenant (Prüfung am Scan-Ende) | 45 |
| Zeigte historisch auf eine eigene IP und trägt den Firmennamen | 35 |
| Gleicher Nameserver-/Mailserver-Betreiber (ohne Massenanbieter) | je 20 |
| Verlinkt von eigener Website · Zeigte auf eigene IP ohne Namensbezug (nicht bei Cloud-IPs) | 20 |
| Namensähnlichkeit | 15 |

Ab 70 gilt eine Domain als „wahrscheinlich zugehörig“, ab 40 als „möglich“. Kandidaten liegen bewusst
**außerhalb des Scan-Umfangs** und werden nicht automatisch gescannt – eine Fehlzuordnung würde sonst fremde
Organisationen treffen. In der Übersicht legt „Scan anlegen“ einen vorbefüllten Scan an. Obergrenzen:
`RELATED_VERIFY_MAX` (geprüfte Kandidaten), `NETBLOCK_SWEEP_MAX` (IPs im Netzblock-Sweep).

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
- **Dokument-Metadaten** werden genauso behandelt: Autorennamen werden zu Pseudonymen mit Initialen,
  Benutzerkennungen (z. B. `CORP\jdoe`, `C:\Users\…`) werden nur als Pseudonym plus Format
  („vorname.nachname“, „Kürzel (4)“) gespeichert. Von den Rohmetadaten bleibt nur eine Positivliste
  (Software, Firma, Datum, interne Servernamen). Dokumente fremder Hosts werden nicht geladen.
- **theHarvester** liefert teils Personenlisten (LinkedIn/Twitter). Die werden verworfen; Personen
  kommen ausschließlich aus dem pseudonymisierenden people-Modul.
- **Zuordnung mit Konfidenz statt Stichwort-Treffer:** Ein Suchtreffer zählt nur, wenn der
  Firmenname belastbar im Arbeitgeber-Kontext steht (Profiltitel „Name – Rolle – Firma“, „Rolle bei
  Firma“, Snippet-Feld „Erfahrung:“). Firmennamen werden normalisiert (Rechtsformen, Umlaute,
  `&`/„und“, Domain-Label). Abzüge gibt es für Firmen mit ähnlichem Namen („Muster Immobilien GmbH“
  statt „Muster AG“), Hinweise auf frühere Tätigkeit („ehemals“, „bis 2019“), einen anderen aktuellen
  Arbeitgeber, reine Ausbildungs- oder Kundenbezüge und namensgleiche Profile ohne Firmenbezug.
  Jede Person bekommt eine Konfidenz (0–100) mit Gründen und Punkten. Ab `PERSON_MIN_CONFIDENCE`
  (Standard 60) gilt sie als zugeordnet, darunter als **unbestätigt** (zählt nicht in Score,
  Rollenstatistik und E-Mail-Schema), unter `PERSON_DISCARD_BELOW` (25) wird der Treffer verworfen
  und nur gezählt.
- **Zusammenführung über Quellen:** Belege aus Suchindex (LinkedIn/XING), Impressum und
  Dokument-Metadaten werden über den normalisierten Namen (ohne Titel/Zweitnamen, Umlaut-Varianten)
  zu einer pseudonymen Person zusammengeführt. Unabhängige Quellen und Firmenadressen, die zum Namen
  passen (z. B. `vorname.nachname@`), erhöhen die Konfidenz. Der Abgleich läuft über gesalzene Hashes,
  ohne Klarnamen zu speichern.
- **Evidenz je Person:** Quelle, Fundstelle (Seite bzw. Suchanfrage), Titel und Auszug, Arbeitgeber
  laut Treffer, Fundzeitpunkt, Modul und die Bewertung. Ohne `STORE_PERSON_NAMES` sind Namen in Titel
  und Auszug durch Initialen ersetzt und Profil-URLs (enthalten den Namen) werden nicht gespeichert;
  die Suchanfrage reicht, um den Fund nachzuvollziehen. Verknüpfte Firmenadressen erscheinen nur
  maskiert (`e***@firma.de`).
- Scans werden nach `RETENTION_DAYS` automatisch gelöscht. Zu jedem Scan wird der **Zweck**
  gespeichert, außerdem muss vor dem Start die **Berechtigung** bestätigt werden.

### Auswahl im Domain-Scan

Unter „Neuer Scan“ wählst du per Kategorie, was untersucht wird (Subdomains, Infrastruktur, Web,
E-Mail, Exposure, Leaks, Darkweb, Organisation & Personen …). Einzelne Module lassen sich unter
„Einzelne Module anpassen“ an- und abwählen. Im Reiter **Personen & Social** eines Scans gibt es eine
Suche über Personen (Pseudonym, Rolle, Kategorie) und die gefundenen E-Mail-Adressen samt Leak- und
Infostealer-Treffern – immer nur innerhalb des Scans deiner Domain.

### Personen-Check (Einzelperson, nur mit Einwilligung)

Für Selbstauskünfte oder nach einem Vorfall lässt sich eine einzelne Person **ohne Domain-Scan**
prüfen (Seitenleiste → „Personen-Check“). Eingabe: E-Mail-Adresse, optional Name, Benutzername und Firma.

- **Einwilligung ist Pflicht:** Checkbox „Person hat eingewilligt“ plus Einwilligungsnachweis und
  Zweck. Ohne das startet nichts.
- **Quellen:** XposedOrNot, LeakCheck, Hudson Rock (Infostealer), HIBP und Intelligence X nur mit
  Key, dazu Erwähnungen im Suchindex (SearXNG/Brave, nur Titel/Link/Snippet). Social-Media-Profile
  werden nicht abgerufen. Passwörter, Rechnernamen und IPs aus den Antworten werden verworfen.
- **Zuordnung der Fundstellen:** Dieselbe Bewertung wie im Scan. Ein Name allein ergibt nur
  „unbestätigt“ (Namensvetter möglich). Belastbar wird ein Treffer durch die Adresse, einen
  eindeutigen Benutzernamen oder den Firmenbezug (angegebene Firma bzw. Domain der Adresse, Freemail
  zählt nicht). Profile mit anderem Arbeitgeber werden abgewertet. Je Fundstelle sind Konfidenz und
  Gründe sichtbar.
- **Kein Scan, kein Export:** Ergebnisse liegen nur im Arbeitsspeicher, sind nur für den anlegenden
  Benutzer sichtbar und werden nach `PERSON_CHECK_TTL_MINUTES` (Standard 30) oder per „Verwerfen“
  gelöscht, spätestens beim Neustart. Sie erscheinen nicht in der Scan-Liste, nicht in Zeitplänen,
  Vergleichen oder Webhooks, und es gibt keinen JSON-/CSV-Export.
- **Audit-Protokoll:** Gespeichert werden nur Benutzer, Zeitpunkt, Zweck, Einwilligungsnachweis,
  welche Felder angegeben waren, Anzahl Treffer, genutzte Quellen und ein mit `PSEUDONYM_SALT`
  gesalzener Hash der Eingaben – nie E-Mail, Name oder Benutzername im Klartext. Löschung nach
  `AUDIT_RETENTION_DAYS`.
- **Nur angemeldet:** Bei `AUTH_MODE=none` ist der Check gesperrt, außer
  `PERSON_CHECK_ALLOW_NO_AUTH=true`. Höchstens `PERSON_CHECK_MAX_PER_HOUR` Checks pro Benutzer.
- Die App setzt das Log-Level von `httpx` auf WARNING, damit abgefragte Adressen nicht in
  Container-Logs landen.

**Vor dem produktiven Einsatz:** Datenschutzbeauftragten und, falls vorhanden, Betriebsrat einbinden
(§ 87 Abs. 1 Nr. 6 BetrVG), Eintrag im Verarbeitungsverzeichnis anlegen und die Rechtsgrundlage
dokumentieren (meist Art. 6 Abs. 1 lit. f DSGVO).

**Lizenzhinweis:** Shodan InternetDB ist laut Shodan nur für nicht-kommerzielle Nutzung frei. Für
den Firmeneinsatz die Lizenz klären oder das Modul deaktivieren.

## Darkweb & Tor

Die Module in `app/modules/darkweb.py` beantworten drei Fragen: Sind Geräte oder Zugangsdaten unserer
Leute in **Infostealer-Logs** aufgetaucht, die in Untergrund-Märkten gehandelt werden? Steht die
Organisation (oder ein Partner, der uns erwähnt) auf einer **Ransomware-Leak-Site**? Wird die Domain
oder der Firmenname auf **Onion-Seiten** genannt, etwa in Angeboten für Zugänge oder Daten?

Bevorzugt werden Dienste, die Foren, Märkte und Leak-Sites bereits beobachten (Hudson Rock,
ransomware.live, Ahmia, Intelligence X). Das ist ergiebiger als eigenes Crawling, und das Tool muss
sich nirgends anmelden oder mit Kriminellen interagieren.

**Direkt über Tor** (optional):

```bash
docker compose --profile tor up -d --build   # startet zusätzlich den Container osint-tor
# in .env:
TOR_PROXY=socks5h://tor:9050                 # socks5h = auch DNS läuft über Tor
TOR_SEARCH_ENGINES=Name=http://<adresse>.onion/search?q={q}   # optional, weitere Onion-Suchen
TOR_CHECK_LEAKSITES=true                     # optional, siehe unten
```

- `tor_search` fragt Onion-Suchmaschinen direkt im Tor-Netz ab. Eingebaut ist die offizielle
  Onion-Adresse von Ahmia, weitere Suchmaschinen lassen sich über `TOR_SEARCH_ENGINES` ergänzen.
  Onion-Adressen wechseln oft, und es gibt viele gefälschte Klone, deshalb die Adresse vorher selbst
  verifizieren. Abgerufen werden **nur die Ergebnisseiten** der Suchmaschinen, keine Treffer-Seiten.
- Mit `TOR_CHECK_LEAKSITES=true` prüft `ransomware_live` über Tor, ob ein gemeldeter Leak-Post
  noch erreichbar ist. Gespeichert wird nur „online/offline", der Seiteninhalt wird verworfen.
- Über Tor wird ein neutraler Browser-User-Agent gesendet, nicht der `USER_AGENT` mit Firmenkontakt.
- Der Tor-Container ist ein reiner Client (kein Relay, kein Exit, kein Port nach außen).

**Was bewusst nicht passiert:** Es werden keine Passwörter, Cookies, Dumps, Datei-Samples oder
Stealer-Logs heruntergeladen oder gespeichert, und es gibt kein Login in Foren oder Märkten und keine
Käufe. Aus den API-Antworten werden Rechnernamen, IPs und Passwortlisten verworfen, bei URLs aus
Stealer-Logs bleibt nur Schema + Host. Gespeichert werden Anzahl, Datum, Quelle, Art der Daten,
Onion-URL und Titel. In Findings erscheinen E-Mail-Adressen ohne `STORE_PERSON_NAMES` maskiert
(`m***@firma.de`). Treffer manuell nur isoliert sichten (Tor Browser in einer VM, nicht vom
Arbeitsplatz).

**Nutzungsbedingungen der Quellen** (vor dem Firmeneinsatz prüfen):

| Quelle | Bedingungen |
|---|---|
| Hudson Rock Cavalier (Free OSINT Tools) | Kostenlose API, Rate-Limit; Nutzung laut Hudson-Rock-AGB. Für Monitoring im großen Stil kommerzielles Produkt. |
| ransomware.live | API v2 frei mit Fair-Use; für kommerzielle oder intensive Nutzung PRO-API (Key). Daten stammen von den Leak-Sites selbst. |
| Ahmia | Freie Suchmaschine (Tor-Projekt-nah), filtert Missbrauchsinhalte. Keine Massenabfragen. |
| LeakCheck Public API | Frei ohne Key, Rate-Limit; liefert nur Quellenname, Datum, Feldnamen. Kommerziell: kostenpflichtige API. |
| Intelligence X | Free-Tier mit Registrierung; begrenzte Buckets und Abfragen, AGB von IntelX beachten. |
| Tor-Netz | Legal nutzbar. Abfragen bleiben bei Suchmaschinen; vor Einsatz mit Rechtsabteilung/DSB abstimmen. |

Wie bei den anderen Leak-Modulen gilt: nur die eigene Organisation bzw. mit Auftrag abfragen.
Ein Treffer bei Infostealern oder auf einer Leak-Site ist ein möglicher Sicherheitsvorfall, also
Incident-Response-Prozess anstoßen und Meldepflichten (Art. 33 DSGVO, NIS2) prüfen.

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
    remediation.py   Katalog der Finding-Arten: Empfehlung zur Behebung + Referenzen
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
        ctx.finding("medium", "Titel", "Details", category="Exposure",
                    kind="risky_services",                       # Schlüssel in core/remediation.py
                    evidence={"Quelle": "https://api.example/…",   # konkrete Belege für die Detailansicht
                              "Offene Ports": data["ports"]})
```

`kind` holt Empfehlung und Referenzen aus dem Katalog in `app/core/remediation.py` (neue Art dort
ergänzen); mit `recommendation=` und `references=[{"title", "url"}]` lässt sich das pro Finding
überschreiben bzw. ergänzen. `evidence` ist ein Dict aus Bezeichnung → Wert (Text, Zahl, Liste oder
Dict); URLs und CVE-Nummern werden in der GUI verlinkt, Onion-Adressen bewusst nicht. Personenbezug
in der Evidenz nur pseudonymisiert bzw. maskiert (`pseudonym()`, `mask_email()`), Code-Ausschnitte
oder Zugangsdaten nie.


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

## Findings-Detailansicht

Im Reiter **Findings** öffnet ein Klick auf ein Finding rechts die Detailansicht (auf schmalen
Bildschirmen als Seitenpanel): Beschreibung, Empfehlung zur Behebung, Evidenz des Moduls (z. B.
DNS-Record, Antwort-Header, Zertifikatsdaten, CVE-Liste mit NVD-Links), betroffenes Asset, Modul und
Quelle, Zeitpunkt der Erkennung, Verlauf über frühere Scans desselben Ziels, Referenzen, weitere
Findings zum selben Asset, verknüpfte Assets und die Rohdaten des Assets. „Im Graph zeigen“ springt
zum Knoten, der Graph-Knoten listet umgekehrt seine Findings. Die Liste lässt sich nach Schweregrad,
Kategorie und Modul filtern, sortieren und volltext-durchsuchen (inkl. Evidenz); ↑/↓ wechselt das
Finding, Esc schließt. Jedes Finding hat einen Link (`#<scan>/finding/<id>`), auch aus der Übersicht
und dem Änderungsvergleich heraus. Findings aus Scans vor diesem Update haben noch keine Evidenz;
dort helfen die Rohdaten des Assets.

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
| GET | `/api/scans/{id}/people/{pid}` | Eine Person mit Konfidenz, Gründen, allen Belegen und verknüpften (maskierten) Firmenadressen |
| GET | `/api/scans/{id}/findings/{fid}` | Ein Finding mit Evidenz, Empfehlung, Referenzen, Asset, verknüpften Assets und Verlauf |
| GET | `/api/scans/{id}/export.json` · `/export.csv?what=findings\|entities` | Export |
| GET | `/api/scans/{id}/diff?base=<id>` | Vergleich mit vorherigem Lauf (oder `base`) |
| GET | `/api/scans/{id}/diff/payload` | Vorschau des Webhook-Inhalts |
| GET · POST | `/api/schedules` | Zeitpläne auflisten / anlegen (wie Scan + `interval_hours`, `notify_on`, `webhook_url`, `run_now`, `name`, `enabled`) |
| GET · PATCH · DELETE | `/api/schedules/{id}` | Details inkl. Laufhistorie / ändern / löschen |
| POST | `/api/schedules/{id}/run` · `/test-webhook` | Sofort ausführen / Test-Nachricht senden |
| GET | `/api/person-checks/config` | Personen-Check verfügbar? Aufbewahrung, Quellen |
| GET · POST | `/api/person-checks` | eigene Checks dieser Sitzung / Check starten (`email`, `name`, `username`, `purpose`, `consent`, `consent_ref`) |
| GET · DELETE | `/api/person-checks/{id}` | Ergebnis (nur im Speicher) / verwerfen |
| GET | `/api/person-checks/audit` | eigenes Protokoll (nur Metadaten) |

Alle Endpunkte außer Login/Status brauchen eine Anmeldung (Session-Cookie + `X-CSRF-Token` bei
schreibenden Anfragen, oder `Authorization: Bearer osr_…`). Interaktive Doku unter `/docs`.
