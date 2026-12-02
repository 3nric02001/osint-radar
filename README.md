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

> Die GUI hat **keine eigene Anmeldung**. Für den Zugriff aus dem LAN gehört sie hinter einen
> Reverse-Proxy mit Auth (z. B. Authelia, Authentik oder Basic-Auth in nginx/Traefik).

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
| Darkweb | infostealer | Hudson Rock: Mitarbeitenden-/Kundengeräte mit Infostealer-Infektion, betroffene Login-Seiten | – |
| | infostealer_email | Hudson Rock je gefundener Firmenadresse (nur Anzahl + Datum) | – |
| | leakcheck | LeakCheck Public API: Leak-Quellen und Datenarten je Adresse | – |
| | ransomware_live | Ransomware-Leak-Sites (>300 Gruppen) – eigene Listung oder Erwähnung bei Dritten | – |
| | ahmia | Ahmia-Index der Tor-Hidden-Services (über das Clearnet) | – |
| | tor_search *(Tor)* | Direktsuche über Tor: Ahmia-Onion + eigene Onion-Suchmaschinen | Tor-Proxy |
| | intelx | Intelligence X: Darknet-, Paste- und Leak-Archive (nur Metadaten) | gratis Key |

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
    module.py        Basisklasse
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

## API

| Methode | Pfad | |
|---|---|---|
| GET | `/api/modules` | verfügbare Module |
| POST | `/api/scans` | Scan starten (`target`, `org`, `purpose`, `authorized`, `modules`, `max_depth`) |
| GET | `/api/scans/{id}` | Status, Zähler, Exposure-Übersicht |
| GET | `/api/scans/{id}/findings` · `/entities` · `/graph` · `/logs` | Details |
| GET | `/api/scans/{id}/export.json` · `/export.csv?what=findings\|entities` | Export |

Interaktive Doku unter `/docs`.
