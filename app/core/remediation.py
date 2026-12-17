"""Katalog der Finding-Arten: Empfehlung zur Behebung und Referenzen für die Detailansicht.

Module melden ein Finding mit `kind=…`; Empfehlung und Referenzen kommen von hier, damit gleiche Befunde
überall gleich erklärt werden. Ein Modul kann mit `recommendation=`/`references=` ergänzen oder
überschreiben (z. B. wenn die Empfehlung vom konkreten Fall abhängt).
"""
from __future__ import annotations


def _r(title: str, url: str) -> dict:
    return {"title": title, "url": url}


RFC_SPF = _r("RFC 7208 – Sender Policy Framework", "https://www.rfc-editor.org/rfc/rfc7208")
RFC_DMARC = _r("RFC 7489 – DMARC", "https://www.rfc-editor.org/rfc/rfc7489")
RFC_MTASTS = _r("RFC 8461 – SMTP MTA Strict Transport Security", "https://www.rfc-editor.org/rfc/rfc8461")
RFC_CAA = _r("RFC 8659 – DNS CAA Resource Record", "https://www.rfc-editor.org/rfc/rfc8659")
RFC_SECTXT = _r("RFC 9116 – security.txt", "https://www.rfc-editor.org/rfc/rfc9116")
BSI_MAIL = _r("BSI TR-03182 – E-Mail-Authentifizierung",
              "https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/"
              "Technische-Richtlinien/TR-nach-Thema-sortiert/tr03182/TR-03182_node.html")
OWASP_HEADERS = _r("OWASP Secure Headers Project", "https://owasp.org/www-project-secure-headers/")
OWASP_TAKEOVER = _r("OWASP WSTG – Test for Subdomain Takeover",
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
                    "02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover")
OWASP_FINGERPRINT = _r("OWASP WSTG – Fingerprint Web Server",
                       "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
                       "01-Information_Gathering/02-Fingerprint_Web_Server")
OWASP_METAFILES = _r("OWASP WSTG – Review Webpage Content for Information Leakage",
                     "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
                     "01-Information_Gathering/05-Review_Web_Page_Content_for_Information_Leakage")
OWASP_STUFFING = _r("OWASP Credential Stuffing Prevention Cheat Sheet",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html")
OWASP_TLS = _r("OWASP Transport Layer Security Cheat Sheet",
               "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html")
CISA_KEV = _r("CISA Known Exploited Vulnerabilities Catalog",
              "https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
BSI_RANSOM = _r("BSI – Ransomware: Bedrohungslage, Prävention & Reaktion",
                "https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Cyber-Sicherheitslage/"
                "Analysen-und-Prognosen/Ransomware-Angriffe/ransomware-angriffe_node.html")
DSGVO_33 = _r("Art. 33 DSGVO – Meldung an die Aufsichtsbehörde", "https://dsgvo-gesetz.de/art-33-dsgvo/")
DNSSEC = _r("DENIC – DNSSEC", "https://www.denic.de/wissen/dnssec")
HIBP = _r("Have I Been Pwned – Domain Search", "https://haveibeenpwned.com/DomainSearch")
GITHUB_SECRETS = _r("GitHub Docs – Removing sensitive data from a repository",
                    "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/"
                    "removing-sensitive-data-from-a-repository")
BSI_SOCIAL = _r("BSI – Social Engineering",
                "https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Cyber-Sicherheitslage/"
                "Methoden-der-Cyber-Kriminalitaet/Social-Engineering/social-engineering_node.html")
EXIFTOOL = _r("ExifTool – Metadaten prüfen und entfernen", "https://exiftool.org/")
DNSTWIST = _r("dnstwist – Domain-Permutationen", "https://github.com/elceef/dnstwist")


CATALOG: dict[str, dict] = {
    # ---- E-Mail-Sicherheit -------------------------------------------------
    "spf_missing": {
        "recommendation": "SPF-Record als TXT auf der Domain veröffentlichen, der alle legitimen Versandwege "
                          "(eigene Mailserver, Mail-Provider, Newsletter-/Ticket-Dienste) nennt und mit "
                          "„-all“ oder „~all“ endet. Domains ohne Mailversand: „v=spf1 -all“.",
        "references": [RFC_SPF, BSI_MAIL],
    },
    "spf_multiple": {
        "recommendation": "Die SPF-Records zu genau einem TXT-Record „v=spf1 …“ zusammenführen. Mehrere Records "
                          "führen laut RFC 7208 zu „permerror“ – SPF ist dann wirkungslos.",
        "references": [RFC_SPF],
    },
    "spf_all": {
        "recommendation": "„+all“ bzw. „all“ ohne Qualifier durch „-all“ (oder während der Umstellung „~all“) "
                          "ersetzen. Mit „+all“ darf jeder Server im Internet im Namen der Domain senden.",
        "references": [RFC_SPF, BSI_MAIL],
    },
    "spf_neutral": {
        "recommendation": "„?all“ auf „~all“ und nach Prüfung der DMARC-Reports auf „-all“ umstellen.",
        "references": [RFC_SPF],
    },
    "spf_softfail": {
        "recommendation": "Unkritisch, sofern DMARC mit p=quarantine oder p=reject aktiv ist. Andernfalls "
                          "mittelfristig auf „-all“ umstellen.",
        "references": [RFC_SPF, RFC_DMARC],
    },
    "dmarc_missing": {
        "recommendation": "DMARC-Record unter _dmarc.<domain> anlegen, zunächst mit p=none und Reporting (rua), "
                          "Reports auswerten, legitime Absender per SPF/DKIM ausrichten und dann schrittweise auf "
                          "p=quarantine und p=reject erhöhen.",
        "references": [RFC_DMARC, BSI_MAIL],
    },
    "dmarc_none": {
        "recommendation": "Aggregierte Reports (rua) auswerten, fehlende legitime Absender nachziehen und die Policy "
                          "auf p=quarantine, danach p=reject erhöhen.",
        "references": [RFC_DMARC, BSI_MAIL],
    },
    "dmarc_pct": {
        "recommendation": "pct schrittweise auf 100 erhöhen (oder den Tag entfernen), damit die Policy für alle "
                          "Nachrichten gilt.",
        "references": [RFC_DMARC],
    },
    "dmarc_no_rua": {
        "recommendation": "rua=mailto:… mit einem Postfach oder DMARC-Auswertungsdienst ergänzen, um Missbrauch "
                          "und Fehlkonfigurationen zu erkennen.",
        "references": [RFC_DMARC],
    },
    "mta_sts_missing": {
        "recommendation": "MTA-STS-Policy unter https://mta-sts.<domain>/.well-known/mta-sts.txt bereitstellen, "
                          "TXT-Record _mta-sts.<domain> setzen und TLS-RPT für Reports ergänzen.",
        "references": [RFC_MTASTS],
    },
    # ---- DNS ---------------------------------------------------------------
    "subdomain_takeover": {
        "recommendation": "Sofort prüfen, ob die Zielressource beim Anbieter noch existiert. Wird sie nicht mehr "
                          "genutzt, den CNAME entfernen; andernfalls die Ressource wieder beanspruchen. "
                          "DNS-Einträge beim Abbau von Cloud-Ressourcen immer mit entfernen.",
        "references": [OWASP_TAKEOVER],
    },
    "public_bucket": {
        "recommendation": "Inhalt sichten und den öffentlichen Lesezugriff entziehen (AWS: Block Public Access, "
                          "Azure: anonymen Blob-Zugriff am Speicherkonto deaktivieren, GCS: allUsers/"
                          "allAuthenticatedUsers entfernen). Gehört der Speicher nicht Ihrer Organisation, Befund "
                          "verwerfen. Zugriffsprotokolle auf frühere Abrufe prüfen.",
        "references": [_r("AWS – Blocking public access to Amazon S3 storage",
                          "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"),
                       _r("Microsoft – Prevent anonymous read access to blob data",
                          "https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent")],
    },
    "related_domains": {
        "recommendation": "Kandidaten mit dem Domain-Inventar abgleichen. Bestätigte Domains als eigene Scans "
                          "anlegen und ins Monitoring aufnehmen; nicht mehr benötigte Domains geordnet stilllegen.",
        "references": [],
    },
    "org_netblocks": {
        "recommendation": "Netzblöcke mit dem Netz- und Standortinventar abgleichen. Unbekannte Bereiche klären "
                          "(Altverträge, Übernahmen, Provider-Zuweisungen) und in das Exposure-Monitoring aufnehmen.",
        "references": [_r("RIPE Database – Volltextsuche", "https://apps.db.ripe.net/db-web-ui/fulltextsearch")],
    },
    "no_caa": {
        "recommendation": "CAA-Records setzen, die nur die tatsächlich genutzten Zertifizierungsstellen erlauben "
                          "(z. B. 0 issue \"letsencrypt.org\"), optional mit iodef-Kontakt.",
        "references": [RFC_CAA],
    },
    "dnssec_missing": {
        "recommendation": "DNSSEC beim DNS-Provider aktivieren und den DS-Record beim Registrar hinterlegen.",
        "references": [DNSSEC],
    },
    "domain_expiring": {
        "recommendation": "Verlängerung beim Registrar prüfen, Auto-Renew aktivieren und Ablauf-Benachrichtigungen "
                          "an ein Funktionspostfach leiten.",
        "references": [],
    },
    # ---- Web/TLS -----------------------------------------------------------
    "exposed_portal": {
        "recommendation": "Prüfen, ob das Portal aus dem Internet erreichbar sein muss. Falls ja: MFA erzwingen, "
                          "aktuellen Patchstand sicherstellen, Login-Rate-Limits setzen; sonst hinter VPN/ZTNA "
                          "verlagern.",
        "references": [CISA_KEV, OWASP_STUFFING],
    },
    "server_banner": {
        "recommendation": "Versionsangaben im Server-Header entfernen bzw. kürzen (z. B. nginx: server_tokens off; "
                          "Apache: ServerTokens Prod).",
        "references": [OWASP_FINGERPRINT],
    },
    "powered_by": {
        "recommendation": "X-Powered-By-Header im Applikationsserver bzw. Reverse Proxy unterdrücken.",
        "references": [OWASP_FINGERPRINT],
    },
    "dir_listing": {
        "recommendation": "Verzeichnislisting deaktivieren (nginx: autoindex off; Apache: Options -Indexes) und "
                          "prüfen, welche Dateien bereits öffentlich waren.",
        "references": [OWASP_METAFILES],
    },
    "missing_header": {
        "recommendation": "Fehlenden Sicherheits-Header am Webserver oder Reverse Proxy setzen. Werte vor dem "
                          "Ausrollen testen (besonders Content-Security-Policy).",
        "references": [OWASP_HEADERS],
    },
    "no_https_redirect": {
        "recommendation": "HTTP dauerhaft (301) auf HTTPS umleiten und HSTS setzen.",
        "references": [OWASP_TLS],
    },
    "no_security_txt": {
        "recommendation": "/.well-known/security.txt mit Kontakt, Ablaufdatum (Expires) und ggf. Policy-Link "
                          "veröffentlichen.",
        "references": [RFC_SECTXT],
    },
    "cert_expired": {
        "recommendation": "Zertifikat umgehend erneuern und automatische Erneuerung (z. B. ACME) einrichten. "
                          "Nicht mehr benötigte Hosts abschalten.",
        "references": [OWASP_TLS],
    },
    "cert_expiring": {
        "recommendation": "Erneuerung prüfen bzw. automatisieren und Ablauf-Monitoring einrichten.",
        "references": [OWASP_TLS],
    },
    "cert_selfsigned": {
        "recommendation": "Zertifikat einer vertrauenswürdigen CA einsetzen oder den Dienst aus dem Internet "
                          "nehmen, falls er nur intern gebraucht wird.",
        "references": [OWASP_TLS],
    },
    "cert_mismatch": {
        "recommendation": "Zertifikat mit passendem Subject Alternative Name ausstellen oder den DNS-Eintrag "
                          "entfernen, falls der Host nicht mehr genutzt wird.",
        "references": [OWASP_TLS],
    },
    "archive_sensitive": {
        "recommendation": "Prüfen, ob die Dateien noch live erreichbar sind, ggf. entfernen und enthaltene "
                          "Zugangsdaten rotieren. Entfernung aus dem Internet Archive kann beim Archiv beantragt "
                          "werden.",
        "references": [OWASP_METAFILES],
    },
    "archive_docs": {
        "recommendation": "Dokumente vor Veröffentlichung von Metadaten bereinigen (Autor, Benutzername, Pfade).",
        "references": [EXIFTOOL],
    },
    # ---- Netz/Exposure -----------------------------------------------------
    "risky_services": {
        "recommendation": "Dienste wie RDP, SMB, Datenbanken oder Admin-Schnittstellen nicht direkt ins Internet "
                          "stellen: per Firewall auf bekannte Quellnetze beschränken oder hinter VPN/ZTNA legen.",
        "references": [CISA_KEV],
    },
    "potential_cves": {
        "recommendation": "Die CVE-Zuordnung beruht auf Versionsangaben (Shodan InternetDB) und ist nicht "
                          "verifiziert. Installierte Version prüfen, Patches einspielen und CVEs aus dem "
                          "CISA-KEV-Katalog priorisieren.",
        "references": [CISA_KEV],
    },
    "eol_software": {
        "recommendation": "Auf eine unterstützte Version migrieren oder den Dienst isolieren, bis die Migration "
                          "abgeschlossen ist.",
        "references": [],
    },
    "otx_pulses": {
        "recommendation": "Pulses in AlienVault OTX sichten: handelt es sich um Phishing mit Ihrer Marke, "
                          "kompromittierte Hosts oder Fehlalarme? Bei Missbrauch Takedown veranlassen.",
        "references": [],
    },
    "typosquat_mx": {
        "recommendation": "Domain beobachten bzw. blocklisten (Mail-Gateway, Proxy), bei Missbrauch Takedown beim "
                          "Registrar/Hoster beantragen. Wichtige Varianten defensiv registrieren.",
        "references": [DNSTWIST],
    },
    "typosquat_registered": {
        "recommendation": "Liste regelmäßig prüfen; Domains mit Mailserver oder Webseite im eigenen Design "
                          "priorisieren und ggf. Takedown beantragen.",
        "references": [DNSTWIST],
    },
    # ---- Leaks/Darkweb -----------------------------------------------------
    "own_breach": {
        "recommendation": "Vorfall mit der internen Dokumentation abgleichen, Betroffene informieren, Passwort-Resets "
                          "erzwingen und Meldepflichten prüfen.",
        "references": [HIBP, DSGVO_33],
    },
    "email_breaches": {
        "recommendation": "Passwort-Wiederverwendung ausschließen, betroffene Konten auf MFA prüfen und Nutzer "
                          "sensibilisieren.",
        "references": [HIBP, OWASP_STUFFING],
    },
    "github_code_leak": {
        "recommendation": "Datei prüfen. Enthaltene Zugangsdaten sofort rotieren (Entfernen aus der Historie "
                          "reicht nicht), Repository-Inhaber kontaktieren und Secret Scanning aktivieren.",
        "references": [GITHUB_SECRETS],
    },
    "infostealer_employees": {
        "recommendation": "Betroffene Konten sperren bzw. Passwörter zurücksetzen, aktive Sessions und Tokens "
                          "widerrufen, Geräte forensisch prüfen (oft private Geräte) und MFA erzwingen.",
        "references": [OWASP_STUFFING],
    },
    "infostealer_users": {
        "recommendation": "Credential-Stuffing-Schutz, MFA-Angebot und Session-Invalidierung für Kundenkonten "
                          "prüfen; ggf. betroffene Konten zum Passwortwechsel zwingen.",
        "references": [OWASP_STUFFING],
    },
    "infostealer_email": {
        "recommendation": "Passwort des Kontos ändern, Sessions widerrufen und das betroffene Gerät prüfen bzw. "
                          "neu aufsetzen.",
        "references": [OWASP_STUFFING],
    },
    "leakcheck_email": {
        "recommendation": "Passwort-Wiederverwendung ausschließen und das Konto auf MFA prüfen.",
        "references": [HIBP],
    },
    "ransomware_listed": {
        "recommendation": "Incident-Response einleiten bzw. mit bekanntem Vorfall abgleichen, Datenumfang klären "
                          "und Meldepflichten (Art. 33 DSGVO, NIS2) prüfen. Leak-Seite nur isoliert aufrufen.",
        "references": [BSI_RANSOM, DSGVO_33],
    },
    "ransomware_third_party": {
        "recommendation": "Prüfen, ob es sich um Lieferanten, Partner oder Kunden handelt und ob Daten Ihrer "
                          "Organisation betroffen sind (Verträge, Zugänge, geteilte Konten).",
        "references": [BSI_RANSOM],
    },
    "onion_mentions": {
        "recommendation": "Treffer manuell und isoliert sichten (Tor Browser in Sandbox/VM). Auf Leak-Angebote, "
                          "Zugangs-Verkäufe und Phishing-Kits achten.",
        "references": [],
    },
    "intelx": {
        "recommendation": "Treffer im Intelligence-X-Portal sichten und relevante Leaks bzw. Pastes bewerten.",
        "references": [],
    },
    # ---- Dokumente/Personen ------------------------------------------------
    "doc_metadata": {
        "recommendation": "Dokumente vor der Veröffentlichung automatisch von Metadaten bereinigen (z. B. Export-"
                          "Einstellungen, exiftool -all=).",
        "references": [EXIFTOOL],
    },
    "doc_accounts": {
        "recommendation": "Metadaten der betroffenen Dokumente bereinigen. Benutzerkennungen verraten das "
                          "Login-Schema und erleichtern Passwort-Spraying – Lockout/MFA prüfen.",
        "references": [EXIFTOOL],
    },
    "doc_unc": {
        "recommendation": "Dokumentvorlagen und Metadaten bereinigen, damit keine internen Server- und Pfadnamen "
                          "veröffentlicht werden.",
        "references": [EXIFTOOL],
    },
    "people_exposed": {
        "recommendation": "Besonders exponierte Rollen (Geschäftsführung, Finanzen, IT, HR) gezielt zu CEO-Fraud "
                          "und Spear-Phishing schulen und Freigabeprozesse für Zahlungen absichern.",
        "references": [BSI_SOCIAL],
    },
    "social_duplicates": {
        "recommendation": "Prüfen, ob alle Konten offiziell sind. Fake-Profile bei der Plattform melden.",
        "references": [BSI_SOCIAL],
    },
    "email_pattern": {
        "recommendation": "Das Schema lässt sich kaum verbergen. Wichtiger sind Phishing-Schutz (DMARC p=reject, "
                          "Mail-Gateway), Awareness und MFA.",
        "references": [BSI_SOCIAL],
    },
}


def lookup(kind: str) -> tuple[str, list[dict]]:
    """Empfehlung und Referenzen zu einer Finding-Art (leer, wenn unbekannt)."""
    entry = CATALOG.get(kind or "")
    if not entry:
        return "", []
    return entry.get("recommendation", ""), [dict(r) for r in entry.get("references", [])]
