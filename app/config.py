"""Zentrale Konfiguration. Werte kommen aus Umgebungsvariablen oder einer .env-Datei."""
from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv(path: Path) -> None:
    """Minimaler .env-Loader (ohne Zusatzabhängigkeit). Bestehende Umgebungsvariablen gewinnen."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv(BASE_DIR / ".env")


def _bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "ja", "on"}


class Settings:
    # Speicher
    db_path: str = os.getenv("OSINT_DB", str(BASE_DIR / "data" / "osint.db"))
    retention_days: int = int(os.getenv("RETENTION_DAYS", "30"))

    # Suche (für Personen-/Social-Exposure). SearXNG läuft per docker-compose mit.
    searxng_url: str = os.getenv("SEARXNG_URL", "").rstrip("/")
    brave_api_key: str = os.getenv("BRAVE_API_KEY", "")

    # Optionale, kostenlose Schlüssel
    github_token: str = os.getenv("GITHUB_TOKEN", "")
    urlscan_api_key: str = os.getenv("URLSCAN_API_KEY", "")
    otx_api_key: str = os.getenv("OTX_API_KEY", "")
    virustotal_api_key: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    securitytrails_api_key: str = os.getenv("SECURITYTRAILS_API_KEY", "")
    intelx_api_key: str = os.getenv("INTELX_API_KEY", "")
    intelx_api_url: str = os.getenv("INTELX_API_URL", "https://free.intelx.io")
    # Kostenpflichtig – nur falls vorhanden
    hibp_api_key: str = os.getenv("HIBP_API_KEY", "")

    # Darkweb: Tor-SOCKS-Proxy für Direktsuche (z. B. socks5h://tor:9050). Leer = kein Tor-Zugriff.
    tor_proxy: str = os.getenv("TOR_PROXY", "")
    tor_timeout: float = float(os.getenv("TOR_TIMEOUT", "60"))
    # Zusätzliche Onion-Suchmaschinen: "Name=http://<adresse>.onion/search?q={q},Name2=..."
    tor_search_engines: str = os.getenv("TOR_SEARCH_ENGINES", "")
    # Gemeldete Ransomware-Leak-Posts über Tor auf Erreichbarkeit prüfen (Inhalt wird verworfen)
    tor_check_leaksites: bool = _bool("TOR_CHECK_LEAKSITES", False)

    # Datenschutz: Klarnamen von Personen speichern? Standard: nein (Pseudonyme + Rollen).
    store_person_names: bool = _bool("STORE_PERSON_NAMES", False)
    pseudonym_salt: str = os.getenv("PSEUDONYM_SALT", "bitte-in-.env-aendern")

    # Anmeldung (GUI + API)
    # local = eigene Benutzer (Standard) · proxy = vorgeschalteter Auth-Proxy liefert den Benutzer per
    # Header · none = keine Anmeldung (nur sinnvoll bei Bind auf 127.0.0.1 oder Proxy mit eigener Auth)
    auth_mode: str = os.getenv("AUTH_MODE", "local").strip().lower()
    admin_user: str = os.getenv("OSINT_ADMIN_USER", "")
    admin_password: str = os.getenv("OSINT_ADMIN_PASSWORD", "")
    session_hours: float = float(os.getenv("SESSION_HOURS", "12"))
    session_idle_minutes: float = float(os.getenv("SESSION_IDLE_MINUTES", "120"))
    # auto = Secure-Flag, wenn die Anfrage per HTTPS kam (hinter Proxy: uvicorn --proxy-headers)
    cookie_secure: str = os.getenv("COOKIE_SECURE", "auto").strip().lower()
    login_max_failures: int = int(os.getenv("LOGIN_MAX_FAILURES", "5"))
    login_window_minutes: float = float(os.getenv("LOGIN_WINDOW_MINUTES", "15"))
    proxy_user_header: str = os.getenv("AUTH_PROXY_HEADER", "Remote-User")
    trusted_proxies: str = os.getenv("AUTH_TRUSTED_PROXIES", "127.0.0.1/32,::1/128")
    # Wiederkehrende Scans
    scheduler_enabled: bool = _bool("SCHEDULER_ENABLED", True)
    scheduler_tick_seconds: float = float(os.getenv("SCHEDULER_TICK_SECONDS", "30"))
    # Standard-Webhook für Änderungsmeldungen (pro Zeitplan überschreibbar), leer = aus
    notify_webhook_url: str = os.getenv("NOTIFY_WEBHOOK_URL", "")

    # Personen-Check (Einzelperson mit Einwilligung, Ergebnisse nur im Arbeitsspeicher)
    # Personen-Zuordnung: ab dieser Konfidenz (0–100) gilt eine Person als der Organisation zugeordnet,
    # darunter als „unbestätigt“; Treffer unter PERSON_DISCARD_BELOW werden verworfen (nur gezählt)
    person_min_confidence: int = int(os.getenv("PERSON_MIN_CONFIDENCE", "60"))
    person_discard_below: int = int(os.getenv("PERSON_DISCARD_BELOW", "25"))
    person_check_enabled: bool = _bool("PERSON_CHECK_ENABLED", True)
    person_check_ttl_minutes: float = float(os.getenv("PERSON_CHECK_TTL_MINUTES", "30"))
    person_check_max_per_hour: int = int(os.getenv("PERSON_CHECK_MAX_PER_HOUR", "20"))
    person_check_timeout: float = float(os.getenv("PERSON_CHECK_TIMEOUT", "180"))
    # Bei AUTH_MODE=none gibt es keinen angemeldeten Benutzer → Personen-Check standardmäßig gesperrt
    person_check_allow_no_auth: bool = _bool("PERSON_CHECK_ALLOW_NO_AUTH", False)
    audit_retention_days: int = int(os.getenv("AUDIT_RETENTION_DAYS", "365"))

    # Discovery: Obergrenzen, damit freie APIs und fremde Infrastruktur geschont werden
    netblock_sweep_max: int = int(os.getenv("NETBLOCK_SWEEP_MAX", "1024"))   # IPs je Scan (Modul netblock_sweep)
    related_verify_max: int = int(os.getenv("RELATED_VERIFY_MAX", "80"))     # geprüfte Domain-Kandidaten je Scan

    # Engine
    max_entities: int = int(os.getenv("MAX_ENTITIES", "5000"))
    concurrency: int = int(os.getenv("CONCURRENCY", "8"))
    http_timeout: float = float(os.getenv("HTTP_TIMEOUT", "20"))
    user_agent: str = os.getenv(
        "USER_AGENT", "OSINT-Radar/0.1 (Cyber-Defense Exposure-Analyse; +kontakt-in-.env-setzen)"
    )


settings = Settings()
