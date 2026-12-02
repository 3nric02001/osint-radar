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

    # Engine
    max_entities: int = int(os.getenv("MAX_ENTITIES", "5000"))
    concurrency: int = int(os.getenv("CONCURRENCY", "8"))
    http_timeout: float = float(os.getenv("HTTP_TIMEOUT", "20"))
    user_agent: str = os.getenv(
        "USER_AGENT", "OSINT-Radar/0.1 (Cyber-Defense Exposure-Analyse; +kontakt-in-.env-setzen)"
    )


settings = Settings()
