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
    # Kostenpflichtig – nur falls vorhanden
    hibp_api_key: str = os.getenv("HIBP_API_KEY", "")

    # Datenschutz: Klarnamen von Personen speichern? Standard: nein (Pseudonyme + Rollen).
    store_person_names: bool = _bool("STORE_PERSON_NAMES", False)
    pseudonym_salt: str = os.getenv("PSEUDONYM_SALT", "bitte-in-.env-aendern")

    # Wiederkehrende Scans
    scheduler_enabled: bool = _bool("SCHEDULER_ENABLED", True)
    scheduler_tick_seconds: float = float(os.getenv("SCHEDULER_TICK_SECONDS", "30"))
    # Standard-Webhook für Änderungsmeldungen (pro Zeitplan überschreibbar), leer = aus
    notify_webhook_url: str = os.getenv("NOTIFY_WEBHOOK_URL", "")

    # Engine
    max_entities: int = int(os.getenv("MAX_ENTITIES", "5000"))
    concurrency: int = int(os.getenv("CONCURRENCY", "8"))
    http_timeout: float = float(os.getenv("HTTP_TIMEOUT", "20"))
    user_agent: str = os.getenv(
        "USER_AGENT", "OSINT-Radar/0.1 (Cyber-Defense Exposure-Analyse; +kontakt-in-.env-setzen)"
    )


settings = Settings()
