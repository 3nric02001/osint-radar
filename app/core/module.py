"""Basisklasse für Module. Ein Modul konsumiert Entitätstypen und erzeugt neue Entitäten/Findings."""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .engine import ModuleContext
    from .models import Entity


class Module:
    name: str = ""                 # technischer Name (eindeutig)
    title: str = ""                # Anzeige in der GUI
    description: str = ""
    category: str = "Infrastruktur"
    consumes: tuple[str, ...] = ()
    # Einstellungen, von denen mind. eine gesetzt sein muss (z. B. ("github_token",))
    requires_any: tuple[str, ...] = ()
    requires_binary: str | None = None
    key_note: str = ""            # z. B. "kostenloser Token"
    default_enabled: bool = True
    active: bool = False           # True = kontaktiert Systeme des Ziels direkt
    notes: str = ""               # Hinweise (Nutzungsbedingungen, Limits)
    timeout: float = 240

    def availability(self, settings) -> tuple[bool, str]:
        import shutil
        if self.requires_any and not any(getattr(settings, k, "") for k in self.requires_any):
            return False, "Benötigt: " + " oder ".join(k.upper() for k in self.requires_any)
        if self.requires_binary and not shutil.which(self.requires_binary):
            return False, f"Programm '{self.requires_binary}' nicht im PATH"
        return True, ""

    async def run(self, entity: "Entity", ctx: "ModuleContext") -> None:  # pragma: no cover
        raise NotImplementedError

    async def finalize(self, ctx: "ModuleContext") -> None:
        """Optional: läuft einmal am Ende des Scans (z. B. Korrelation)."""
        return None

    def info(self, settings) -> dict:
        ok, reason = self.availability(settings)
        return {
            "name": self.name, "title": self.title, "description": self.description,
            "category": self.category, "consumes": list(self.consumes),
            "default_enabled": self.default_enabled and ok, "available": ok,
            "unavailable_reason": reason, "active": self.active, "notes": self.notes,
            "key_note": self.key_note,
        }
