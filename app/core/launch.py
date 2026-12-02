"""Gemeinsamer Startpfad für manuelle und geplante Scans (Validierung + Anlage + Start)."""
from __future__ import annotations

import uuid

from .scope import normalize


class ScanRejected(ValueError):
    """Eingaben ungültig – Text ist für die Anzeige gedacht."""


def normalize_target(raw: str) -> str:
    target = normalize("domain", raw.strip().replace("https://", "").replace("http://", "").split("/")[0])
    if not target:
        raise ScanRejected("Ungültige Domain")
    return target


def choose_modules(modules: dict, settings, requested: list[str] | None) -> list[str]:
    """Gewünschte Module (leer = Standardauswahl), gefiltert auf aktuell verfügbare."""
    available = {n for n, m in modules.items() if m.availability(settings)[0]}
    wanted = requested or [n for n, m in modules.items() if m.default_enabled]
    chosen = [m for m in wanted if m in available]
    if not chosen:
        raise ScanRejected("Keine verfügbaren Module ausgewählt")
    return chosen


def launch_scan(store, engine, settings, *, target: str, org: str, purpose: str,
                modules: list[str] | None, max_depth: int, extra_options: dict | None = None) -> dict:
    target = normalize_target(target)
    chosen = choose_modules(engine.modules, settings, modules)
    scan_id = uuid.uuid4().hex[:12]
    options = {"modules": chosen, "max_depth": max_depth, **(extra_options or {})}
    store.create_scan(scan_id, target, org.strip(), purpose.strip(), options)
    engine.start(scan_id, target, org.strip(), chosen, max_depth)
    return {"id": scan_id, "target": target, "modules": chosen}
