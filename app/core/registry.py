"""Lädt automatisch alle Module aus app/modules. Neue Datei anlegen = neues Modul."""
from __future__ import annotations

import importlib
import inspect
import logging
import pkgutil

from .module import Module

log = logging.getLogger("osint.registry")


def discover() -> dict[str, Module]:
    from .. import modules as pkg

    found: dict[str, Module] = {}
    for info in pkgutil.iter_modules(pkg.__path__):
        if info.name.startswith("_"):
            continue
        try:
            mod = importlib.import_module(f"{pkg.__name__}.{info.name}")
        except Exception as e:  # defektes Modul soll nicht die ganze App blockieren
            log.error("Modul %s konnte nicht geladen werden: %s", info.name, e)
            continue
        for _, obj in inspect.getmembers(mod, inspect.isclass):
            if issubclass(obj, Module) and obj is not Module and obj.name and obj.__module__ == mod.__name__:
                found[obj.name] = obj()
    return dict(sorted(found.items(), key=lambda kv: (kv[1].category, kv[1].title)))
