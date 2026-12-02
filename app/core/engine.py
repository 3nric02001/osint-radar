"""Orchestrator: verteilt Entitäten an passende Module, bis nichts Neues mehr gefunden wird."""
from __future__ import annotations

import asyncio
import traceback

from . import attribution, remediation
from .http import Http
from .models import SEVERITIES, Entity, Finding
from .module import Module
from .scope import in_scope, normalize
from .store import Store


class ModuleContext:
    """Wird jedem Modul übergeben. Kapselt Ausgabe (emit/finding/log) und Hilfsmittel."""

    def __init__(self, run: "ScanRun", module: Module, parent: Entity | None):
        self.run = run
        self.module = module
        self.parent = parent
        self.settings = run.settings
        self.http: Http = run.http
        self.root = run.root
        self.org = run.org
        self.scan_id = run.scan_id

    def emit(self, etype: str, value: str, data: dict | None = None, rel: str = "related",
             parent: Entity | None = None) -> Entity | None:
        return self.run.emit(etype, value, data or {}, rel, parent or self.parent, self.module.name)

    def update(self, entity: Entity, data: dict) -> None:
        self.run.store.update_entity_data(self.scan_id, entity.id, data)

    def finding(self, severity: str, title: str, detail: str = "", entity: Entity | None = None,
                category: str = "Allgemein", *, kind: str = "", evidence: dict | None = None,
                recommendation: str = "", references: list[dict] | None = None) -> None:
        """Meldet ein Finding. `kind` verweist auf den Katalog in remediation.py, aus dem Empfehlung und
        Referenzen ergänzt werden, sofern das Modul keine eigenen angibt. `evidence` sind die konkreten
        Belege (Records, Header, CVE-Listen …) – Personenbezug nur pseudonymisiert/maskiert."""
        assert severity in SEVERITIES, severity
        target = entity or self.parent
        rec, refs = remediation.lookup(kind)
        seen: set[str] = set()
        refs = [r for r in list(references or []) + refs
                if r.get("url") and not (r["url"] in seen or seen.add(r["url"]))]
        self.run.store.add_finding(self.scan_id, Finding(
            severity, title, detail, self.module.name, target.id if target else f"domain:{self.root}", category,
            kind=kind, evidence={k: v for k, v in (evidence or {}).items() if v not in (None, "", [], {})},
            recommendation=recommendation or rec, references=refs))

    def log(self, msg: str, level: str = "info") -> None:
        self.run.store.add_log(self.scan_id, level, self.module.name, msg)

    def entities(self, etype: str | None = None) -> list[dict]:
        return self.run.store.get_entities(self.scan_id, etype)

    def entity(self, etype: str, value: str) -> Entity:
        """Referenz auf eine (bestehende) Entität, z. B. die Root-Domain."""
        rows = [e for e in self.entities(etype) if e["value"] == value]
        if rows:
            r = rows[0]
            return Entity(r["type"], r["value"], r["data"], r["source"], r["depth"], r["in_scope"])
        return Entity(etype, value)


class ScanRun:
    def __init__(self, engine: "Engine", scan_id: str, root: str, org: str,
                 enabled: list[str], max_depth: int):
        self.engine = engine
        self.store: Store = engine.store
        self.http: Http = engine.http
        self.settings = engine.settings
        self.scan_id = scan_id
        self.root = root
        self.org = org
        self.max_depth = max_depth
        self.modules = [engine.modules[n] for n in enabled if n in engine.modules]
        self.queue: asyncio.Queue[Entity] = asyncio.Queue()
        self.done_pairs: set[tuple[str, str]] = set()
        self.tasks: set[asyncio.Task] = set()
        self.sem = asyncio.Semaphore(self.settings.concurrency)
        self.entity_count = 0
        self.limit_warned = False
        self.queued: set[str] = set()   # IDs, die bereits zur Expansion eingereiht wurden

    # ---- Ausgabe von Modulen ------------------------------------------------
    def emit(self, etype: str, value: str, data: dict, rel: str, parent: Entity | None, source: str):
        norm = normalize(etype, value)
        if norm is None:
            return None
        if etype == "hostname" and norm == self.root:
            etype = "domain"  # Root-Domain nicht doppelt als Hostname führen
        parent_scope = parent.in_scope if parent else True
        depth = (parent.depth + 1) if parent else 0
        scoped = in_scope(etype, norm, self.root, parent_scope)
        ent = Entity(etype, norm, data, source, depth, scoped)
        is_new = self.store.upsert_entity(self.scan_id, ent)
        if parent and parent.id != ent.id:
            self.store.add_relation(self.scan_id, parent.id, ent.id, rel, source)
        if is_new:
            self.entity_count += 1
        if self.entity_count > self.settings.max_entities:
            if not self.limit_warned:
                self.limit_warned = True
                self.store.add_log(self.scan_id, "warn", "engine",
                                   f"Entitätslimit ({self.settings.max_entities}) erreicht – keine weitere Expansion.")
        elif scoped and depth <= self.max_depth and ent.id not in self.queued:
            # Auch bereits bekannte Entitäten einreihen, wenn sie erst jetzt in den Scope rutschen
            # (z. B. IP zuerst über fremden Host, später über eigene Subdomain gefunden).
            self.queued.add(ent.id)
            self.queue.put_nowait(ent)
        return ent

    # ---- Ablauf -------------------------------------------------------------
    async def _exec(self, mod: Module, ent: Entity) -> None:
        async with self.sem:
            ctx = ModuleContext(self, mod, ent)
            try:
                await asyncio.wait_for(mod.run(ent, ctx), timeout=mod.timeout)
            except asyncio.TimeoutError:
                ctx.log(f"Timeout bei {ent.value}", "warn")
            except asyncio.CancelledError:
                raise
            except Exception as e:
                ctx.log(f"Fehler bei {ent.value}: {type(e).__name__}: {e}", "error")
                self.engine.debug(traceback.format_exc())

    async def run(self) -> None:
        self.store.set_status(self.scan_id, "running")
        self.store.add_log(self.scan_id, "info", "engine",
                           f"Scan gestartet: {self.root} · Module: {', '.join(m.name for m in self.modules)}")
        try:
            self.emit("domain", self.root, {"root": True}, "seed", None, "eingabe")
            if self.org:
                root_ent = Entity("domain", self.root)
                self.emit("organization", self.org, {"name": self.org}, "betreibt", root_ent, "eingabe")
            while not self.queue.empty() or self.tasks:
                while not self.queue.empty():
                    ent = self.queue.get_nowait()
                    for mod in self.modules:
                        if ent.type not in mod.consumes:
                            continue
                        key = (mod.name, ent.id)
                        if key in self.done_pairs:
                            continue
                        self.done_pairs.add(key)
                        t = asyncio.create_task(self._exec(mod, ent))
                        self.tasks.add(t)
                        t.add_done_callback(self.tasks.discard)
                if self.tasks:
                    await asyncio.wait(set(self.tasks), return_when=asyncio.FIRST_COMPLETED)
            # Personen-Zuordnung: Belege aller Quellen zusammenführen, bevor Korrelationsmodule (z. B.
            # E-Mail-Schema) auf den Status zugreifen
            if self.store.count_entities(self.scan_id).get("person"):
                actx = ModuleContext(self, attribution.MODULE, None)
                try:
                    attribution.consolidate(actx)
                    attribution.exposure_finding(actx)
                except Exception as e:
                    actx.log(f"Fehler bei der Personen-Zuordnung: {type(e).__name__}: {e}", "error")
                    self.engine.debug(traceback.format_exc())
            # Korrelationsphase
            for mod in self.modules:
                ctx = ModuleContext(self, mod, None)
                try:
                    await asyncio.wait_for(mod.finalize(ctx), timeout=mod.timeout)
                except Exception as e:
                    ctx.log(f"Fehler in Abschlussphase: {e}", "error")
            self.store.add_log(self.scan_id, "info", "engine",
                               f"Scan abgeschlossen · {self.entity_count} Entitäten")
            self.store.set_status(self.scan_id, "done")
        except asyncio.CancelledError:
            for t in list(self.tasks):
                t.cancel()
            self.store.add_log(self.scan_id, "warn", "engine", "Scan abgebrochen")
            self.store.set_status(self.scan_id, "cancelled")
            raise
        except Exception as e:
            for t in list(self.tasks):
                t.cancel()
            self.store.add_log(self.scan_id, "error", "engine", f"Scan fehlgeschlagen: {type(e).__name__}: {e}")
            self.store.set_status(self.scan_id, "error")
            self.engine.debug(traceback.format_exc())


class Engine:
    def __init__(self, store: Store, http: Http, settings, modules: dict[str, Module]):
        self.store = store
        self.http = http
        self.settings = settings
        self.modules = modules
        self.running: dict[str, asyncio.Task] = {}

    def debug(self, text: str) -> None:
        import logging
        logging.getLogger("osint.engine").debug(text)

    def start(self, scan_id: str, root: str, org: str, enabled: list[str], max_depth: int) -> None:
        run = ScanRun(self, scan_id, root, org, enabled, max_depth)
        task = asyncio.create_task(run.run())
        self.running[scan_id] = task
        task.add_done_callback(lambda _t: self.running.pop(scan_id, None))

    def cancel(self, scan_id: str) -> bool:
        task = self.running.get(scan_id)
        if task:
            task.cancel()
            return True
        return False
