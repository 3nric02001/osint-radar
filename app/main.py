"""OSINT-Radar – Web-API und GUI.

Start:  uvicorn app.main:app --host 0.0.0.0 --port 8000
"""
from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
from datetime import datetime
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .config import settings
from .core.engine import Engine
from .core.http import Http
from .core.launch import ScanRejected, launch_scan
from .core.models import ENTITY_TYPES
from .core import attribution
from .core.person_check import PersonCheckRunner, mask_email
from .core.registry import discover
from .core.report import build_summary
from .core.scheduler import Scheduler
from .core.store import Store
from . import web_auth
from .person_check_api import router as person_check_router
from .schedules_api import router as schedules_router

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
# httpx loggt jede URL auf INFO – darin stünden E-Mail-Adressen aus Leak-Abfragen im Klartext.
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("osint")
STATIC = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.store = Store(settings.db_path)
    web_auth.setup(app, STATIC)
    stale = app.state.store.mark_interrupted()
    if stale:
        log.info("%d beim letzten Beenden unterbrochene Scans als Fehler markiert", stale)
    purged = app.state.store.purge_older_than(settings.retention_days)
    if purged:
        log.info("%d Scans älter als %d Tage gelöscht (Aufbewahrungsfrist)", purged, settings.retention_days)
    app.state.http = Http(settings.user_agent, settings.http_timeout)
    purged_audit = app.state.store.purge_person_check_audit(settings.audit_retention_days)
    if purged_audit:
        log.info("%d Audit-Einträge (Personen-Check) älter als %d Tage gelöscht", purged_audit,
                 settings.audit_retention_days)
    app.state.modules = discover()
    app.state.engine = Engine(app.state.store, app.state.http, settings, app.state.modules)
    log.info("%d Module geladen: %s", len(app.state.modules), ", ".join(app.state.modules))
    app.state.scheduler = Scheduler(app.state.store, app.state.engine, settings, app.state.http,
                                    tick_seconds=settings.scheduler_tick_seconds)
    if settings.scheduler_enabled:
        app.state.scheduler.start()
    app.state.person_checks = PersonCheckRunner(app.state.store, app.state.http, settings)
    yield
    app.state.person_checks.shutdown()
    await app.state.scheduler.stop()
    for t in list(app.state.engine.running.values()):
        t.cancel()
    await app.state.http.close()
    web_auth.teardown(app)


app = FastAPI(title="OSINT-Radar", version="0.1.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")
app.middleware("http")(web_auth.auth_middleware)
app.include_router(web_auth.router)
app.add_api_route("/login", web_auth.login_page, methods=["GET"], include_in_schema=False)
app.include_router(schedules_router)
app.include_router(person_check_router)


class ScanRequest(BaseModel):
    target: str = Field(..., description="Root-Domain, z. B. firma.de")
    org: str = Field("", description="Firmenname für Personen-/Social-Suche")
    purpose: str = Field(..., min_length=5, description="Zweck/Auftrag (Dokumentation)")
    authorized: bool = Field(..., description="Bestätigung der Berechtigung")
    modules: list[str] = []
    max_depth: int = Field(4, ge=1, le=6)


def _store() -> Store:
    return app.state.store


def _scan_or_404(scan_id: str) -> dict:
    scan = _store().get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan nicht gefunden")
    return scan


@app.get("/")
async def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/meta")
async def meta():
    return {
        "entity_types": ENTITY_TYPES,
        "store_person_names": settings.store_person_names,
        "retention_days": settings.retention_days,
        "search_backend": "Brave" if settings.brave_api_key else ("SearXNG" if settings.searxng_url else None),
    }


@app.get("/api/modules")
async def modules():
    return [m.info(settings) for m in app.state.modules.values()]


@app.post("/api/scans")
async def create_scan(req: ScanRequest):
    if not req.authorized:
        raise HTTPException(400, "Bitte Berechtigung bestätigen.")
    try:
        return launch_scan(_store(), app.state.engine, settings, target=req.target, org=req.org,
                           purpose=req.purpose, modules=req.modules, max_depth=req.max_depth)
    except ScanRejected as e:
        raise HTTPException(400, str(e))


@app.get("/api/scans")
async def list_scans():
    return _store().list_scans()


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str):
    scan = _scan_or_404(scan_id)
    scan["counts"] = _store().count_entities(scan_id)
    scan["summary"] = build_summary(_store(), scan_id)
    return scan


@app.post("/api/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: str):
    _scan_or_404(scan_id)
    return {"cancelled": app.state.engine.cancel(scan_id)}


@app.delete("/api/scans/{scan_id}")
async def delete_scan(scan_id: str):
    _scan_or_404(scan_id)
    task = app.state.engine.running.get(scan_id)
    if task:
        task.cancel()
        # Abbruch abwarten, sonst schreibt der Scan danach noch Logs/Status zur gelöschten ID
        await asyncio.wait({task}, timeout=10)
    _store().delete_scan(scan_id)
    return {"deleted": True}


@app.get("/api/scans/{scan_id}/entities")
async def entities(scan_id: str, type: str | None = None):
    _scan_or_404(scan_id)
    return _store().get_entities(scan_id, type)


@app.get("/api/scans/{scan_id}/findings")
async def findings(scan_id: str):
    _scan_or_404(scan_id)
    return _store().get_findings(scan_id)


@app.get("/api/scans/{scan_id}/findings/{fid}")
async def finding_detail(scan_id: str, fid: str):
    """Ein Finding mit Kontext für die Detailansicht: betroffenes Asset (inkl. Rohdaten), direkt
    verknüpfte Assets, weitere Findings zum selben Asset, Modulbeschreibung und Verlauf über frühere
    Scans desselben Ziels."""
    scan = _scan_or_404(scan_id)
    store = _store()
    f = store.get_finding(scan_id, fid)
    if not f:
        raise HTTPException(404, "Finding nicht gefunden")
    mod = app.state.modules.get(f["module"]) or (attribution.MODULE if f["module"] == attribution.MODULE.name
                                                  else None)
    history = [dict(r) for r in store._q(
        "SELECT s.id, s.created, s.status, f.severity FROM scans s "
        "LEFT JOIN findings f ON f.scan_id=s.id AND f.fid=? "
        "WHERE s.target=? AND s.status='done' AND s.id<>? AND s.created<? ORDER BY s.created DESC LIMIT 10",
        (fid, scan["target"], scan_id, scan["created"]))]
    return {
        **f,
        "entity": store.get_entity(scan_id, f["entity_id"]),
        "related": store.get_neighbors(scan_id, f["entity_id"]),
        "same_entity": [{k: o[k] for k in ("fid", "severity", "title", "category", "module")}
                        for o in store.get_findings(scan_id)
                        if o["entity_id"] == f["entity_id"] and o["fid"] != fid],
        "module_info": {"name": f["module"], "title": mod.title if mod else f["module"],
                        "description": mod.description if mod else "", "notes": mod.notes if mod else "",
                        "active": mod.active if mod else False},
        "history": [{"scan_id": h["id"], "created": h["created"], "present": h["severity"] is not None,
                     "severity": h["severity"]} for h in history],
    }


@app.get("/api/scans/{scan_id}/people/{value:path}")
async def person_detail(scan_id: str, value: str):
    """Eine Person mit allen Belegen (Quelle, URL bzw. Suchanfrage, Auszug, Zeitpunkt, Modul, Gründe),
    Gesamtkonfidenz und verknüpften Firmenadressen. Adressen ohne STORE_PERSON_NAMES nur maskiert, damit
    das Pseudonym nicht über die Adresse aufgelöst wird."""
    _scan_or_404(scan_id)
    store = _store()
    ent = store.get_entity(scan_id, f"person:{value}")
    if not ent:
        raise HTTPException(404, "Person nicht gefunden")
    ent["data"].pop("match_keys", None)
    neighbors = store.get_neighbors(scan_id, ent["id"])
    emails = []
    for n in neighbors:
        if n["type"] != "email":
            continue
        e = store.get_entity(scan_id, n["id"]) or {"data": {}}
        leaks = sorted(set(e["data"].get("breaches", []) + e["data"].get("leak_sources", [])))
        emails.append({"address": n["value"] if settings.store_person_names else mask_email(n["value"]),
                       "leaks": leaks, "infostealer": (e["data"].get("infostealer") or {}).get("hits", 0)})
    hi, lo = attribution.thresholds(settings)
    return {"entity": ent, "emails": emails,
            "related": [n for n in neighbors if n["type"] != "email"],
            "thresholds": {"confirm": hi, "discard": lo}, "names_stored": settings.store_person_names}


@app.get("/api/scans/{scan_id}/logs")
async def logs(scan_id: str, since: int = 0):
    _scan_or_404(scan_id)
    return _store().get_logs(scan_id, since)


@app.get("/api/scans/{scan_id}/graph")
async def graph(scan_id: str, limit: int = 1500, include_out_of_scope: bool = False):
    _scan_or_404(scan_id)
    ents = _store().get_entities(scan_id)
    if not include_out_of_scope:
        ents = [e for e in ents if e["in_scope"] or e["type"] in ("asn", "netblock", "technology")]
    ents = ents[:limit]
    ids = {e["id"] for e in ents}
    edges = [r for r in _store().get_relations(scan_id) if r["src"] in ids and r["dst"] in ids]
    return {
        "nodes": [{"id": e["id"], "type": e["type"], "label": e["value"], "in_scope": e["in_scope"]} for e in ents],
        "edges": [{"source": r["src"], "target": r["dst"], "label": r["label"]} for r in edges],
    }


@app.get("/api/scans/{scan_id}/export.json")
async def export_json(scan_id: str):
    scan = _scan_or_404(scan_id)
    payload = {
        "scan": scan,
        "summary": build_summary(_store(), scan_id),
        "entities": _store().get_entities(scan_id),
        "relations": _store().get_relations(scan_id),
        "findings": _store().get_findings(scan_id),
    }
    return JSONResponse(payload, headers={
        "Content-Disposition": f'attachment; filename="osint-{scan["target"]}-{scan_id}.json"'})


@app.get("/api/scans/{scan_id}/export.csv")
async def export_csv(scan_id: str, what: str = "findings"):
    scan = _scan_or_404(scan_id)
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    if what == "entities":
        w.writerow(["typ", "wert", "im_scope", "quelle", "daten"])
        for e in _store().get_entities(scan_id):
            w.writerow([e["type"], e["value"], e["in_scope"], e["source"], json.dumps(e["data"], ensure_ascii=False)])
    else:
        w.writerow(["schweregrad", "kategorie", "titel", "details", "modul", "entitaet", "empfehlung",
                    "evidenz", "referenzen", "erkannt"])
        for f in _store().get_findings(scan_id):
            w.writerow([f["severity"], f["category"], f["title"], f["detail"], f["module"], f["entity_id"],
                        f["recommendation"], json.dumps(f["evidence"], ensure_ascii=False),
                        " ".join(r["url"] for r in f["references"]),
                        datetime.fromtimestamp(f["created"]).isoformat(timespec="seconds") if f["created"] else ""])
    buf.seek(0)
    name = f'osint-{scan["target"]}-{what}.csv'
    return StreamingResponse(iter(["﻿" + buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})
