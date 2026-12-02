"""REST-Endpunkte für wiederkehrende Scans und den Vergleich zweier Scans."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from .config import settings
from .core.diff import compute_diff, previous_scan
from .core.launch import ScanRejected, choose_modules, normalize_target
from .core.scheduler import build_payload

router = APIRouter(prefix="/api")

NotifyOn = Literal["never", "always", "changes", "new_findings"]


class ScheduleRequest(BaseModel):
    target: str = Field(..., description="Root-Domain, z. B. firma.de")
    org: str = ""
    name: str = Field("", max_length=80)
    purpose: str = Field(..., min_length=5, description="Zweck/Auftrag (Dokumentation)")
    authorized: bool = Field(..., description="Bestätigung der Berechtigung")
    modules: list[str] = Field([], description="Leer = jeweils aktuelle Standardauswahl")
    max_depth: int = Field(4, ge=1, le=6)
    interval_hours: float = Field(..., ge=1, le=24 * 90)
    enabled: bool = True
    run_now: bool = Field(True, description="Ersten Lauf sofort starten")
    notify_on: NotifyOn = "changes"
    webhook_url: str = Field("", max_length=500)


class ScheduleUpdate(BaseModel):
    name: str | None = Field(None, max_length=80)
    org: str | None = None
    purpose: str | None = Field(None, min_length=5)
    modules: list[str] | None = None
    max_depth: int | None = Field(None, ge=1, le=6)
    interval_hours: float | None = Field(None, ge=1, le=24 * 90)
    enabled: bool | None = None
    notify_on: NotifyOn | None = None
    webhook_url: str | None = Field(None, max_length=500)


def _sched(request: Request):
    return request.app.state.scheduler


def _get_or_404(request: Request, sid: str) -> dict:
    s = _sched(request).schedules.get(sid)
    if not s:
        raise HTTPException(404, "Zeitplan nicht gefunden")
    return s


def _check_interval(hours: float) -> None:
    # Läufe müssen die Aufbewahrungsfrist überleben, sonst gibt es nie einen Vorgänger zum Vergleich.
    if hours > settings.retention_days * 24:
        raise HTTPException(400, f"Intervall länger als die Aufbewahrungsfrist ({settings.retention_days} Tage) "
                                 "– dann fehlt der vorherige Lauf für den Vergleich.")


def _check_webhook(url: str) -> str:
    url = url.strip()
    if url and not url.startswith(("https://", "http://")):
        raise HTTPException(400, "Webhook-URL muss mit http:// oder https:// beginnen")
    return url


def _public(s: dict) -> dict:
    """Webhook-URLs enthalten oft Tokens – nur gekürzt ausliefern."""
    out = dict(s)
    url = out.pop("webhook_url", "") or ""
    out["webhook"] = (url.split("//", 1)[-1].split("/", 1)[0] + "/…") if url else ""
    return out


@router.get("/schedules")
async def list_schedules(request: Request):
    sch = _sched(request)
    out = []
    for s in sch.schedules.list():
        runs = sch.schedules.runs(s["id"], limit=1)
        out.append({**_public(s), "last": runs[0] if runs else None})
    return out


@router.post("/schedules")
async def create_schedule(req: ScheduleRequest, request: Request):
    if not req.authorized:
        raise HTTPException(400, "Bitte Berechtigung bestätigen.")
    _check_interval(req.interval_hours)
    sch = _sched(request)
    try:
        target = normalize_target(req.target)
        modules = choose_modules(sch.engine.modules, settings, req.modules) if req.modules else []
    except ScanRejected as e:
        raise HTTPException(400, str(e))
    now = sch.clock()
    data = {**req.model_dump(), "target": target, "modules": modules, "webhook_url": _check_webhook(req.webhook_url),
            "name": req.name.strip(), "purpose": req.purpose.strip(), "org": req.org.strip()}
    first = now + req.interval_hours * 3600 if req.run_now else now
    s = sch.schedules.create(data, now, first)
    scan = None
    if req.run_now and req.enabled:
        try:
            scan = sch.run_now(s["id"])
        except ScanRejected as e:
            raise HTTPException(400, str(e))
    return {**_public(sch.schedules.get(s["id"])), "scan": scan}


@router.get("/schedules/{sid}")
async def get_schedule(sid: str, request: Request):
    s = _get_or_404(request, sid)
    return {**_public(s), "runs": _sched(request).schedules.runs(sid)}


@router.patch("/schedules/{sid}")
async def update_schedule(sid: str, upd: ScheduleUpdate, request: Request):
    s = _get_or_404(request, sid)
    sch = _sched(request)
    fields = upd.model_dump(exclude_unset=True, exclude_none=True)
    if "interval_hours" in fields:
        _check_interval(fields["interval_hours"])
        # Nächsten Lauf relativ zum letzten Lauf neu berechnen
        base = s["last_run"] or sch.clock()
        fields["next_run"] = max(base + fields["interval_hours"] * 3600, sch.clock())
    if "webhook_url" in fields:
        fields["webhook_url"] = _check_webhook(fields["webhook_url"])
    if fields.get("modules"):
        try:
            fields["modules"] = choose_modules(sch.engine.modules, settings, fields["modules"])
        except ScanRejected as e:
            raise HTTPException(400, str(e))
    if fields.get("enabled") and not s["enabled"] and s["next_run"] < sch.clock():
        fields.setdefault("next_run", sch.clock())
    sch.schedules.update(sid, **fields)
    return _public(sch.schedules.get(sid))


@router.delete("/schedules/{sid}")
async def delete_schedule(sid: str, request: Request):
    _get_or_404(request, sid)
    _sched(request).schedules.delete(sid)
    return {"deleted": True, "note": "Bereits erstellte Scans bleiben bis zum Ablauf der Aufbewahrungsfrist erhalten."}


@router.post("/schedules/{sid}/run")
async def run_schedule(sid: str, request: Request):
    _get_or_404(request, sid)
    try:
        return _sched(request).run_now(sid)
    except ScanRejected as e:
        raise HTTPException(409 if "läuft bereits" in str(e) else 400, str(e))


@router.post("/schedules/{sid}/test-webhook")
async def test_webhook(sid: str, request: Request):
    s = _get_or_404(request, sid)
    sch = _sched(request)
    url = sch.webhook_for(s)
    if not url:
        raise HTTPException(400, "Kein Webhook konfiguriert (Zeitplan oder NOTIFY_WEBHOOK_URL)")
    payload = {"event": "osint_radar.test", "text": f"OSINT-Radar: Test-Benachrichtigung für „{s['name']}“",
               "content": f"OSINT-Radar: Test-Benachrichtigung für „{s['name']}“", "schedule": {"id": s["id"]}}
    ok, msg = await sch.send_webhook(url, payload)
    return {"ok": ok, "message": msg}


@router.get("/scans/{scan_id}/diff")
async def scan_diff(scan_id: str, request: Request, base: str | None = None):
    store = request.app.state.store
    scan = store.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan nicht gefunden")
    if base:
        b = store.get_scan(base)
        if not b:
            raise HTTPException(404, "Vergleichsscan nicht gefunden")
        if b["target"] != scan["target"]:
            raise HTTPException(400, "Vergleich nur zwischen Scans desselben Ziels möglich")
    else:
        sid = scan["options"].get("schedule_id")
        sch = request.app.state.scheduler
        b = (sch.schedules.previous_run_scan(sid, scan) if sid else None) or previous_scan(store, scan)
    diff = compute_diff(store, scan_id, b["id"] if b else None)
    candidates = [{"id": r["id"], "created": r["created"], "status": r["status"]}
                  for r in store._q("SELECT id, created, status FROM scans WHERE target=? AND id<>? "
                                    "ORDER BY created DESC LIMIT 50", (scan["target"], scan_id))]
    return {**diff, "candidates": candidates}


@router.get("/scans/{scan_id}/diff/payload")
async def scan_diff_payload(scan_id: str, request: Request):
    """Vorschau dessen, was ein Webhook für diesen Scan senden würde."""
    diff = await scan_diff(scan_id, request)
    sid = request.app.state.store.get_scan(scan_id)["options"].get("schedule_id")
    s = request.app.state.scheduler.schedules.get(sid) if sid else None
    s = s or {"id": None, "name": diff["target"], "target": diff["target"], "interval_hours": None}
    return build_payload(s, diff)
