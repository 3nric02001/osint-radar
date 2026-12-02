"""REST-Endpunkte für den Personen-Check (Einzelperson, nur mit Einwilligung).

Absichtlich ohne Export-Endpunkte: Ergebnisse gibt es nur als JSON für die laufende Ansicht des
anlegenden Benutzers, solange der Check im Speicher liegt (PERSON_CHECK_TTL_MINUTES).
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from .config import settings
from .core.person_check import CheckRejected

router = APIRouter(prefix="/api/person-checks", tags=["person-check"])


class PersonCheckRequest(BaseModel):
    email: str = Field(..., max_length=320, description="E-Mail-Adresse der Person")
    name: str = Field("", max_length=80, description="Optional: Vor- und Nachname")
    username: str = Field("", max_length=40, description="Optional: Benutzername/Handle")
    org: str = Field("", max_length=120, description="Optional: Firma (für die Zuordnung von Fundstellen)")
    purpose: str = Field(..., min_length=5, max_length=300, description="Zweck")
    consent: bool = Field(..., description="Person hat eingewilligt")
    consent_ref: str = Field(..., min_length=5, max_length=300, description="Einwilligungsnachweis")


def _owner(request: Request) -> str:
    if not settings.person_check_enabled:
        raise HTTPException(403, "Personen-Check ist deaktiviert (PERSON_CHECK_ENABLED=false)")
    p = request.state.principal
    if p is None:
        raise HTTPException(401, "Anmeldung erforderlich")
    if p.via == "none" and not settings.person_check_allow_no_auth:
        raise HTTPException(403, "Personen-Check nur für angemeldete Benutzer (AUTH_MODE=local oder proxy). "
                                 "Ausnahme nur mit PERSON_CHECK_ALLOW_NO_AUTH=true.")
    return p.username


def _runner(request: Request):
    return request.app.state.person_checks


@router.get("/config")
async def config(request: Request):
    """Für die GUI: ist der Check nutzbar, und wie lange bleiben Ergebnisse erhalten?"""
    try:
        _owner(request)
        ok, reason = True, ""
    except HTTPException as e:
        ok, reason = False, e.detail
    s = settings
    return {"available": ok, "reason": reason, "ttl_minutes": s.person_check_ttl_minutes,
            "max_per_hour": s.person_check_max_per_hour,
            "search": bool(s.searxng_url or s.brave_api_key), "hibp": bool(s.hibp_api_key),
            "intelx": bool(s.intelx_api_key)}


@router.post("")
async def create(body: PersonCheckRequest, request: Request):
    owner = _owner(request)
    try:
        c = _runner(request).start(owner=owner, email=body.email, name=body.name, username=body.username,
                                   org=body.org, purpose=body.purpose, consent=body.consent, consent_ref=body.consent_ref)
    except CheckRejected as e:
        raise HTTPException(400, str(e)) from None
    return c.public(full=False)


@router.get("")
async def list_checks(request: Request):
    return [c.public(full=False) for c in _runner(request).list(_owner(request))]


@router.get("/audit")
async def audit(request: Request):
    """Protokoll der eigenen Checks – nur Metadaten, keine Zielwerte."""
    return request.app.state.store.list_person_check_audit(_owner(request))


@router.get("/{cid}")
async def get_check(cid: str, request: Request):
    c = _runner(request).get(cid, _owner(request))
    if not c:
        raise HTTPException(404, "Check nicht gefunden oder bereits verworfen")
    return c.public()


@router.delete("/{cid}")
async def discard(cid: str, request: Request):
    runner = _runner(request)
    if not runner.get(cid, _owner(request)):
        raise HTTPException(404, "Check nicht gefunden oder bereits verworfen")
    runner.discard(cid)
    return {"discarded": True}
