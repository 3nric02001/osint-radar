"""Wiederkehrende Scans: Zeitpläne in SQLite, Ausführung im App-Prozess, Diff + Benachrichtigung.

Ablauf pro Tick (Standard alle 30 s):
1. Aufbewahrungsfrist durchsetzen (höchstens alle paar Stunden).
2. Abgeschlossene geplante Läufe auswerten: Diff zum vorherigen Lauf, Kennzahlen speichern, ggf. Webhook.
3. Fällige Zeitpläne starten (ein Lauf pro Zeitplan gleichzeitig).

Läufe, deren Auswertung durch einen Neustart verloren ginge, werden beim nächsten Tick nachgeholt,
weil der Zustand vollständig in der Datenbank steht.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid

from .diff import compute_diff, diff_text, has_changes, previous_scan
from .launch import ScanRejected, launch_scan

log = logging.getLogger("osint.scheduler")

NOTIFY_MODES = ("never", "always", "changes", "new_findings")
FIELDS = ("name", "target", "org", "purpose", "modules", "max_depth", "interval_hours", "enabled",
          "notify_on", "webhook_url")

SCHEMA = """
CREATE TABLE IF NOT EXISTS schedules (
    id TEXT PRIMARY KEY, name TEXT, target TEXT, org TEXT, purpose TEXT, modules TEXT,
    max_depth INTEGER, interval_hours REAL, enabled INTEGER, notify_on TEXT, webhook_url TEXT,
    created REAL, authorized_at REAL, next_run REAL, last_run REAL, last_scan_id TEXT, last_error TEXT
);
CREATE TABLE IF NOT EXISTS schedule_runs (
    scan_id TEXT PRIMARY KEY, schedule_id TEXT, started REAL, processed INTEGER DEFAULT 0,
    base_scan_id TEXT, stats TEXT, notified TEXT
);
CREATE INDEX IF NOT EXISTS idx_runs_sched ON schedule_runs(schedule_id, started);
"""


class ScheduleStore:
    """Persistenz für Zeitpläne – teilt Verbindung und Lock mit dem Haupt-Store."""

    def __init__(self, store):
        self.store = store
        with store.lock:
            store.conn.executescript(SCHEMA)

    @staticmethod
    def _row(r) -> dict:
        d = dict(r)
        d["modules"] = json.loads(d["modules"] or "[]")
        d["enabled"] = bool(d["enabled"])
        return d

    def create(self, data: dict, now: float, first_run: float) -> dict:
        sid = uuid.uuid4().hex[:10]
        self.store._x(
            "INSERT INTO schedules (id, name, target, org, purpose, modules, max_depth, interval_hours, enabled,"
            " notify_on, webhook_url, created, authorized_at, next_run) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, data.get("name") or data["target"], data["target"], data.get("org", ""), data["purpose"],
             json.dumps(data.get("modules") or []), data["max_depth"], data["interval_hours"],
             int(data.get("enabled", True)), data.get("notify_on", "changes"), data.get("webhook_url", ""),
             now, now, first_run))
        return self.get(sid)

    def get(self, sid: str) -> dict | None:
        rows = self.store._q("SELECT * FROM schedules WHERE id=?", (sid,))
        return self._row(rows[0]) if rows else None

    def list(self) -> list[dict]:
        return [self._row(r) for r in self.store._q("SELECT * FROM schedules ORDER BY target, created")]

    def update(self, sid: str, **fields) -> None:
        if not fields:
            return
        if "modules" in fields:
            fields["modules"] = json.dumps(fields["modules"] or [])
        if "enabled" in fields:
            fields["enabled"] = int(bool(fields["enabled"]))
        cols = ", ".join(f"{k}=?" for k in fields)
        self.store._x(f"UPDATE schedules SET {cols} WHERE id=?", (*fields.values(), sid))

    def delete(self, sid: str) -> None:
        self.store._x("DELETE FROM schedule_runs WHERE schedule_id=?", (sid,))
        self.store._x("DELETE FROM schedules WHERE id=?", (sid,))

    def due(self, now: float) -> list[dict]:
        return [self._row(r) for r in self.store._q(
            "SELECT * FROM schedules WHERE enabled=1 AND next_run<=? ORDER BY next_run", (now,))]

    # ---- Läufe --------------------------------------------------------------
    def add_run(self, schedule_id: str, scan_id: str, now: float) -> None:
        self.store._x("INSERT INTO schedule_runs (scan_id, schedule_id, started) VALUES (?,?,?)",
                      (scan_id, schedule_id, now))

    def runs(self, schedule_id: str, limit: int = 50) -> list[dict]:
        rows = self.store._q(
            "SELECT r.*, s.status FROM schedule_runs r LEFT JOIN scans s ON s.id=r.scan_id "
            "WHERE r.schedule_id=? ORDER BY r.started DESC LIMIT ?", (schedule_id, limit))
        out = []
        for r in rows:
            d = dict(r)
            d["processed"] = bool(d["processed"])
            d["stats"] = json.loads(d["stats"]) if d["stats"] else None
            out.append(d)
        return out

    def pending_runs(self) -> list[dict]:
        return [dict(r) for r in self.store._q("SELECT * FROM schedule_runs WHERE processed=0 ORDER BY started")]

    def finish_run(self, scan_id: str, base_scan_id: str | None, stats: dict | None, notified: str) -> None:
        self.store._x("UPDATE schedule_runs SET processed=1, base_scan_id=?, stats=?, notified=? WHERE scan_id=?",
                      (base_scan_id, json.dumps(stats) if stats is not None else None, notified, scan_id))

    def previous_run_scan(self, schedule_id: str, scan: dict) -> dict | None:
        """Letzter abgeschlossener Scan dieses Zeitplans vor `scan`."""
        rows = self.store._q(
            "SELECT s.id FROM schedule_runs r JOIN scans s ON s.id=r.scan_id WHERE r.schedule_id=? "
            "AND s.status='done' AND s.created<? AND s.id<>? ORDER BY s.created DESC LIMIT 1",
            (schedule_id, scan["created"], scan["id"]))
        return self.store.get_scan(rows[0]["id"]) if rows else None

    def drop_orphan_runs(self) -> int:
        cur = self.store._x("DELETE FROM schedule_runs WHERE scan_id NOT IN (SELECT id FROM scans)")
        return cur.rowcount


class Scheduler:
    def __init__(self, store, engine, settings, http, tick_seconds: float = 30.0, clock=time.time):
        self.store = store
        self.engine = engine
        self.settings = settings
        self.http = http
        self.schedules = ScheduleStore(store)
        self.tick_seconds = tick_seconds
        self.clock = clock
        self.retention_days = int(getattr(settings, "retention_days", 30))
        self.purge_every = 6 * 3600
        self._last_purge = clock()        # Beim Start purgt bereits main.lifespan
        self._lock = asyncio.Lock()
        self._task: asyncio.Task | None = None
        self.notify_tasks: set[asyncio.Task] = set()

    # ---- Lebenszyklus -------------------------------------------------------
    def start(self) -> None:
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        for t in [self._task, *self.notify_tasks]:
            if t:
                t.cancel()
        tasks = [t for t in [self._task, *self.notify_tasks] if t]
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _loop(self) -> None:
        while True:
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("Scheduler-Tick fehlgeschlagen")
            await asyncio.sleep(self.tick_seconds)

    # ---- Kernlogik ----------------------------------------------------------
    async def tick(self) -> None:
        async with self._lock:
            now = self.clock()
            if now - self._last_purge >= self.purge_every:
                self._last_purge = now
                purged = self.store.purge_older_than(self.retention_days, now)
                if purged:
                    log.info("%d Scans älter als %d Tage gelöscht (Aufbewahrungsfrist)", purged, self.retention_days)
            self.schedules.drop_orphan_runs()
            await self._process_finished()
            busy = self._busy()
            for sched in self.schedules.due(now):
                nxt = sched["next_run"]
                step = sched["interval_hours"] * 3600
                while nxt <= now:
                    nxt += step
                self.schedules.update(sched["id"], next_run=nxt)
                if sched["id"] in busy:
                    log.info("Zeitplan %s: vorheriger Lauf läuft noch – übersprungen", sched["id"])
                    continue
                self._launch(sched, now)

    def _busy(self) -> set[str]:
        """Zeitpläne, deren Scan gerade in der Engine läuft."""
        return {r["schedule_id"] for r in self.schedules.pending_runs() if r["scan_id"] in self.engine.running}

    def run_now(self, schedule_id: str) -> dict:
        sched = self.schedules.get(schedule_id)
        if not sched:
            raise KeyError(schedule_id)
        if schedule_id in self._busy():
            raise ScanRejected("Für diesen Zeitplan läuft bereits ein Scan.")
        res = self._launch(sched, self.clock(), raise_errors=True)
        return res

    def _launch(self, sched: dict, now: float, raise_errors: bool = False) -> dict | None:
        try:
            res = launch_scan(
                self.store, self.engine, self.settings, target=sched["target"], org=sched["org"],
                purpose=sched["purpose"], modules=sched["modules"], max_depth=sched["max_depth"],
                extra_options={"schedule_id": sched["id"]})
        except ScanRejected as e:
            self.schedules.update(sched["id"], last_error=str(e))
            log.warning("Zeitplan %s konnte nicht starten: %s", sched["id"], e)
            if raise_errors:
                raise
            return None
        self.schedules.add_run(sched["id"], res["id"], now)
        self.schedules.update(sched["id"], last_run=now, last_scan_id=res["id"], last_error=None)
        self.store.add_log(res["id"], "info", "scheduler",
                           f"Geplanter Lauf „{sched['name']}“ (alle {sched['interval_hours']:g} h)")
        return res

    async def _process_finished(self) -> None:
        for run in self.schedules.pending_runs():
            if run["scan_id"] in self.engine.running:
                continue
            scan = self.store.get_scan(run["scan_id"])
            sched = self.schedules.get(run["schedule_id"])
            if not scan or not sched:
                continue
            if scan["status"] in ("queued", "running"):
                # Nicht mehr in der Engine, aber nie abgeschlossen (z. B. Absturz) → als Fehler werten
                self.store.set_status(scan["id"], "error")
                scan["status"] = "error"
            if scan["status"] != "done":
                self.schedules.finish_run(scan["id"], None, None, f"kein Vergleich (Status: {scan['status']})")
                continue
            base = self.schedules.previous_run_scan(sched["id"], scan) or previous_scan(self.store, scan)
            diff = compute_diff(self.store, scan["id"], base["id"] if base else None)
            notified = self._maybe_notify(sched, diff)
            self.schedules.finish_run(scan["id"], diff["base_scan_id"], diff["stats"], notified)

    # ---- Benachrichtigung ---------------------------------------------------
    def webhook_for(self, sched: dict) -> str:
        return (sched.get("webhook_url") or getattr(self.settings, "notify_webhook_url", "") or "").strip()

    def should_notify(self, sched: dict, diff: dict) -> bool:
        mode = sched.get("notify_on") or "changes"
        if mode == "always":
            return True
        if mode == "changes":
            return has_changes(diff)
        if mode == "new_findings":
            return not diff["first_run"] and diff["stats"]["new_findings"] > 0
        return False

    def _maybe_notify(self, sched: dict, diff: dict) -> str:
        url = self.webhook_for(sched)
        if not url:
            return "kein Webhook"
        if not self.should_notify(sched, diff):
            return "keine Benachrichtigung nötig"
        t = asyncio.create_task(self.send_webhook(url, build_payload(sched, diff), diff["scan_id"]))
        self.notify_tasks.add(t)
        t.add_done_callback(self.notify_tasks.discard)
        return "Webhook gesendet"

    async def send_webhook(self, url: str, payload: dict, scan_id: str | None = None) -> tuple[bool, str]:
        try:
            r = await self.http.request("POST", url, json=payload, retries=2)
            ok = r.status_code < 300
            msg = f"Webhook: HTTP {r.status_code}"
        except Exception as e:  # Netzwerkfehler dürfen den Scheduler nicht stören
            ok, msg = False, f"Webhook fehlgeschlagen: {type(e).__name__}"
        if scan_id:
            self.store.add_log(scan_id, "info" if ok else "warn", "scheduler", msg)
        return ok, msg


def _safe_entity(entity_id: str) -> str:
    """Personenbezogene Entitäten nicht in Benachrichtigungen übertragen."""
    etype = entity_id.split(":", 1)[0]
    return f"{etype}:…" if etype in ("person", "email_candidate", "email") else entity_id


def build_payload(sched: dict, diff: dict) -> dict:
    """Webhook-Inhalt. `text` passt für Slack/Mattermost/Rocket.Chat, `content` für Discord.

    Bewusst ohne Personen (nur Anzahl), damit Benachrichtigungen keine personenbezogenen Daten tragen.
    """
    text = diff_text(diff)
    a, f = diff["assets"], diff["findings"]
    return {
        "event": "osint_radar.scan_diff",
        "text": text,
        "content": text,
        "schedule": {"id": sched["id"], "name": sched["name"], "target": sched["target"],
                     "interval_hours": sched["interval_hours"]},
        "scan_id": diff["scan_id"],
        "base_scan_id": diff["base_scan_id"],
        "first_run": diff["first_run"],
        "stats": diff["stats"],
        "new_hosts": a["hostname"]["added"][:25],
        "removed_hosts": a["hostname"]["removed"][:25],
        "new_services": a["service"]["added"][:25],
        "new_findings": [{"severity": x["severity"], "title": x["title"], "category": x["category"],
                          "entity": _safe_entity(x["entity_id"])} for x in f["new"][:25]],
        "resolved_findings": [{"severity": x["severity"], "title": x["title"],
                               "entity": _safe_entity(x["entity_id"])} for x in f["resolved"][:25]],
        "warnings": diff["warnings"],
    }
