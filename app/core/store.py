"""SQLite-Persistenz für Scans, Entitäten, Beziehungen, Findings und Logs."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time

from .models import Entity, Finding

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY, target TEXT, org TEXT, purpose TEXT, status TEXT,
    created REAL, finished REAL, options TEXT
);
CREATE TABLE IF NOT EXISTS entities (
    scan_id TEXT, id TEXT, type TEXT, value TEXT, data TEXT, source TEXT,
    depth INTEGER, in_scope INTEGER, first_seen REAL,
    PRIMARY KEY (scan_id, id)
);
CREATE TABLE IF NOT EXISTS relations (
    scan_id TEXT, src TEXT, dst TEXT, label TEXT, source TEXT,
    PRIMARY KEY (scan_id, src, dst, label)
);
CREATE TABLE IF NOT EXISTS findings (
    scan_id TEXT, fid TEXT, severity TEXT, title TEXT, detail TEXT, module TEXT,
    entity_id TEXT, category TEXT, kind TEXT DEFAULT '', evidence TEXT DEFAULT '{}',
    recommendation TEXT DEFAULT '', refs TEXT DEFAULT '[]', created REAL,
    PRIMARY KEY (scan_id, fid)
);
CREATE TABLE IF NOT EXISTS logs (
    scan_id TEXT, seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, level TEXT, module TEXT, msg TEXT
);
-- Personen-Checks: nur Metadaten, nie Zielwerte im Klartext (target_hash = gesalzener HMAC)
CREATE TABLE IF NOT EXISTS person_check_audit (
    check_id TEXT PRIMARY KEY, ts REAL, user TEXT, purpose TEXT, consent_ref TEXT,
    consent_confirmed INTEGER, target_hash TEXT, fields TEXT, status TEXT, hits INTEGER, sources TEXT
);
CREATE INDEX IF NOT EXISTS idx_pc_audit ON person_check_audit(user, ts);
CREATE INDEX IF NOT EXISTS idx_ent_type ON entities(scan_id, type);
CREATE INDEX IF NOT EXISTS idx_logs ON logs(scan_id, seq);
"""


def _merge(old: dict, new: dict) -> dict:
    out = dict(old)
    for k, v in new.items():
        if k in out and isinstance(out[k], list) and isinstance(v, list):
            seen = {json.dumps(x, sort_keys=True) for x in out[k]}
            out[k] = out[k] + [x for x in v if json.dumps(x, sort_keys=True) not in seen]
        elif k in out and isinstance(out[k], dict) and isinstance(v, dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


class Store:
    def __init__(self, path: str):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.lock = threading.Lock()
        with self.lock:
            self.conn.executescript(SCHEMA)
            self._migrate()

    def _migrate(self) -> None:
        """Ergänzt Spalten, die ältere Datenbanken noch nicht haben (nur additive Änderungen)."""
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(findings)")}
        for name, ddl in (("kind", "TEXT DEFAULT ''"), ("evidence", "TEXT DEFAULT '{}'"),
                          ("recommendation", "TEXT DEFAULT ''"), ("refs", "TEXT DEFAULT '[]'"),
                          ("created", "REAL")):
            if name not in cols:
                self.conn.execute(f"ALTER TABLE findings ADD COLUMN {name} {ddl}")
        self.conn.commit()

    def _x(self, sql: str, args: tuple = ()):
        with self.lock:
            cur = self.conn.execute(sql, args)
            self.conn.commit()
            return cur

    def _q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self.lock:
            return self.conn.execute(sql, args).fetchall()

    # ---- Scans --------------------------------------------------------------
    def create_scan(self, scan_id: str, target: str, org: str, purpose: str, options: dict) -> None:
        self._x(
            "INSERT INTO scans VALUES (?,?,?,?,?,?,?,?)",
            (scan_id, target, org, purpose, "queued", time.time(), None, json.dumps(options)),
        )

    def set_status(self, scan_id: str, status: str) -> None:
        finished = time.time() if status in {"done", "cancelled", "error"} else None
        self._x("UPDATE scans SET status=?, finished=COALESCE(?, finished) WHERE id=?", (status, finished, scan_id))

    def get_scan(self, scan_id: str) -> dict | None:
        rows = self._q("SELECT * FROM scans WHERE id=?", (scan_id,))
        if not rows:
            return None
        d = dict(rows[0])
        d["options"] = json.loads(d["options"] or "{}")
        return d

    def list_scans(self) -> list[dict]:
        return [dict(r) for r in self._q(
            "SELECT id, target, org, status, created, finished FROM scans ORDER BY created DESC")]

    def mark_interrupted(self) -> int:
        """Scans, die beim letzten Beenden noch liefen, können nicht weiterlaufen → Status „error“."""
        ids = [r["id"] for r in self._q("SELECT id FROM scans WHERE status IN ('queued', 'running')")]
        for i in ids:
            self.add_log(i, "warn", "engine", "Scan durch Neustart der Anwendung unterbrochen")
            self.set_status(i, "error")
        return len(ids)

    def delete_scan(self, scan_id: str) -> None:
        for t in ("entities", "relations", "findings", "logs"):
            self._x(f"DELETE FROM {t} WHERE scan_id=?", (scan_id,))
        self._x("DELETE FROM scans WHERE id=?", (scan_id,))

    def purge_older_than(self, days: int, now: float | None = None) -> int:
        cutoff = (time.time() if now is None else now) - days * 86400
        ids = [r["id"] for r in self._q("SELECT id FROM scans WHERE created < ?", (cutoff,))]
        for i in ids:
            self.delete_scan(i)
        return len(ids)

    # ---- Entitäten ----------------------------------------------------------
    def upsert_entity(self, scan_id: str, e: Entity) -> bool:
        """Legt eine Entität an oder führt Daten zusammen. Gibt True zurück, wenn neu."""
        with self.lock:
            row = self.conn.execute(
                "SELECT data, depth, in_scope FROM entities WHERE scan_id=? AND id=?", (scan_id, e.id)
            ).fetchone()
            if row is None:
                self.conn.execute(
                    "INSERT INTO entities VALUES (?,?,?,?,?,?,?,?,?)",
                    (scan_id, e.id, e.type, e.value, json.dumps(e.data), e.source, e.depth,
                     int(e.in_scope), time.time()),
                )
                self.conn.commit()
                return True
            data = _merge(json.loads(row["data"] or "{}"), e.data) if e.data else json.loads(row["data"] or "{}")
            self.conn.execute(
                "UPDATE entities SET data=?, depth=MIN(depth, ?), in_scope=MAX(in_scope, ?) WHERE scan_id=? AND id=?",
                (json.dumps(data), e.depth, int(e.in_scope), scan_id, e.id),
            )
            self.conn.commit()
            return False

    def update_entity_data(self, scan_id: str, entity_id: str, data: dict) -> None:
        with self.lock:
            row = self.conn.execute(
                "SELECT data FROM entities WHERE scan_id=? AND id=?", (scan_id, entity_id)).fetchone()
            if row is None:
                return
            merged = _merge(json.loads(row["data"] or "{}"), data)
            self.conn.execute("UPDATE entities SET data=? WHERE scan_id=? AND id=?",
                              (json.dumps(merged), scan_id, entity_id))
            self.conn.commit()

    def set_entity_data(self, scan_id: str, entity_id: str, data: dict) -> None:
        """Ersetzt die Daten einer Entität (statt zusammenzuführen) – z. B. nach der Personen-Konsolidierung."""
        self._x("UPDATE entities SET data=? WHERE scan_id=? AND id=?",
                (json.dumps(data, ensure_ascii=False), scan_id, entity_id))

    def get_entities(self, scan_id: str, etype: str | None = None) -> list[dict]:
        if etype:
            rows = self._q("SELECT * FROM entities WHERE scan_id=? AND type=? ORDER BY value", (scan_id, etype))
        else:
            rows = self._q("SELECT * FROM entities WHERE scan_id=? ORDER BY type, value", (scan_id,))
        out = []
        for r in rows:
            d = dict(r)
            d["data"] = json.loads(d["data"] or "{}")
            d["in_scope"] = bool(d["in_scope"])
            out.append(d)
        return out

    def count_entities(self, scan_id: str) -> dict[str, int]:
        return {r["type"]: r["n"] for r in self._q(
            "SELECT type, COUNT(*) n FROM entities WHERE scan_id=? GROUP BY type", (scan_id,))}

    # ---- Beziehungen --------------------------------------------------------
    def add_relation(self, scan_id: str, src: str, dst: str, label: str, source: str) -> None:
        self._x("INSERT OR IGNORE INTO relations VALUES (?,?,?,?,?)", (scan_id, src, dst, label, source))

    def relabel_relation(self, scan_id: str, src: str, dst: str, label: str) -> None:
        """Setzt das Label aller Beziehungen src→dst neu (Duplikate werden zusammengefasst)."""
        with self.lock:
            rows = self.conn.execute("SELECT label, source FROM relations WHERE scan_id=? AND src=? AND dst=?",
                                     (scan_id, src, dst)).fetchall()
            if not rows:
                return
            self.conn.execute("DELETE FROM relations WHERE scan_id=? AND src=? AND dst=?", (scan_id, src, dst))
            self.conn.execute("INSERT OR IGNORE INTO relations VALUES (?,?,?,?,?)",
                              (scan_id, src, dst, label, rows[0]["source"]))
            self.conn.commit()

    def get_relations(self, scan_id: str) -> list[dict]:
        return [dict(r) for r in self._q("SELECT src, dst, label, source FROM relations WHERE scan_id=?", (scan_id,))]

    # ---- Findings -----------------------------------------------------------
    def add_finding(self, scan_id: str, f: Finding) -> None:
        """Legt ein Finding an oder aktualisiert es; der Zeitpunkt der ersten Erkennung bleibt erhalten."""
        self._x(
            "INSERT INTO findings (scan_id, fid, severity, title, detail, module, entity_id, category, "
            "kind, evidence, recommendation, refs, created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(scan_id, fid) DO UPDATE SET severity=excluded.severity, detail=excluded.detail, "
            "category=excluded.category, kind=excluded.kind, evidence=excluded.evidence, "
            "recommendation=excluded.recommendation, refs=excluded.refs",
            (scan_id, f.fid, f.severity, f.title, f.detail, f.module, f.entity_id, f.category, f.kind,
             json.dumps(f.evidence, ensure_ascii=False, default=str), f.recommendation,
             json.dumps(f.references, ensure_ascii=False), time.time()))

    @staticmethod
    def _finding_row(r: sqlite3.Row) -> dict:
        d = dict(r)
        d["evidence"] = json.loads(d.get("evidence") or "{}")
        d["references"] = json.loads(d.pop("refs", None) or "[]")
        d["kind"] = d.get("kind") or ""
        d["recommendation"] = d.get("recommendation") or ""
        return d

    def get_findings(self, scan_id: str) -> list[dict]:
        return [self._finding_row(r) for r in self._q("SELECT * FROM findings WHERE scan_id=?", (scan_id,))]

    def get_finding(self, scan_id: str, fid: str) -> dict | None:
        rows = self._q("SELECT * FROM findings WHERE scan_id=? AND fid=?", (scan_id, fid))
        return self._finding_row(rows[0]) if rows else None

    def get_entity(self, scan_id: str, entity_id: str) -> dict | None:
        rows = self._q("SELECT * FROM entities WHERE scan_id=? AND id=?", (scan_id, entity_id))
        if not rows:
            return None
        d = dict(rows[0])
        d["data"] = json.loads(d["data"] or "{}")
        d["in_scope"] = bool(d["in_scope"])
        return d

    def get_neighbors(self, scan_id: str, entity_id: str, limit: int = 50) -> list[dict]:
        """Direkt verbundene Entitäten (beide Richtungen) mit Beziehungslabel."""
        rows = self._q(
            "SELECT r.src, r.dst, r.label, e.id, e.type, e.value, e.in_scope FROM relations r "
            "JOIN entities e ON e.scan_id=r.scan_id AND e.id = CASE WHEN r.src=? THEN r.dst ELSE r.src END "
            "WHERE r.scan_id=? AND (r.src=? OR r.dst=?) LIMIT ?",
            (entity_id, scan_id, entity_id, entity_id, limit))
        return [{"id": r["id"], "type": r["type"], "value": r["value"],
                 "label": r["label"], "direction": "out" if r["src"] == entity_id else "in",
                 "in_scope": bool(r["in_scope"])} for r in rows]

    # ---- Logs ---------------------------------------------------------------
    def add_log(self, scan_id: str, level: str, module: str, msg: str) -> None:
        self._x("INSERT INTO logs (scan_id, ts, level, module, msg) VALUES (?,?,?,?,?)",
                (scan_id, time.time(), level, module, msg[:2000]))

    def get_logs(self, scan_id: str, since: int = 0, limit: int = 500) -> list[dict]:
        return [dict(r) for r in self._q(
            "SELECT seq, ts, level, module, msg FROM logs WHERE scan_id=? AND seq>? ORDER BY seq LIMIT ?",
            (scan_id, since, limit))]

    # ---- Audit Personen-Check (nur Metadaten) -------------------------------------
    def add_person_check_audit(self, *, check_id: str, user: str, purpose: str, consent_ref: str,
                               target_hash: str, fields: list[str]) -> None:
        self._x("INSERT INTO person_check_audit VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (check_id, time.time(), user, purpose, consent_ref, 1, target_hash, json.dumps(fields),
                 "running", 0, "[]"))

    def finish_person_check_audit(self, check_id: str, status: str, hits: int, sources: list[str]) -> None:
        self._x("UPDATE person_check_audit SET status=?, hits=?, sources=? WHERE check_id=?",
                (status, hits, json.dumps(sources), check_id))

    def count_person_checks(self, user: str, since: float) -> int:
        return self._q("SELECT COUNT(*) n FROM person_check_audit WHERE user=? AND ts>=?", (user, since))[0]["n"]

    def list_person_check_audit(self, user: str | None = None, limit: int = 200) -> list[dict]:
        if user is None:
            rows = self._q("SELECT * FROM person_check_audit ORDER BY ts DESC LIMIT ?", (limit,))
        else:
            rows = self._q("SELECT * FROM person_check_audit WHERE user=? ORDER BY ts DESC LIMIT ?", (user, limit))
        out = []
        for r in rows:
            d = dict(r)
            d["fields"] = json.loads(d["fields"] or "[]")
            d["sources"] = json.loads(d["sources"] or "[]")
            d["consent_confirmed"] = bool(d["consent_confirmed"])
            out.append(d)
        return out

    def purge_person_check_audit(self, days: int, now: float | None = None) -> int:
        cutoff = (time.time() if now is None else now) - days * 86400
        return self._x("DELETE FROM person_check_audit WHERE ts < ?", (cutoff,)).rowcount
