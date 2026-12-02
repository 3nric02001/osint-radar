"""Vergleich zweier Scans desselben Ziels: neue/verschwundene Assets, neue/behobene Findings, Score.

Personen werden nur als Anzahl verglichen (keine Namen/Pseudonyme in Diff oder Benachrichtigung).
"""
from __future__ import annotations

from .attribution import is_confirmed
from .models import SEVERITY_RANK
from .report import build_summary

# Entitätstypen, deren Werte verglichen werden. True = nur Entitäten im Scope zählen.
DIFF_TYPES: dict[str, bool] = {
    "hostname": True,
    "ip": True,
    "service": True,
    "vulnerability": False,
    "technology": False,
    "email": True,
    "breach": False,
    "repository": False,
    "social_account": False,
    "document": False,
}
LIST_LIMIT = 200


def previous_scan(store, scan: dict) -> dict | None:
    """Letzter abgeschlossener Scan desselben Ziels vor `scan`."""
    rows = store._q(
        "SELECT id FROM scans WHERE target=? AND status='done' AND created<? AND id<>? "
        "ORDER BY created DESC LIMIT 1", (scan["target"], scan["created"], scan["id"]))
    return store.get_scan(rows[0]["id"]) if rows else None


def _values(ents: list[dict], etype: str, scoped_only: bool) -> set[str]:
    return {e["value"] for e in ents if e["type"] == etype and (e["in_scope"] or not scoped_only)}


def _f(f: dict) -> dict:
    return {k: f[k] for k in ("fid", "severity", "title", "detail", "category", "module", "entity_id")}


def _sev_sort(items: list[dict]) -> list[dict]:
    return sorted(items, key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["title"]))


def compute_diff(store, scan_id: str, base_id: str | None) -> dict:
    """Diff von `base_id` (alt) nach `scan_id` (neu). Ohne Basis: Erstlauf, alles gilt als neu."""
    scan = store.get_scan(scan_id)
    base = store.get_scan(base_id) if base_id else None
    cur_ents = store.get_entities(scan_id)
    old_ents = store.get_entities(base_id) if base else []
    cur_f = {f["fid"]: f for f in store.get_findings(scan_id)}
    old_f = {f["fid"]: f for f in store.get_findings(base_id)} if base else {}
    cur_sum = build_summary(store, scan_id)
    old_sum = build_summary(store, base_id) if base else None

    assets = {}
    for etype, scoped in DIFF_TYPES.items():
        now, before = _values(cur_ents, etype, scoped), _values(old_ents, etype, scoped)
        added, removed = sorted(now - before), sorted(before - now)
        assets[etype] = {"total": len(now), "added": added[:LIST_LIMIT], "removed": removed[:LIST_LIMIT],
                         "added_count": len(added), "removed_count": len(removed)}

    new_findings = _sev_sort([_f(cur_f[k]) for k in cur_f.keys() - old_f.keys()])
    resolved = _sev_sort([_f(old_f[k]) for k in old_f.keys() - cur_f.keys()])
    sev_changed = [
        {**_f(cur_f[k]), "old_severity": old_f[k]["severity"]}
        for k in cur_f.keys() & old_f.keys() if cur_f[k]["severity"] != old_f[k]["severity"]
    ]

    persons_now = sum(1 for e in cur_ents if e["type"] == "person" and is_confirmed(e))
    persons_before = sum(1 for e in old_ents if e["type"] == "person" and is_confirmed(e))

    warnings = []
    if base:
        if set(scan["options"].get("modules", [])) != set(base["options"].get("modules", [])):
            warnings.append("Modulauswahl unterscheidet sich – Verschwundenes kann auch an fehlenden Modulen liegen.")
        if scan["options"].get("max_depth") != base["options"].get("max_depth"):
            warnings.append("Suchtiefe unterscheidet sich zwischen den Läufen.")
        if base["status"] != "done":
            warnings.append(f"Vergleichsscan ist nicht vollständig (Status: {base['status']}).")
    if scan["status"] != "done":
        warnings.append(f"Scan ist nicht vollständig (Status: {scan['status']}).")

    old_score = old_sum["score"] if old_sum else None
    diff = {
        "scan_id": scan_id,
        "base_scan_id": base["id"] if base else None,
        "target": scan["target"],
        "first_run": base is None,
        "created": scan["created"],
        "base_created": base["created"] if base else None,
        "score": cur_sum["score"],
        "base_score": old_score,
        "score_delta": (cur_sum["score"] - old_score) if old_score is not None else None,
        "severity": cur_sum["severity"],
        "base_severity": old_sum["severity"] if old_sum else None,
        "assets": assets,
        "findings": {
            "new": new_findings[:LIST_LIMIT], "resolved": resolved[:LIST_LIMIT],
            "severity_changed": sev_changed[:LIST_LIMIT],
            "new_count": len(new_findings), "resolved_count": len(resolved),
            "severity_changed_count": len(sev_changed),
        },
        "people": {"total": persons_now, "delta": (persons_now - persons_before) if base else None},
        "warnings": warnings,
    }
    diff["stats"] = diff_stats(diff)
    return diff


def diff_stats(diff: dict) -> dict:
    """Kompakte Kennzahlen (für Listen, Benachrichtigungen, Verlauf)."""
    a, f = diff["assets"], diff["findings"]
    return {
        "new_hosts": a["hostname"]["added_count"],
        "removed_hosts": a["hostname"]["removed_count"],
        "new_ips": a["ip"]["added_count"],
        "removed_ips": a["ip"]["removed_count"],
        "new_services": a["service"]["added_count"],
        "removed_services": a["service"]["removed_count"],
        "new_vulns": a["vulnerability"]["added_count"],
        "new_findings": f["new_count"],
        "resolved_findings": f["resolved_count"],
        "severity_changed": f["severity_changed_count"],
        "new_findings_high": sum(1 for x in f["new"] if x["severity"] in ("critical", "high")),
        "score": diff["score"],
        "score_delta": diff["score_delta"],
    }


def has_changes(diff: dict) -> bool:
    if diff["first_run"]:
        return False
    s = diff["stats"]
    return any(s[k] for k in ("new_findings", "resolved_findings", "severity_changed")) or any(
        v["added_count"] or v["removed_count"] for v in diff["assets"].values()) or bool(s["score_delta"])


def diff_text(diff: dict) -> str:
    """Einzeilige deutsche Zusammenfassung, z. B. für Chat-Webhooks."""
    s = diff["stats"]
    if diff["first_run"]:
        return (f"OSINT-Radar: Erstlauf für {diff['target']} – Score {s['score']}, "
                f"{diff['assets']['hostname']['total']} Hosts, {sum(diff['severity'].values())} Findings.")
    parts = []
    for key, label in (("new_hosts", "neue Hosts"), ("removed_hosts", "Hosts verschwunden"),
                       ("new_services", "neue offene Ports"), ("removed_services", "Ports geschlossen"),
                       ("new_vulns", "neue CVEs"), ("new_findings", "neue Findings"),
                       ("resolved_findings", "Findings behoben")):
        if s[key]:
            parts.append(f"{s[key]} {label}")
    if s["new_findings_high"]:
        parts.append(f"davon {s['new_findings_high']} kritisch/hoch")
    score = f"Score {diff['base_score']} → {s['score']}"
    body = ", ".join(parts) if parts else "keine Änderungen"
    return f"OSINT-Radar: {diff['target']} – {body}. {score}."
