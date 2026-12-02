/* OSINT-Radar GUI – Zeitpläne und Änderungsvergleich. Nutzt $, $$, esc, api, state, openScan aus app.js. */
const INTERVALS = { 24: "täglich", 168: "wöchentlich", 336: "alle 2 Wochen", 720: "alle 30 Tage" };
const NOTIFY_DE = { changes: "bei Änderungen", new_findings: "bei neuen Findings", always: "nach jedem Lauf", never: "nie" };
const fmtTime = (ts) => ts ? new Date(ts * 1000).toLocaleString("de-DE", { dateStyle: "short", timeStyle: "short" }) : "–";
const fmtInterval = (h) => INTERVALS[h] || (h % 24 === 0 ? `alle ${h / 24} Tage` : `alle ${h} h`);
const signed = (n) => (n > 0 ? `+${n}` : `${n}`);
const diffState = { scanId: null, base: "" };

/* ---------- Init ---------- */
(function initSchedules() {
  $("#btn-schedules").onclick = showSchedules;
  $("#recurring").onchange = (e) => $("#recurring-opts").classList.toggle("hidden", !e.target.checked);
  $("#d-base").onchange = (e) => { diffState.base = e.target.value; loadDiff(); };
  refreshScheduleCount();
})();

async function refreshScheduleCount() {
  try {
    const list = await api("/api/schedules");
    $("#cnt-schedules").textContent = list.length || "";
    return list;
  } catch { return []; }
}

/* ---------- Anlegen (aus dem Formular „Neuer Scan") ---------- */
async function createSchedule(f) {
  try {
    const res = await api("/api/schedules", { method: "POST", body: JSON.stringify({
      target: f.get("target"), org: f.get("org"), purpose: f.get("purpose"),
      authorized: f.get("authorized") === "on", max_depth: Number(f.get("max_depth")),
      modules: f.getAll("mod"), interval_hours: Number(f.get("interval_hours")),
      notify_on: f.get("notify_on"), webhook_url: f.get("webhook_url") || "", run_now: true,
    }) });
    refreshScheduleCount();
    if (res.scan) openScan(res.scan.id); else showSchedules();
  } catch (err) { $("#form-error").textContent = err.message; }
}

/* ---------- Übersicht der Zeitpläne ---------- */
async function showSchedules() {
  stopPolling();
  state.scanId = null;
  location.hash = "";
  $("#view-new").classList.add("hidden");
  $("#view-scan").classList.add("hidden");
  $("#view-person").classList.add("hidden");
  $("#view-schedules").classList.remove("hidden");
  refreshList();
  await renderSchedules();
}

function runSummary(last) {
  if (!last) return '<span class="muted">noch kein Lauf</span>';
  if (!last.processed) return `<span class="status running">läuft …</span>`;
  const s = last.stats;
  if (!s) return `<span class="muted">${esc(last.notified || last.status)}</span>`;
  if (!last.base_scan_id) return `Erstlauf · Score ${s.score}`;
  const parts = [];
  if (s.new_hosts) parts.push(`<span class="bad">+${s.new_hosts} Hosts</span>`);
  if (s.removed_hosts) parts.push(`<span class="ok">−${s.removed_hosts} Hosts</span>`);
  if (s.new_services) parts.push(`<span class="bad">+${s.new_services} Ports</span>`);
  if (s.new_findings) parts.push(`<span class="bad">+${s.new_findings} Findings</span>`);
  if (s.resolved_findings) parts.push(`<span class="ok">${s.resolved_findings} behoben</span>`);
  const delta = s.score_delta ? ` <span class="${s.score_delta > 0 ? "bad" : "ok"}">(${signed(s.score_delta)})</span>` : "";
  return `${parts.join(" · ") || '<span class="muted">keine Änderungen</span>'} · Score ${s.score}${delta}`;
}

async function renderSchedules() {
  const list = await refreshScheduleCount();
  if (!list.length) {
    $("#schedule-list").innerHTML = '<div class="card empty">Noch keine Zeitpläne. Lege unter „Neuer Scan“ einen wiederkehrenden Scan an.</div>';
    return;
  }
  $("#schedule-list").innerHTML = `<table class="table card-table"><thead><tr>
      <th>Ziel</th><th>Intervall</th><th>Nächster Lauf</th><th>Letzter Lauf</th><th>Benachrichtigung</th><th></th></tr></thead><tbody>
    ${list.map((s) => `<tr data-id="${esc(s.id)}" class="${s.enabled ? "" : "oos"}">
      <td><b>${esc(s.name)}</b>${s.name !== s.target ? `<div class="muted">${esc(s.target)}</div>` : ""}
        <div class="muted">${esc(s.purpose)}</div>${s.last_error ? `<div class="bad">${esc(s.last_error)}</div>` : ""}</td>
      <td>${esc(fmtInterval(s.interval_hours))}<div class="muted">${s.modules.length ? `${s.modules.length} Module` : "Standardmodule"} · Tiefe ${s.max_depth}</div></td>
      <td>${s.enabled ? esc(fmtTime(s.next_run)) : '<span class="muted">pausiert</span>'}</td>
      <td>${s.last ? `<a data-open="${esc(s.last.scan_id)}">${esc(fmtTime(s.last.started))}</a><div>${runSummary(s.last)}</div>` : runSummary(null)}</td>
      <td>${esc(NOTIFY_DE[s.notify_on] || s.notify_on)}<div class="muted">${esc(s.webhook || "Standard-Webhook")}</div></td>
      <td class="row-actions">
        <button class="btn" data-act="run">Jetzt ausführen</button>
        <button class="btn" data-act="toggle">${s.enabled ? "Pausieren" : "Aktivieren"}</button>
        <button class="btn" data-act="history">Verlauf</button>
        <button class="btn" data-act="test" title="Test-Nachricht an den Webhook senden">Webhook testen</button>
        <button class="btn danger" data-act="delete">Löschen</button>
      </td></tr>
      <tr class="history hidden" id="hist-${esc(s.id)}"><td colspan="6"></td></tr>`).join("")}
    </tbody></table><div id="schedule-msg" class="muted"></div>`;
  $$("#schedule-list [data-open]").forEach((a) => (a.onclick = () => openScan(a.dataset.open)));
  $$("#schedule-list [data-act]").forEach((b) => (b.onclick = () => scheduleAction(b.closest("tr").dataset.id, b.dataset.act, list)));
}

async function scheduleAction(id, act, list) {
  const s = list.find((x) => x.id === id);
  const msg = (t, cls = "") => { $("#schedule-msg").className = cls || "muted"; $("#schedule-msg").textContent = t; };
  try {
    if (act === "run") { const r = await api(`/api/schedules/${id}/run`, { method: "POST" }); openScan(r.id); return; }
    if (act === "toggle") await api(`/api/schedules/${id}`, { method: "PATCH", body: JSON.stringify({ enabled: !s.enabled }) });
    if (act === "delete") {
      if (!confirm(`Zeitplan „${s.name}“ löschen? Bereits erstellte Scans bleiben bis zum Ablauf der Aufbewahrungsfrist erhalten.`)) return;
      await api(`/api/schedules/${id}`, { method: "DELETE" });
    }
    if (act === "test") { const r = await api(`/api/schedules/${id}/test-webhook`, { method: "POST" }); msg(r.message, r.ok ? "ok" : "bad"); return; }
    if (act === "history") { await toggleHistory(id); return; }
    await renderSchedules();
  } catch (err) { msg(err.message, "bad"); }
}

async function toggleHistory(id) {
  const row = $(`#hist-${CSS.escape(id)}`);
  if (!row.classList.contains("hidden")) { row.classList.add("hidden"); return; }
  const s = await api(`/api/schedules/${id}`);
  row.firstElementChild.innerHTML = s.runs.length ? `<table class="table"><thead><tr><th>Lauf</th><th>Status</th><th>Änderungen zum Vorlauf</th><th>Benachrichtigung</th></tr></thead><tbody>
    ${s.runs.map((r) => `<tr><td><a data-open="${esc(r.scan_id)}">${esc(fmtTime(r.started))}</a></td>
      <td>${esc(r.status || "gelöscht")}</td><td>${runSummary(r)}</td><td class="muted">${esc(r.notified || "–")}</td></tr>`).join("")}
    </tbody></table>` : '<div class="empty">Noch keine Läufe</div>';
  $$("[data-open]", row).forEach((a) => (a.onclick = () => openScan(a.dataset.open)));
  row.classList.remove("hidden");
}

/* ---------- Tab „Änderungen" in der Scan-Ansicht ---------- */
function diffList(items, cls, fmt = esc) {
  if (!items.length) return "";
  return `<ul class="diff-list ${cls}">${items.map((x) => `<li>${fmt(x)}</li>`).join("")}</ul>`;
}
const ASSET_DE = { hostname: "Hosts", ip: "IP-Adressen", service: "Offene Ports", vulnerability: "CVEs", technology: "Technologien",
  email: "E-Mail-Adressen", breach: "Datenlecks", repository: "Repositories", social_account: "Social-Media-Konten", document: "Dokumente" };

async function loadDiff() {
  if (!state.scanId) return;
  if (diffState.scanId !== state.scanId) Object.assign(diffState, { scanId: state.scanId, base: "" });
  const q = diffState.base ? `?base=${encodeURIComponent(diffState.base)}` : "";
  let d;
  try { d = await api(`/api/scans/${state.scanId}/diff${q}`); } catch (err) { $("#diff-view").innerHTML = `<div class="error">${esc(err.message)}</div>`; return; }
  $("#d-base").innerHTML = `<option value="">automatisch (vorheriger Lauf)</option>` + d.candidates.map((c) =>
    `<option value="${esc(c.id)}" ${c.id === diffState.base ? "selected" : ""}>${esc(fmtTime(c.created))} · ${esc(c.status)}</option>`).join("");
  $("#d-info").textContent = d.first_run ? "" : `Basis: Scan vom ${fmtTime(d.base_created)}`;
  if (d.first_run) {
    $("#diff-view").innerHTML = '<div class="card empty">Kein früherer abgeschlossener Scan dieses Ziels vorhanden. Der nächste Lauf wird mit diesem verglichen.</div>';
    return;
  }
  const s = d.stats;
  const kpis = [
    [`${d.base_score} → ${d.score}`, "Exposure-Score", s.score_delta > 0 ? "bad" : s.score_delta < 0 ? "ok" : ""],
    [signed(s.new_hosts - s.removed_hosts), `Hosts (+${s.new_hosts} / −${s.removed_hosts})`],
    [signed(s.new_services - s.removed_services), `offene Ports (+${s.new_services} / −${s.removed_services})`],
    [`+${s.new_findings}`, "neue Findings", s.new_findings_high ? "bad" : ""],
    [s.resolved_findings, "behobene Findings", s.resolved_findings ? "ok" : ""],
    [d.people.delta === null ? "–" : signed(d.people.delta), "Personen auffindbar"],
  ];
  const f = d.findings;
  const assets = Object.entries(d.assets).filter(([, a]) => a.added_count || a.removed_count);
  const more = (n, shown) => (n > shown ? `<div class="muted">… und ${n - shown} weitere</div>` : "");
  $("#diff-view").innerHTML = `
    ${d.warnings.map((w) => `<div class="note warn-note">${esc(w)}</div>`).join("")}
    <div class="kpis">${kpis.map(([v, l, cls]) => `<div class="kpi"><div class="v ${cls || ""}">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join("")}</div>
    <div class="grid2">
      <div class="card diff-new"><h3>Neue Findings (${f.new_count})</h3>${f.new.length ? f.new.map(findingHtml).join("") + more(f.new_count, f.new.length) : '<div class="empty">Keine</div>'}</div>
      <div class="card"><h3>Behobene / verschwundene Findings (${f.resolved_count})</h3>${f.resolved.length ? f.resolved.map(findingHtml).join("") + more(f.resolved_count, f.resolved.length) : '<div class="empty">Keine</div>'}
        ${f.severity_changed.length ? `<h3 style="margin-top:16px">Schweregrad geändert</h3>${diffList(f.severity_changed, "", (x) => `${esc(x.title)}: ${esc(x.old_severity)} → <b>${esc(x.severity)}</b>`)}` : ""}</div>
    </div>
    <div class="card"><h3>Assets</h3>${assets.length ? `<div class="diff-assets">${assets.map(([t, a]) => `
      <div><h4>${esc(ASSET_DE[t] || t)} <span class="muted">(${a.total})</span></h4>
        ${diffList(a.added, "add", (v) => `+ ${esc(v)}`)}${more(a.added_count, a.added.length)}
        ${diffList(a.removed, "del", (v) => `− ${esc(v)}`)}${more(a.removed_count, a.removed.length)}</div>`).join("")}</div>`
      : '<div class="empty">Keine Änderungen an Hosts, IPs, Ports oder anderen Assets</div>'}</div>`;
}
