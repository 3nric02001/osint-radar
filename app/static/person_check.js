/* OSINT-Radar GUI – Personen-Check (Einzelperson mit Einwilligung). Nutzt $, $$, esc, api, state, SEV_DE
   aus app.js. Ergebnisse liegen nur im Arbeitsspeicher des Servers; es gibt bewusst keinen Export. */
const pc = { cfg: null, id: null, timer: null };
const pcTime = (ts) => new Date(ts * 1000).toLocaleString("de-DE", { dateStyle: "short", timeStyle: "short" });
const PC_STATUS = { ok: "geprüft", skipped: "übersprungen", error: "Fehler" };

(function initPersonCheck() {
  $("#btn-person").onclick = showPersonCheck;
  $("#pc-form").onsubmit = startPersonCheck;
  refreshPersonCount();
})();

async function refreshPersonCount() {
  try { $("#cnt-person").textContent = (await api("/api/person-checks")).length || ""; } catch { /* nicht verfügbar */ }
}

function stopPersonPolling() { if (pc.timer) clearInterval(pc.timer); pc.timer = null; }

async function showPersonCheck() {
  stopPolling();
  state.scanId = null;
  location.hash = "";
  ["#view-new", "#view-scan", "#view-schedules"].forEach((s) => $(s).classList.add("hidden"));
  $("#view-person").classList.remove("hidden");
  refreshList();
  pc.cfg = await api("/api/person-checks/config");
  const c = pc.cfg;
  $("#pc-rules").innerHTML = c.available
    ? `Nur mit Einwilligung der betroffenen Person. Ergebnisse werden <b>nicht als Scan gespeichert</b>, sind nur für dich sichtbar, nicht exportierbar und werden nach ${esc(Math.round(c.ttl_minutes))} Minuten automatisch verworfen. Ins Protokoll kommen nur Zweck, Einwilligungsnachweis, Zeitpunkt und ein Hash der Eingaben. Höchstens ${esc(c.max_per_hour)} Checks pro Stunde.`
    : `<span class="bad">Nicht verfügbar:</span> ${esc(c.reason)}`;
  $("#pc-form").classList.toggle("hidden", !c.available);
  $("#pc-sources").textContent = "Quellen: XposedOrNot, LeakCheck, Hudson Rock (Infostealer)"
    + (c.hibp ? ", HIBP" : "") + (c.intelx ? ", Intelligence X" : "")
    + (c.search ? ", Erwähnungen im Suchindex (nur Titel/Link, kein Abruf von Social-Media-Profilen)" : " · Suchindex nicht konfiguriert");
  if (c.available) { await renderPersonList(); await renderPersonAudit(); }
}

async function startPersonCheck(e) {
  e.preventDefault();
  const f = new FormData(e.target);
  $("#pc-error").textContent = "";
  try {
    const res = await api("/api/person-checks", { method: "POST", body: JSON.stringify({
      email: f.get("email"), name: f.get("name") || "", username: f.get("username") || "", org: f.get("org") || "",
      purpose: f.get("purpose"), consent_ref: f.get("consent_ref"), consent: f.get("consent") === "on",
    }) });
    e.target.reset();
    openPersonCheck(res.id);
    renderPersonAudit();
  } catch (err) { $("#pc-error").textContent = err.message; }
}

async function openPersonCheck(id) {
  stopPersonPolling();
  pc.id = id;
  await pollPersonCheck();
  pc.timer = setInterval(pollPersonCheck, 2000);
}

async function pollPersonCheck() {
  if (!pc.id || $("#view-person").classList.contains("hidden")) { stopPersonPolling(); return; }
  let c;
  try { c = await api(`/api/person-checks/${pc.id}`); } catch {
    stopPersonPolling(); pc.id = null; $("#pc-result").classList.add("hidden"); renderPersonList(); return;
  }
  renderPersonResult(c);
  if (c.status !== "running") { stopPersonPolling(); renderPersonList(); renderPersonAudit(); }
}

function renderPersonResult(c) {
  const el = $("#pc-result");
  el.classList.remove("hidden");
  const who = [c.email, c.name, c.username && `@${c.username}`, c.org].filter(Boolean).map(esc).join(" · ");
  const findings = [...c.findings].sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity));
  el.innerHTML = `<div class="card">
    <div class="scan-head"><div><h3 style="margin:0">Ergebnis: <span class="val" style="font-family:var(--mono)">${who}</span></h3>
      <div class="muted">Zweck: ${esc(c.purpose)} · verworfen ab ${esc(pcTime(c.expires))}</div></div>
      <div class="actions"><span class="status ${c.status === "running" ? "running" : c.status === "error" ? "error" : "done"}">${c.status === "running" ? "läuft …" : c.status === "error" ? "Fehler" : "abgeschlossen"}</span>
        <button class="btn danger" id="pc-discard">Jetzt verwerfen</button></div></div>
    <div class="kv" style="margin-bottom:12px">${c.sources.map((s) => `<span class="k">${esc(s.source)}</span>
      <span class="v ${s.status === "error" ? "bad" : s.status === "skipped" ? "muted" : ""}">${esc(PC_STATUS[s.status] || s.status)}${s.note ? ` · ${esc(s.note)}` : ""}</span>`).join("")}</div>
    ${findings.length ? findings.map((f) => `<div class="finding"><span class="sev ${esc(f.severity)}">${esc(SEV_DE[f.severity])}</span><div>
      <div class="t">${esc(f.title)}</div><div class="d">${esc(f.detail)}</div><div class="m">${esc(f.source)}</div></div></div>`).join("")
      : `<div class="empty">${c.status === "running" ? "Abfragen laufen …" : "Keine Treffer in den geprüften Quellen."}</div>`}
  </div>
  ${c.breaches.length ? `<div class="card"><h3>Datenlecks <span class="pill">${c.breaches.length}</span></h3><table class="table">
    <thead><tr><th>Leak</th><th>Datum</th><th>Quelle</th></tr></thead><tbody>
    ${c.breaches.map((b) => `<tr><td>${esc(b.name)}</td><td class="muted">${esc(b.date || "–")}</td><td class="muted">${esc(b.source)}</td></tr>`).join("")}
    </tbody></table></div>` : ""}
  ${c.mentions.length ? `<div class="card"><h3>Erwähnungen im Suchindex <span class="pill">${c.mentions.length}</span>
    <span class="muted p-thresh">${c.mentions.filter((m) => m.verdict === "confirmed").length} mit belastbarem Bezug · übrige nur namensgleich (mögliche Namensvettern)</span></h3><table class="table">
    <thead><tr><th>Fundstelle</th><th>Auszug</th><th>Zuordnung</th><th>Suchbegriff</th></tr></thead><tbody>
    ${c.mentions.map((m) => `<tr class="${m.verdict === "confirmed" ? "" : "unconf"}"><td><a href="${esc(m.url)}" target="_blank" rel="noopener noreferrer">${esc(m.title || m.url)}</a>${m.social ? ' <span class="badge">Social</span>' : ""}<div class="muted" style="font-size:12px;word-break:break-all">${esc(m.url)}</div></td>
      <td class="det">${esc(m.snippet)}</td>
      <td>${m.confidence !== undefined ? `${confMeter(m.confidence)} <span class="st ${esc(m.verdict)}">${esc(DECISION[m.verdict])}</span>
        <details class="ev-why"><summary>Warum?</summary>${reasonList(m.reasons)}</details>` : ""}</td>
      <td class="muted">${esc(m.query)}</td></tr>`).join("")}
    </tbody></table></div>` : ""}`;
  $("#pc-discard").onclick = () => discardPersonCheck(c.id);
}

async function discardPersonCheck(id) {
  await api(`/api/person-checks/${id}`, { method: "DELETE" }).catch(() => {});
  if (pc.id === id) { stopPersonPolling(); pc.id = null; $("#pc-result").classList.add("hidden"); $("#pc-result").innerHTML = ""; }
  renderPersonList();
}

async function renderPersonList() {
  const list = await api("/api/person-checks").catch(() => []);
  $("#cnt-person").textContent = list.length || "";
  $("#pc-list").innerHTML = list.length ? `<table class="table"><thead><tr><th>Adresse</th><th>Zweck</th><th>Status</th><th>verworfen ab</th><th></th></tr></thead><tbody>
    ${list.map((c) => `<tr><td class="val">${esc(c.email_masked)}</td><td class="det">${esc(c.purpose)}</td>
      <td>${c.status === "running" ? '<span class="status running">läuft …</span>' : `${esc(c.hits)} Treffer`}</td>
      <td class="muted">${esc(pcTime(c.expires))}</td>
      <td class="row-actions"><button class="btn" data-pc-open="${esc(c.id)}">Anzeigen</button><button class="btn danger" data-pc-del="${esc(c.id)}">Verwerfen</button></td></tr>`).join("")}
    </tbody></table>` : '<div class="empty">Keine – Ergebnisse werden nach Ablauf automatisch gelöscht.</div>';
  $$("[data-pc-open]").forEach((b) => (b.onclick = () => openPersonCheck(b.dataset.pcOpen)));
  $$("[data-pc-del]").forEach((b) => (b.onclick = () => discardPersonCheck(b.dataset.pcDel)));
}

async function renderPersonAudit() {
  const rows = await api("/api/person-checks/audit").catch(() => []);
  $("#pc-audit").innerHTML = rows.length ? `<table class="table"><thead><tr><th>Zeitpunkt</th><th>Benutzer</th><th>Zweck</th><th>Einwilligungsnachweis</th><th>Eingaben</th><th>Ergebnis</th><th>Hash</th></tr></thead><tbody>
    ${rows.slice(0, 50).map((r) => `<tr><td class="muted">${esc(pcTime(r.ts))}</td><td>${esc(r.user)}</td><td class="det">${esc(r.purpose)}</td>
      <td class="det">${esc(r.consent_ref)}</td><td class="muted">${esc(r.fields.join(", "))}</td>
      <td>${r.status === "running" ? "läuft" : `${esc(r.hits)} Treffer`}</td><td class="val">${esc(r.target_hash.slice(0, 12))}</td></tr>`).join("")}
    </tbody></table>` : '<div class="empty">Noch keine Personen-Checks.</div>';
}
