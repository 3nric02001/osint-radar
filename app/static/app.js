/* OSINT-Radar GUI – Vanilla JS, keine Build-Tools nötig. Alle externen Daten werden escaped. */
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const auth = { user: null, via: null, csrf: null };
const api = async (path, opts = {}) => {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (auth.csrf && opts.method && opts.method !== "GET") headers["X-CSRF-Token"] = auth.csrf;
  const r = await fetch(path, { ...opts, headers });
  if (r.status === 401) { location.replace("/login"); throw new Error("Anmeldung erforderlich"); }
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
  return r.json();
};
const SEV = ["critical", "high", "medium", "low", "info"];
const SEV_DE = { critical: "Kritisch", high: "Hoch", medium: "Mittel", low: "Niedrig", info: "Info" };
const TYPE_COLORS = {
  domain: "#4f8fd6", hostname: "#5fa8b8", ip: "#8f86c9", asn: "#7d8792", netblock: "#5f6974", service: "#c99a3e",
  vulnerability: "#d23f57", certificate: "#6fae8f", technology: "#a8926a", url: "#7b9cc0", email: "#c27a9e",
  email_candidate: "#8f6a80", person: "#d0805a", organization: "#d8dde3", social_account: "#a9ad62",
  breach: "#b8364c", repository: "#8a97a6", document: "#86a37a", darkweb_mention: "#9a6fc0",
};

const state = { meta: null, modules: [], scanId: null, scan: null, logSeq: 0, timer: null, cy: null,
  tab: "overview", findings: [], entities: [], graphLoaded: false };

/* ---------- Init ---------- */
async function init() {
  Object.assign(auth, await api("/api/auth/me"));
  [state.meta, state.modules] = await Promise.all([api("/api/meta"), api("/api/modules")]);
  renderModules();
  $("#privacy-hint").innerHTML = state.meta.store_person_names
    ? '<span class="warn">Klarnamen-Speicherung ist AKTIV</span> (STORE_PERSON_NAMES=true)'
    : "Personen werden pseudonymisiert gespeichert.";
  $("#side-foot").innerHTML = `Suche: ${esc(state.meta.search_backend || "nicht konfiguriert")}<br>Aufbewahrung: ${state.meta.retention_days} Tage`
    + (auth.via === "session" ? `<div class="side-user"><span>${esc(auth.user)}</span><a href="#" id="btn-logout">Abmelden</a></div>`
      : auth.via === "proxy" ? `<div class="side-user"><span>${esc(auth.user)}</span></div>` : "");
  if ($("#btn-logout")) $("#btn-logout").onclick = logout;
  $("#btn-new").onclick = () => showNew();
  $("#scan-form").onsubmit = startScan;
  $$("[data-sel]").forEach((a) => (a.onclick = (e) => { e.preventDefault(); selectModules(a.dataset.sel); }));
  $$("#tabs button").forEach((b) => (b.onclick = () => switchTab(b.dataset.tab)));
  $("#btn-cancel").onclick = async () => { await api(`/api/scans/${state.scanId}/cancel`, { method: "POST" }); };
  $("#btn-delete").onclick = deleteScan;
  $("#btn-export").onclick = () => $("#export-menu").classList.toggle("hidden");
  $$("#export-menu a").forEach((a) => (a.onclick = () => exportScan(a.dataset.exp)));
  ["#f-sev", "#f-cat", "#f-q"].forEach((s) => ($(s).oninput = renderFindings));
  ["#a-type", "#a-oos", "#a-q"].forEach((s) => ($(s).oninput = renderAssets));
  ["#p-q", "#p-cat", "#p-leaked"].forEach((s) => ($(s).oninput = renderPeopleTables));
  $("#g-oos").onchange = () => loadGraph(true);
  $("#g-layout").onchange = () => runLayout();
  $("#g-fit").onclick = () => state.cy && state.cy.fit(undefined, 30);
  await refreshList();
  const hash = location.hash.slice(1);
  if (hash) openScan(hash); else showNew();
  window.addEventListener("hashchange", () => {
    const h = location.hash.slice(1);
    if (h && h !== state.scanId) openScan(h);
  });
}

/* ---------- Module-Auswahl ---------- */
const CAT_DESC = {
  "Subdomains": "Subdomains und Hosts aus CT-Logs, passiven DNS-Quellen und Bruteforce",
  "Infrastruktur": "DNS, IP-Adressen, Netzblöcke, offene Ports und bekannte CVEs",
  "Web": "Webserver, TLS-Zertifikate, Technologien und Archiv-URLs",
  "E-Mail": "SPF, DMARC, DKIM, MTA-STS – Spoofing- und Phishing-Schutz",
  "Exposure": "Typosquatting- und Lookalike-Domains",
  "Leaks": "Datenlecks, geleakte Adressen und Code-Leaks",
  "Darkweb": "Infostealer-Logs, Ransomware-Leak-Sites und Onion-Suchindizes",
  "Organisation & Personen": "Impressum, Mitarbeitende (Rollen), Social Media, Adressen im Web",
  "Threat Intel": "Bekannte Bedrohungsdaten zu Ihren Assets",
};
function moduleGroups() {
  const groups = {};
  state.modules.forEach((m) => (groups[m.category] ||= []).push(m));
  return groups;
}
function renderModules() {
  const groups = moduleGroups();
  $("#cat-picker").innerHTML = Object.entries(groups).map(([cat, mods]) => {
    const usable = mods.filter((m) => m.available).length;
    return `<label class="cat ${usable ? "" : "disabled"}" title="${esc(mods.map((m) => m.title).join(" · "))}">
      <input type="checkbox" data-cat="${esc(cat)}" ${usable ? "" : "disabled"}>
      <span><span class="name">${esc(cat)}</span> <span class="cnt" data-cnt="${esc(cat)}"></span>
        <div class="desc">${esc(CAT_DESC[cat] || "")}</div></span></label>`;
  }).join("");
  $$("[data-cat]").forEach((cb) => (cb.onchange = () => {
    $$('input[name="mod"]').forEach((m) => {
      if (!m.disabled && state.modules.find((x) => x.name === m.value)?.category === cb.dataset.cat) m.checked = cb.checked;
    });
    syncCategories();
  }));
  $("#module-groups").innerHTML = Object.entries(groups).map(([cat, mods]) => `
    <div class="mod-group"><h4>${esc(cat)}</h4><div class="mod-grid">
    ${mods.map((m) => `
      <label class="mod ${m.available ? "" : "disabled"}" title="${esc(m.notes || m.unavailable_reason)}">
        <input type="checkbox" name="mod" value="${esc(m.name)}" ${m.default_enabled ? "checked" : ""} ${m.available ? "" : "disabled"}>
        <span><span class="name">${esc(m.title)}</span>
          ${m.active ? '<span class="badge active">aktiv</span>' : ""}
          ${m.key_note ? `<span class="badge key">${esc(m.key_note.split(":")[0])}</span>` : ""}
          <div class="desc">${esc(m.available ? m.description : m.unavailable_reason)}</div></span>
      </label>`).join("")}
    </div></div>`).join("");
  $$('input[name="mod"]').forEach((cb) => (cb.onchange = syncCategories));
  syncCategories();
}
function syncCategories() {
  const boxes = $$('input[name="mod"]');
  Object.keys(moduleGroups()).forEach((cat) => {
    const mine = boxes.filter((b) => !b.disabled && state.modules.find((x) => x.name === b.value)?.category === cat);
    const on = mine.filter((b) => b.checked).length;
    const cb = $(`[data-cat="${CSS.escape(cat)}"]`);
    if (!cb) return;
    cb.checked = mine.length > 0 && on === mine.length;
    cb.indeterminate = on > 0 && on < mine.length;
    $(`[data-cnt="${CSS.escape(cat)}"]`).textContent = mine.length ? `${on}/${mine.length}` : "nicht verfügbar";
  });
  const total = boxes.filter((b) => !b.disabled).length, on = boxes.filter((b) => b.checked).length;
  $("#mod-count").textContent = `· ${on} von ${total} Modulen`;
}
function selectModules(mode) {
  $$('input[name="mod"]').forEach((cb) => {
    if (cb.disabled) return;
    const m = state.modules.find((x) => x.name === cb.value);
    cb.checked = mode === "all" ? true : mode === "none" ? false : mode === "passive" ? !m.active : m.default_enabled;
  });
  syncCategories();
}

/* ---------- Scan-Liste ---------- */
async function refreshList() {
  const scans = await api("/api/scans");
  $("#scan-list").innerHTML = scans.length ? scans.map((s) => `
    <li data-id="${esc(s.id)}" class="${s.id === state.scanId ? "active" : ""}">
      <div class="t"><span>${esc(s.target)}</span><span class="status ${esc(s.status)}">${esc(s.status)}</span></div>
      <div class="s">${esc(s.org || "–")} · ${new Date(s.created * 1000).toLocaleString("de-DE", { dateStyle: "short", timeStyle: "short" })}</div>
    </li>`).join("") : '<li class="empty">Noch keine Scans</li>';
  $$("#scan-list li[data-id]").forEach((li) => (li.onclick = () => openScan(li.dataset.id)));
}

function showNew() {
  stopPolling();
  state.scanId = null;
  location.hash = "";
  $("#view-schedules").classList.add("hidden");
  $("#view-person").classList.add("hidden");
  $("#view-new").classList.remove("hidden");
  $("#view-scan").classList.add("hidden");
  refreshList();
}

async function startScan(e) {
  e.preventDefault();
  const f = new FormData(e.target);
  $("#form-error").textContent = "";
  if (f.get("recurring") === "on") return createSchedule(f);   // schedules.js
  try {
    const res = await api("/api/scans", { method: "POST", body: JSON.stringify({
      target: f.get("target"), org: f.get("org"), purpose: f.get("purpose"),
      authorized: f.get("authorized") === "on", max_depth: Number(f.get("max_depth")),
      modules: f.getAll("mod"),
    }) });
    openScan(res.id);
  } catch (err) { $("#form-error").textContent = err.message; }
}

/* ---------- Scan-Ansicht ---------- */
async function openScan(id) {
  stopPolling();
  Object.assign(state, { scanId: id, logSeq: 0, graphLoaded: false, findings: [], entities: [] });
  location.hash = id;
  $("#log").innerHTML = "";
  $("#view-new").classList.add("hidden");
  $("#view-schedules").classList.add("hidden");
  $("#view-person").classList.add("hidden");
  $("#view-scan").classList.remove("hidden");
  if (state.cy) { state.cy.destroy(); state.cy = null; }
  $("#g-detail").classList.add("hidden");
  switchTab("overview");
  await poll();
  state.timer = setInterval(poll, 2500);
}
function stopPolling() { if (state.timer) clearInterval(state.timer); state.timer = null; }

async function poll() {
  if (!state.scanId) return;
  let scan;
  try { scan = await api(`/api/scans/${state.scanId}`); } catch { showNew(); return; }
  state.scan = scan;
  const running = ["running", "queued"].includes(scan.status);
  $("#scan-title").textContent = scan.target;
  $("#scan-sub").textContent = `${scan.org || "ohne Firmenname"} · Zweck: ${scan.purpose} · ${scan.options.modules.length} Module · Tiefe ${scan.options.max_depth}`;
  $("#scan-status").className = `status ${scan.status}`;
  $("#scan-status").textContent = { running: "läuft …", queued: "wartet", done: "abgeschlossen", cancelled: "abgebrochen", error: "Fehler" }[scan.status] || scan.status;
  $("#btn-cancel").classList.toggle("hidden", !running);
  const total = Object.values(scan.counts).reduce((a, b) => a + b, 0);
  $("#cnt-assets").textContent = total;
  $("#cnt-findings").textContent = Object.values(scan.summary.severity).reduce((a, b) => a + b, 0);

  const logs = await api(`/api/scans/${state.scanId}/logs?since=${state.logSeq}`);
  if (logs.length) {
    state.logSeq = logs[logs.length - 1].seq;
    $("#log").insertAdjacentHTML("beforeend", logs.map((l) =>
      `<div class="${esc(l.level)}">${new Date(l.ts * 1000).toLocaleTimeString("de-DE")}  [${esc(l.module)}] ${esc(l.msg)}</div>`).join(""));
  }
  renderOverview(scan.summary);
  if (state.tab !== "overview" && state.tab !== "log") await loadTab(state.tab);
  if (!running) { stopPolling(); refreshList(); if (state.tab === "graph" && !state.graphLoaded) loadGraph(true); }
}

function switchTab(tab) {
  state.tab = tab;
  $$("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  $$(".tab").forEach((t) => t.classList.toggle("hidden", t.id !== `tab-${tab}`));
  if (state.scanId) loadTab(tab);
}
async function loadTab(tab) {
  if (tab === "findings") { state.findings = await api(`/api/scans/${state.scanId}/findings`); renderFindings(); }
  if (tab === "assets" || tab === "people") { state.entities = await api(`/api/scans/${state.scanId}/entities`); tab === "assets" ? renderAssets() : renderPeople(); }
  if (tab === "changes") loadDiff();   // schedules.js
  if (tab === "graph") loadGraph(!state.graphLoaded || ["running", "queued"].includes(state.scan?.status));
}

/* ---------- Übersicht ---------- */
function bars(rows, colorFn) {
  if (!rows.length) return '<div class="empty">Keine Daten</div>';
  const max = Math.max(...rows.map((r) => r[1]), 1);
  return rows.map(([label, n]) => `<div class="bar-row"><span>${esc(label)}</span>
    <div class="bar"><i style="width:${(n / max) * 100}%;background:${colorFn ? colorFn(label) : "var(--accent)"}"></i></div>
    <span class="n">${n}</span></div>`).join("");
}
function renderOverview(s) {
  const c = s.counts;
  const scoreCls = s.score >= 60 ? "bad" : s.score >= 30 ? "mid" : "";
  const kpis = [
    [s.score, "Exposure-Score (0–100)", `score ${scoreCls}`],
    [c.hostname || 0, "Hosts im Scope"], [c.ip || 0, "IP-Adressen"], [c.service || 0, "offene Ports"],
    [s.vuln_count, "potenzielle CVEs"], [s.people.total, "Personen auffindbar"],
    [s.emails.total, `E-Mails (${s.emails.leaked} in Leaks)`], [(s.severity.critical || 0) + (s.severity.high || 0), "hohe Findings"],
  ];
  $("#kpis").innerHTML = kpis.map(([v, l, cls]) => `<div class="kpi ${cls || ""}"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join("");
  $("#sev-bars").innerHTML = bars(SEV.map((k) => [SEV_DE[k], s.severity[k] || 0]),
    (l) => `var(--${SEV.find((k) => SEV_DE[k] === l)})`);
  const ms = s.email_security || {};
  const yn = (ok, good = "vorhanden", bad = "fehlt") => ok ? `<span class="ok">${good}</span>` : `<span class="bad">${bad}</span>`;
  $("#mailsec").innerHTML = Object.keys(ms).length ? `<div class="kv">
    <span class="k">Mail-Provider</span><span class="v">${esc(s.mail_provider || "–")}</span>
    <span class="k">SPF</span><span class="v">${ms.spf ? esc(ms.spf) : yn(false)}</span>
    <span class="k">DMARC</span><span class="v">${ms.dmarc ? `<span class="${ms.dmarc_policy === "reject" || ms.dmarc_policy === "quarantine" ? "ok" : "warn"}">p=${esc(ms.dmarc_policy)}</span>` : yn(false)}</span>
    <span class="k">DKIM-Selektoren</span><span class="v">${ms.dkim_selectors?.length ? esc(ms.dkim_selectors.join(", ")) : '<span class="muted">keine Standard-Selektoren gefunden</span>'}</span>
    <span class="k">MTA-STS / TLS-RPT</span><span class="v">${yn(ms.mta_sts)} / ${yn(ms.tls_rpt)}</span>
    <span class="k">E-Mail-Schema</span><span class="v">${s.email_pattern ? `${esc(s.email_pattern.pattern)} <span class="muted">(${esc(s.email_pattern.confidence)})</span>` : "–"}</span>
    </div>` : '<div class="empty">Modul „E-Mail-Sicherheit" noch nicht gelaufen</div>';
  $("#ports").innerHTML = bars(s.top_ports.map(([p, n]) => [`Port ${p}`, n]),
    (l) => s.risky_ports.includes(Number(l.split(" ")[1])) ? "var(--high)" : "var(--low)");
  const techs = [...new Set([...(s.saas || []), ...s.technologies])];
  $("#techs").innerHTML = techs.length ? techs.map((t) => `<span class="tag">${esc(t)}</span>`).join("") : '<div class="empty">Keine Daten</div>';
  renderDarkweb(s.darkweb);
  $("#top-findings").innerHTML = s.top_findings.length ? s.top_findings.map(findingHtml).join("") : '<div class="empty">Noch keine Findings</div>';
}
function renderDarkweb(d) {
  const el = $("#darkweb");
  if (!el) return;
  if (!d) { el.innerHTML = '<div class="empty">Keine Daten</div>'; return; }
  const st = d.infostealer || {};
  const bad = (n) => `<span class="${n ? "bad" : "ok"}">${esc(n || 0)}</span>`;
  const claims = d.ransomware_claims.length ? d.ransomware_claims.map((c) =>
    `<span class="bad">${esc(c.group)} · ${esc(c.victim)} · ${esc(c.date || "?")}${c.claim_online === true ? " · Post online" : c.claim_online === false ? " · Post offline" : ""}</span>`).join("<br>") : '<span class="ok">keine</span>';
  const fam = Object.entries(st.families || {}).map(([k, v]) => `${k} (${v})`).join(", ");
  el.innerHTML = `<div class="kv">
    <span class="k">Infostealer: Mitarbeitende</span><span class="v">${bad(st.employees)}${st.last_employee ? ` <span class="muted">zuletzt ${esc(st.last_employee.slice(0, 10))}</span>` : ""}</span>
    <span class="k">Infostealer: Kunden/Nutzer</span><span class="v">${esc(st.users ?? "–")}</span>
    <span class="k">Betroffene Login-Seiten</span><span class="v">${esc((st.employee_login_hosts || []).slice(0, 6).join(", ") || "–")}</span>
    <span class="k">Stealer-Familien</span><span class="v">${esc(fam || "–")}</span>
    <span class="k">Adressen auf infizierten Geräten</span><span class="v">${bad(d.stealer_emails)}</span>
    <span class="k">Ransomware-Leak-Sites</span><span class="v">${claims}</span>
    <span class="k">Erwähnungen in fremden Leaks</span><span class="v">${esc(d.ransomware_mentions)}</span>
    <span class="k">Onion-Seiten mit Treffer</span><span class="v">${esc(d.onion_mentions)}</span>
    </div>`;
}
function findingHtml(f) {
  return `<div class="finding"><span class="sev ${esc(f.severity)}">${esc(SEV_DE[f.severity])}</span><div>
    <div class="t">${esc(f.title)}</div>${f.detail ? `<div class="d">${esc(f.detail)}</div>` : ""}
    <div class="m">${esc(f.category)} · ${esc(f.module)} · ${esc(f.entity_id)}</div></div></div>`;
}

/* ---------- Findings ---------- */
function renderFindings() {
  const cats = [...new Set(state.findings.map((f) => f.category))].sort();
  const sel = $("#f-cat"), cur = sel.value;
  sel.innerHTML = '<option value="">Alle Kategorien</option>' + cats.map((c) => `<option ${c === cur ? "selected" : ""}>${esc(c)}</option>`).join("");
  const sev = $("#f-sev").value, cat = $("#f-cat").value, q = $("#f-q").value.toLowerCase();
  const list = state.findings
    .filter((f) => (!sev || f.severity === sev) && (!cat || f.category === cat) && (!q || `${f.title} ${f.detail} ${f.entity_id}`.toLowerCase().includes(q)))
    .sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity));
  $("#findings-list").innerHTML = list.length ? list.map(findingHtml).join("") : '<div class="empty" style="padding:12px 0">Keine Findings</div>';
}

/* ---------- Assets ---------- */
function summarize(e) {
  const d = e.data, p = [];
  if (d.http) p.push(`${d.http.status} · ${d.http.title || ""}`);
  if (d.ports?.length) p.push(`Ports: ${d.ports.join(", ")}`);
  if (d.holder) p.push(d.holder);
  if (d.ptr) p.push(`PTR: ${d.ptr.join(", ")}`);
  if (d.vulns?.length) p.push(`${d.vulns.length} CVEs`);
  if (d.tls) p.push(`TLS: ${d.tls.issuer}, noch ${d.tls.days_left} Tage`);
  if (d.kind) p.push(d.kind);
  if (d.platform) p.push(d.platform);
  if (d.role_category) p.push(d.role_category);
  if (d.breaches?.length) p.push(`Leaks: ${d.breaches.slice(0, 5).join(", ")}`);
  if (d.resolves === false) p.push("löst nicht auf");
  if (d.group) p.push(`Gruppe ${d.group}${d.victim ? ` · ${d.victim}` : ""}`);
  if (d.source && e.type === "darkweb_mention") p.push(d.source);
  if (d.title && e.type === "darkweb_mention") p.push(d.title);
  if (d.infostealer) p.push(`Infostealer: ${d.infostealer.hits || d.infostealer.employees || 0} Treffer`);
  if (d.leak_fields?.length) p.push(`Leak-Daten: ${d.leak_fields.slice(0, 6).join(", ")}`);
  if (d.date) p.push(d.date);
  return p.join(" · ");
}
function renderAssets() {
  const types = [...new Set(state.entities.map((e) => e.type))].sort();
  const sel = $("#a-type"), cur = sel.value;
  sel.innerHTML = '<option value="">Alle Typen</option>' + types.map((t) =>
    `<option value="${esc(t)}" ${t === cur ? "selected" : ""}>${esc(state.meta.entity_types[t] || t)} (${state.entities.filter((e) => e.type === t).length})</option>`).join("");
  const t = $("#a-type").value, oos = $("#a-oos").checked, q = $("#a-q").value.toLowerCase();
  const rows = state.entities.filter((e) => (!t || e.type === t) && (oos || e.in_scope) && (!q || `${e.value} ${JSON.stringify(e.data)}`.toLowerCase().includes(q)));
  $("#assets-body").innerHTML = rows.slice(0, 2000).map((e) => `<tr class="${e.in_scope ? "" : "oos"}">
    <td>${esc(state.meta.entity_types[e.type] || e.type)}</td><td class="val">${esc(e.value)}</td>
    <td class="det">${esc(summarize(e))}</td><td class="muted">${esc(e.source)}</td></tr>`).join("") || '<tr><td colspan="4" class="empty">Keine Einträge</td></tr>';
}

/* ---------- Personen & Social ---------- */
function renderPeople() {
  const s = state.scan.summary;
  $("#people-note").innerHTML = s.people.names_stored
    ? "Klarnamen werden gespeichert (STORE_PERSON_NAMES=true). Zugriff beschränken und Löschfrist beachten."
    : "Personen sind pseudonymisiert (Kürzel + Hash). Für die Exposure-Bewertung reichen Rollenkategorien – Klarnamen nur bei Bedarf über STORE_PERSON_NAMES aktivieren.";
  $("#roles").innerHTML = bars(s.people.roles);
  $("#email-info").innerHTML = `<div class="kv">
    <span class="k">Schema</span><span class="v">${s.email_pattern ? esc(s.email_pattern.pattern) : "–"}</span>
    <span class="k">Adressen gefunden</span><span class="v">${s.emails.total}</span>
    <span class="k">davon in Leaks</span><span class="v ${s.emails.leaked ? "bad" : ""}">${s.emails.leaked}</span>
    <span class="k">Leaks gesamt</span><span class="v">${esc(s.breaches.slice(0, 12).join(", ") || "–")}</span></div>`;
  $("#socials").innerHTML = s.social_accounts.length ? s.social_accounts.map((a) =>
    `<div><span class="tag">${esc(a.platform)}</span> <a href="${esc(a.url)}" target="_blank" rel="noopener noreferrer">${esc(a.url)}</a></div>`).join("") : '<div class="empty">Keine (Firmenname angegeben und Suche konfiguriert?)</div>';
  const root = state.entities.find((e) => e.type === "domain" && e.data.root);
  const imp = root?.data.imprint;
  $("#imprint").innerHTML = imp ? `<div class="kv">
    <span class="k">Register</span><span class="v">${esc(imp.register || "–")}</span>
    <span class="k">Gericht</span><span class="v">${esc(imp.court || "–")}</span>
    <span class="k">USt-IdNr.</span><span class="v">${esc(imp.vat_id || "–")}</span>
    <span class="k">Telefon</span><span class="v">${esc((imp.phones || []).join(", ") || "–")}</span>
    <span class="k">Funktionspostfächer</span><span class="v">${esc((root.data.functional_mailboxes || []).join(", ") || "–")}</span></div>` : '<div class="empty">Keine Impressumsdaten</div>';
  const cats = [...new Set(state.entities.filter((e) => e.type === "person").map((p) => p.data.role_category).filter(Boolean))].sort();
  const sel = $("#p-cat"), cur = sel.value;
  sel.innerHTML = '<option value="">Alle Rollenkategorien</option>' + cats.map((c) => `<option ${c === cur ? "selected" : ""}>${esc(c)}</option>`).join("");
  renderPeopleTables();
}
/* Personensuche innerhalb des Scans: filtert Personen und E-Mail-Adressen dieses Scans. */
function renderPeopleTables() {
  const q = $("#p-q").value.trim().toLowerCase(), cat = $("#p-cat").value, leakedOnly = $("#p-leaked").checked;
  const match = (...parts) => !q || parts.join(" ").toLowerCase().includes(q);
  const people = state.entities.filter((e) => e.type === "person")
    .filter((p) => (!cat || p.data.role_category === cat) && match(p.value, p.data.name, p.data.initials, p.data.role, p.data.role_category, p.data.platform));
  $("#cnt-people").textContent = people.length;
  $("#people-body").innerHTML = people.map((p) => `<tr><td class="val">${esc(p.data.name || `${p.data.initials || ""} ${p.value}`)}</td>
    <td>${esc(p.data.role_category)}</td><td class="det">${esc(p.data.role || "")}</td><td class="muted">${esc(p.data.platform)}</td></tr>`).join("")
    || '<tr><td colspan="4" class="empty">Keine Personen</td></tr>';
  const leaks = (e) => [...new Set([...(e.data.breaches || []), ...(e.data.leak_sources || [])])];
  const stealer = (e) => e.data.infostealer?.hits || 0;
  const emails = state.entities.filter((e) => e.type === "email" && e.in_scope)
    .filter((e) => (!leakedOnly || leaks(e).length || stealer(e)) && match(e.value, leaks(e).join(" ")))
    .sort((a, b) => (stealer(b) - stealer(a)) || (leaks(b).length - leaks(a).length));
  $("#cnt-emails").textContent = emails.length;
  $("#emails-body").innerHTML = emails.slice(0, 1000).map((e) => {
    const l = leaks(e), st = stealer(e);
    return `<tr><td class="val">${esc(e.value)}</td>
      <td class="det">${l.length ? `<span class="bad">${l.length}</span> · ${esc(l.slice(0, 6).join(", "))}` : '<span class="muted">–</span>'}</td>
      <td>${st ? `<span class="bad">${st} Gerät(e)</span>${e.data.infostealer.last ? ` <span class="muted">${esc(e.data.infostealer.last)}</span>` : ""}` : '<span class="muted">–</span>'}</td>
      <td class="muted">${esc(e.data.found_on || e.source)}</td></tr>`;
  }).join("") || '<tr><td colspan="4" class="empty">Keine Adressen</td></tr>';
}

/* ---------- Graph ---------- */
async function loadGraph(force) {
  if (!state.scanId || (state.graphLoaded && !force)) return;
  const g = await api(`/api/scans/${state.scanId}/graph?include_out_of_scope=${$("#g-oos").checked}`);
  state.graphLoaded = true;
  $("#g-info").textContent = `${g.nodes.length} Knoten · ${g.edges.length} Kanten`;
  const elements = [
    ...g.nodes.map((n) => ({ data: { id: n.id, label: n.label.length > 40 ? n.label.slice(0, 38) + "…" : n.label, type: n.type, oos: !n.in_scope } })),
    ...g.edges.map((e, i) => ({ data: { id: `e${i}`, source: e.source, target: e.target, label: e.label } })),
  ];
  const usedTypes = [...new Set(g.nodes.map((n) => n.type))];
  $("#g-legend").innerHTML = usedTypes.map((t) => `<span><i style="background:${TYPE_COLORS[t] || "#888"}"></i>${esc(state.meta.entity_types[t] || t)}</span>`).join("");
  if (state.cy) { state.cy.json({ elements }); runLayout(); return; }
  state.cy = cytoscape({
    container: $("#cy"), elements, wheelSensitivity: 0.25,
    style: [
      { selector: "node", style: { "background-color": (n) => TYPE_COLORS[n.data("type")] || "#888", label: "data(label)",
        color: "#9aa4af", "font-size": 9, "text-valign": "bottom", "text-margin-y": 3, width: 12, height: 12, "min-zoomed-font-size": 7,
        "text-outline-color": "#161a1f", "text-outline-width": 2 } },
      { selector: 'node[type="domain"], node[type="organization"]', style: { width: 24, height: 24, "font-size": 11.5, "font-weight": 600, color: "#e3e6ea" } },
      { selector: 'node[type="vulnerability"], node[type="breach"]', style: { shape: "diamond" } },
      { selector: "node[?oos]", style: { opacity: 0.4 } },
      { selector: "edge", style: { width: 1, "line-color": "#323a45", "curve-style": "bezier", "target-arrow-shape": "triangle", "target-arrow-color": "#323a45", "arrow-scale": 0.6 } },
      { selector: "node:selected", style: { "border-width": 2, "border-color": "#e3e6ea" } },
      { selector: "edge:selected", style: { "line-color": "#4f8fd6", "target-arrow-color": "#4f8fd6", width: 1.5 } },
    ],
  });
  state.cy.on("tap", "node", async (ev) => {
    const id = ev.target.id();
    const ent = (state.entities.length ? state.entities : (state.entities = await api(`/api/scans/${state.scanId}/entities`))).find((e) => e.id === id);
    const d = $("#g-detail");
    d.classList.remove("hidden");
    d.innerHTML = `<b>${esc(state.meta.entity_types[ev.target.data("type")] || "")}</b><div class="val" style="font-family:var(--mono);margin:4px 0 8px">${esc(ent?.value || id)}</div>
      <div class="muted">Quelle: ${esc(ent?.source || "–")} · ${ent?.in_scope ? "im Scope" : "außerhalb Scope"}</div><pre>${esc(JSON.stringify(ent?.data || {}, null, 2))}</pre>`;
  });
  state.cy.on("tap", (ev) => { if (ev.target === state.cy) $("#g-detail").classList.add("hidden"); });
  runLayout();
}
function runLayout() {
  if (!state.cy) return;
  const name = $("#g-layout").value;
  const opts = { name, animate: false, padding: 30 };
  if (name === "cose") Object.assign(opts, { nodeRepulsion: 9000, idealEdgeLength: 60, numIter: 1500 });
  if (name === "breadthfirst") { const root = state.cy.nodes('[type="domain"]').first(); Object.assign(opts, { directed: true, roots: root, spacingFactor: 0.9 }); }
  if (name === "concentric") opts.concentric = (n) => n.degree();
  state.cy.layout(opts).run();
}

/* ---------- Export / Löschen ---------- */
function exportScan(kind) {
  $("#export-menu").classList.add("hidden");
  const base = `/api/scans/${state.scanId}`;
  location.href = kind === "json" ? `${base}/export.json` : `${base}/export.csv?what=${kind}`;
}
async function logout(e) {
  e?.preventDefault();
  await api("/api/auth/logout", { method: "POST" }).catch(() => {});
  location.replace("/login");
}
async function deleteScan() {
  if (!confirm(`Scan „${state.scan?.target}" inkl. aller Daten löschen?`)) return;
  await api(`/api/scans/${state.scanId}`, { method: "DELETE" });
  showNew();
}

init();
