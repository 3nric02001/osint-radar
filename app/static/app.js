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
  related_domain: "#6d8fb3", related_org: "#b9c0c8", tracking_id: "#a08a5c", cloud_bucket: "#c98a5a",
};

const state = { meta: null, modules: [], scanId: null, scan: null, logSeq: 0, timer: null, cy: null,
  tab: "overview", findings: [], entities: [], graphLoaded: false, sevFilter: new Set(), fid: null, visible: [], pid: null };
const fmtTs = (ts) => ts ? new Date(ts * 1000).toLocaleString("de-DE", { dateStyle: "short", timeStyle: "short" }) : "–";
const modTitle = (name) => state.modules.find((m) => m.name === name)?.title || { person_attribution: "Personen-Zuordnung" }[name] || name;
const typeLabel = (t) => state.meta?.entity_types[t] || t;
const splitId = (id) => { const i = String(id).indexOf(":"); return i < 0 ? ["", id] : [id.slice(0, i), id.slice(i + 1)]; };
/* Hash: #<scanId> oder #<scanId>/finding/<fid> */
const parseHash = () => { const [scan, kind, fid] = location.hash.slice(1).split("/"); return { scan, fid: kind === "finding" ? fid : null }; };
const setHash = (h) => history.replaceState(null, "", h ? `#${h}` : location.pathname);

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
  ["#f-cat", "#f-mod", "#f-sort", "#f-q"].forEach((s) => ($(s).oninput = renderFindings));
  $("#f-sev").onclick = (e) => {
    const b = e.target.closest("button[data-sev]");
    if (!b) return;
    const k = b.dataset.sev;
    if (!k) state.sevFilter.clear(); else state.sevFilter.has(k) ? state.sevFilter.delete(k) : state.sevFilter.add(k);
    renderFindings();
  };
  $("#findings-list").onclick = (e) => { const r = e.target.closest("[data-fid]"); if (r) openFinding(r.dataset.fid); };
  $("#finding-detail").onclick = onDetailClick;
  document.addEventListener("click", (e) => {
    const r = e.target.closest("#top-findings .finding[data-fid], .diff-new .finding[data-fid], .g-detail [data-fid]");
    if (r) { e.preventDefault(); openFinding(r.dataset.fid, { switchTo: true }); }
  });
  document.addEventListener("keydown", onFindingKeys);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && state.pid && state.tab === "people" && !["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement?.tagName)) closePerson();
  });
  ["#a-type", "#a-oos", "#a-q"].forEach((s) => ($(s).oninput = renderAssets));
  ["#p-q", "#p-cat", "#p-status", "#p-leaked"].forEach((s) => ($(s).oninput = renderPeopleTables));
  $("#people-body").onclick = (e) => { const r = e.target.closest("tr[data-pid]"); if (r) openPerson(r.dataset.pid); };
  $("#person-detail").onclick = onPersonDetailClick;
  $("#g-oos").onchange = () => loadGraph(true);
  $("#g-layout").onchange = () => runLayout();
  $("#g-fit").onclick = () => state.cy && state.cy.fit(undefined, 30);
  await refreshList();
  const h0 = parseHash();
  if (h0.scan) openScan(h0.scan, h0.fid); else showNew();
  window.addEventListener("hashchange", () => {
    const h = parseHash();
    if (h.scan && h.scan !== state.scanId) openScan(h.scan, h.fid);
    else if (h.scan && h.fid && h.fid !== state.fid) openFinding(h.fid, { switchTo: true });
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
  "Zuordnung": "Weitere Domains, Firmenverbund, eigene Netze und Microsoft-Tenant – was gehört noch zur Organisation?",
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
async function openScan(id, fid = null) {
  stopPolling();
  Object.assign(state, { scanId: id, logSeq: 0, graphLoaded: false, findings: [], entities: [], fid: null });
  state.sevFilter.clear();
  if (parseHash().scan !== id) location.hash = id;
  $("#log").innerHTML = "";
  $("#view-new").classList.add("hidden");
  $("#view-schedules").classList.add("hidden");
  $("#view-person").classList.add("hidden");
  $("#view-scan").classList.remove("hidden");
  if (state.cy) { state.cy.destroy(); state.cy = null; }
  $("#g-detail").classList.add("hidden");
  switchTab("overview");
  renderFindingDetail(null);
  closePerson();
  await poll();
  if (fid) openFinding(fid, { switchTo: true });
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
  if (state.scanId) setHash(tab === "findings" && state.fid ? `${state.scanId}/finding/${state.fid}` : state.scanId);
  $$("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  $$(".tab").forEach((t) => t.classList.toggle("hidden", t.id !== `tab-${tab}`));
  if (state.scanId) loadTab(tab);
}
async function loadTab(tab) {
  if (tab === "findings") await loadFindings();
  if (tab === "assets" || tab === "people") { state.entities = await api(`/api/scans/${state.scanId}/entities`); tab === "assets" ? renderAssets() : renderPeople(); }
  if (tab === "changes") loadDiff();   // schedules.js
  if (tab === "graph") state.graphTask = loadGraph(!state.graphLoaded || ["running", "queued"].includes(state.scan?.status));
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
  renderDiscovery(s.discovery);
  renderDarkweb(s.darkweb);
  $("#top-findings").innerHTML = s.top_findings.length ? s.top_findings.map(findingHtml).join("") : '<div class="empty">Noch keine Findings</div>';
}
function renderDiscovery(d) {
  const el = $("#discovery");
  if (!el) return;
  if (!d) { el.innerHTML = '<div class="empty">Keine Daten</div>'; return; }
  const rows = d.related_domains.map((r) => `<tr><td class="val">${esc(r.domain)}</td>
    <td><span class="${r.status === "möglich" ? "warn" : "ok"}">${esc(r.confidence)} %</span> <span class="muted">${esc(r.status)}</span></td>
    <td class="det">${esc(r.reasons.join(" · "))}</td>
    <td class="row-actions"><button class="btn sm" data-scan-domain="${esc(r.domain)}">Scan anlegen</button></td></tr>`).join("");
  const orgs = d.related_orgs.slice(0, 12).map((o) => `${esc(o.name)} <span class="muted">(${esc(o.relation || "")}${o.country ? ", " + esc(o.country) : ""})</span>`).join("<br>");
  el.innerHTML = `<div class="kv">
    <span class="k">Zugehörige Domains</span><span class="v">${d.related_domains.length} bewertet <span class="muted">von ${esc(d.related_candidates)} Kandidaten</span></span>
    <span class="k">Firmenverbund</span><span class="v">${orgs || "–"}${d.related_orgs.length > 12 ? `<br><span class="muted">… ${d.related_orgs.length - 12} weitere unter Assets</span>` : ""}</span>
    <span class="k">Cloud/CDN (IPs)</span><span class="v">${esc(d.cloud.map(([p, n]) => `${p} ${n}`).join(" · ") || "–")}</span>
    <span class="k">Eigene Netzblöcke/AS</span><span class="v">${esc(d.org_netblocks)}</span>
    <span class="k">Öffentliche Cloud-Speicher</span><span class="v"><span class="${d.public_buckets ? "bad" : "ok"}">${esc(d.public_buckets)}</span></span>
    </div>
    ${rows ? `<div class="disc-table"><table class="table"><thead><tr><th>Domain</th><th>Konfidenz</th><th>Gründe</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
    <div class="muted" style="margin-top:6px">Kandidaten werden nicht automatisch gescannt. Erst mit dem Domain-Inventar abgleichen.</div>` : ""}`;
  $$("#discovery [data-scan-domain]").forEach((b) => (b.onclick = () => {
    const org = state.scan?.org || "";
    const src = state.scan?.target || "";
    showNew();
    const form = $("#scan-form");
    form.elements.target.value = b.dataset.scanDomain;
    form.elements.org.value = org;
    form.elements.purpose.value = `Zugehörige Domain aus Scan ${src} prüfen`;
    form.elements.purpose.focus();
  }));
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
  return `<div class="finding" data-fid="${esc(f.fid)}" tabindex="0"><span class="sev ${esc(f.severity)}">${esc(SEV_DE[f.severity])}</span><div>
    <div class="t">${esc(f.title)}</div>${f.detail ? `<div class="d">${esc(f.detail)}</div>` : ""}
    <div class="m">${esc(f.category)} · ${esc(modTitle(f.module))} · ${esc(splitId(f.entity_id)[1])}</div></div></div>`;
}

/* ---------- Findings: Liste ---------- */
async function loadFindings() {
  state.findings = await api(`/api/scans/${state.scanId}/findings`);
  renderFindings();
}
const SORTS = {
  sev: (a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || a.title.localeCompare(b.title, "de"),
  cat: (a, b) => a.category.localeCompare(b.category, "de") || SEV.indexOf(a.severity) - SEV.indexOf(b.severity),
  asset: (a, b) => splitId(a.entity_id)[1].localeCompare(splitId(b.entity_id)[1], "de") || SEV.indexOf(a.severity) - SEV.indexOf(b.severity),
  mod: (a, b) => modTitle(a.module).localeCompare(modTitle(b.module), "de") || SEV.indexOf(a.severity) - SEV.indexOf(b.severity),
  new: (a, b) => (b.created || 0) - (a.created || 0),
};
function fillSelect(sel, values, allLabel, label = (v) => v) {
  const cur = sel.value;
  sel.innerHTML = `<option value="">${allLabel}</option>` + values.map((v) =>
    `<option value="${esc(v)}" ${v === cur ? "selected" : ""}>${esc(label(v))}</option>`).join("");
}
function renderFindings() {
  const all = state.findings;
  const counts = Object.fromEntries(SEV.map((k) => [k, all.filter((f) => f.severity === k).length]));
  $("#f-sev").innerHTML = `<button data-sev="" class="${state.sevFilter.size ? "" : "on"}">Alle <b>${all.length}</b></button>` +
    SEV.map((k) => `<button data-sev="${k}" class="${state.sevFilter.has(k) ? "on" : ""}" ${counts[k] ? "" : "disabled"}><i class="dot ${k}"></i>${SEV_DE[k]} <b>${counts[k]}</b></button>`).join("");
  fillSelect($("#f-cat"), [...new Set(all.map((f) => f.category))].sort(), "Alle Kategorien");
  fillSelect($("#f-mod"), [...new Set(all.map((f) => f.module))].sort((a, b) => modTitle(a).localeCompare(modTitle(b), "de")), "Alle Module", modTitle);
  const cat = $("#f-cat").value, mod = $("#f-mod").value, q = $("#f-q").value.trim().toLowerCase();
  const list = all.filter((f) => (!state.sevFilter.size || state.sevFilter.has(f.severity)) && (!cat || f.category === cat) && (!mod || f.module === mod)
      && (!q || `${f.title} ${f.detail} ${f.entity_id} ${f.recommendation} ${JSON.stringify(f.evidence)}`.toLowerCase().includes(q)))
    .sort(SORTS[$("#f-sort").value] || SORTS.sev);
  state.visible = list;
  $("#f-count").textContent = list.length === all.length ? `${all.length} Findings` : `${list.length} von ${all.length} Findings`;
  $("#findings-list").innerHTML = list.length ? list.map((f) => {
    const [t, v] = splitId(f.entity_id);
    return `<div class="f-row ${f.fid === state.fid ? "sel" : ""}" data-fid="${esc(f.fid)}" role="option" aria-selected="${f.fid === state.fid}">
      <span class="sev ${esc(f.severity)}">${esc(SEV_DE[f.severity])}</span>
      <div class="f-main"><div class="t">${esc(f.title)}</div>
        <div class="m"><span>${esc(f.category)}</span><span>${esc(modTitle(f.module).replace(/\s*\(.*\)$/, ""))}</span><span class="mono" title="${esc(typeLabel(t))}">${esc(v)}</span></div></div>
    </div>`;
  }).join("") : `<div class="empty f-empty">${all.length ? "Keine Findings für diese Filter" : "Noch keine Findings"}</div>`;
}

/* ---------- Findings: Detailansicht ---------- */
async function openFinding(fid, { switchTo = false } = {}) {
  if (!fid || !state.scanId) return;
  state.fid = fid;
  if (switchTo && state.tab !== "findings") switchTab("findings");
  else if (state.tab === "findings") setHash(`${state.scanId}/finding/${fid}`);
  $$("#findings-list .f-row").forEach((r) => { const on = r.dataset.fid === fid; r.classList.toggle("sel", on); r.setAttribute("aria-selected", on); });
  $("#findings-list .f-row.sel")?.scrollIntoView({ block: "nearest" });
  $("#finding-detail").innerHTML = '<div class="empty fd-pad">Lade …</div>';
  $("#finding-detail").classList.add("open");
  try {
    const d = await api(`/api/scans/${state.scanId}/findings/${encodeURIComponent(fid)}`);
    if (state.fid === fid) renderFindingDetail(d);
  } catch (err) {
    if (state.fid === fid) $("#finding-detail").innerHTML = `<div class="fd-pad"><div class="error">${esc(err.message)}</div>
      <div class="muted" style="margin-top:6px">Das Finding existiert in diesem Scan nicht (mehr).</div></div>`;
  }
}
function closeFinding() {
  state.fid = null;
  renderFindingDetail(null);
  $$("#findings-list .f-row.sel").forEach((r) => r.classList.remove("sel"));
  if (state.scanId) setHash(state.scanId);
}
function onFindingKeys(e) {
  if (state.tab !== "findings" || $("#view-scan").classList.contains("hidden")) return;
  if (["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement?.tagName)) return;
  if (e.key === "Escape" && state.fid) { closeFinding(); return; }
  if (!["ArrowDown", "ArrowUp", "j", "k"].includes(e.key) || !state.visible.length) return;
  e.preventDefault();
  const i = state.visible.findIndex((f) => f.fid === state.fid);
  const step = e.key === "ArrowDown" || e.key === "j" ? 1 : -1;
  const next = state.visible[Math.min(state.visible.length - 1, Math.max(0, i < 0 ? 0 : i + step))];
  if (next && next.fid !== state.fid) openFinding(next.fid);
}

/* Werte der Evidenz: URLs (nur http/https) und CVE-Nummern werden verlinkt, Onion-Adressen bewusst nicht. */
const URL_RE = /\bhttps?:\/\/[^\s<>"'„“)]+/g;
const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/g;
const isOnion = (u) => { try { return new URL(u).hostname.toLowerCase().endsWith(".onion"); } catch { return /\.onion\b/i.test(u); } };
function linkify(text) {
  const str = String(text ?? "");
  const parts = [];
  let last = 0;
  const rx = new RegExp(`${URL_RE.source}|${CVE_RE.source}`, "g");
  for (const m of str.matchAll(rx)) {
    parts.push(esc(str.slice(last, m.index)));
    const v = m[0].replace(/[.,;:]+$/, "");
    if (v.startsWith("CVE-")) parts.push(`<a href="https://nvd.nist.gov/vuln/detail/${esc(v)}" target="_blank" rel="noopener noreferrer">${esc(v)}</a>`);
    else if (isOnion(v)) parts.push(`<span class="onion" title="Onion-Adresse – nur isoliert (Tor Browser/Sandbox) öffnen">${esc(v)}</span>`);
    else parts.push(`<a href="${esc(v)}" target="_blank" rel="noopener noreferrer">${esc(v)}</a>`);
    parts.push(esc(m[0].slice(v.length)));
    last = m.index + m[0].length;
  }
  parts.push(esc(str.slice(last)));
  return parts.join("");
}
function evValue(v, depth = 0) {
  if (v === null || v === undefined || v === "") return '<span class="muted">–</span>';
  if (typeof v === "boolean") return v ? "ja" : "nein";
  if (typeof v === "number") return esc(v.toLocaleString("de-DE"));
  if (Array.isArray(v)) {
    if (!v.length) return '<span class="muted">–</span>';
    // Kurze Werte (Ports, Tags …) platzsparend nebeneinander
    if (v.length <= 40 && v.every((x) => typeof x === "number" || (typeof x === "string" && x.length <= 16 && !/\s/.test(x))))
      return `<span class="ev-inline">${v.map((x) => `<span>${linkify(typeof x === "number" ? x : x)}</span>`).join("")}</span>`;
    const LIMIT = 12;
    const item = (x, i) => `<li class="${i >= LIMIT ? "hidden ev-x" : ""}">${typeof x === "object" && x !== null ? evValue(x, depth + 1) : linkify(x)}</li>`;
    return `<ul class="ev-list">${v.map(item).join("")}${v.length > LIMIT ? `<li class="ev-more"><a href="#" data-act="more">+ ${v.length - LIMIT} weitere anzeigen</a></li>` : ""}</ul>`;
  }
  if (typeof v === "object") {
    if (depth > 3) return `<code>${esc(JSON.stringify(v))}</code>`;
    return `<div class="kv ev-kv sub">${Object.entries(v).map(([k, x]) => `<span class="k">${esc(k)}</span><span class="v">${evValue(x, depth + 1)}</span>`).join("")}</div>`;
  }
  const str = String(v);
  return str.length > 60 && /\s/.test(str) && !/^https?:/.test(str) ? `<span class="prose">${linkify(str)}</span>` : linkify(str);
}
function renderFindingDetail(d) {
  const el = $("#finding-detail");
  if (!d) {
    el.classList.remove("open");
    el.innerHTML = `<div class="fd-empty"><div class="t">Kein Finding ausgewählt</div>
      <div class="muted">Wähle links ein Finding, um Evidenz, betroffene Assets und die Empfehlung zur Behebung zu sehen.</div></div>`;
    return;
  }
  const [etype, evalue] = splitId(d.entity_id);
  const ent = d.entity, mi = d.module_info;
  const ev = Object.entries(d.evidence || {});
  const prev = d.history.filter((h) => h.present);
  const hist = !d.history.length ? "erster Scan dieses Ziels"
    : !d.history[0].present ? `<span class="bad">neu</span> seit dem Scan vom ${esc(fmtTs(d.history[0].created))}`
    : `bereits in ${prev.length} von ${d.history.length} früheren Scans, zuerst am ${esc(fmtTs(prev[prev.length - 1].created))}`;
  const section = (title, body, extra = "") => body ? `<section class="fd-sec ${extra}"><h4>${title}</h4>${body}</section>` : "";
  el.innerHTML = `
    <header class="fd-head">
      <div class="fd-top"><span class="sev ${esc(d.severity)}">${esc(SEV_DE[d.severity])}</span><span class="muted">${esc(d.category)}</span>
        <button class="icon-btn" data-act="close" title="Schließen (Esc)" aria-label="Schließen">✕</button></div>
      <h2>${esc(d.title)}</h2>
      <div class="fd-actions">
        <button class="btn sm" data-act="graph" data-id="${esc(d.entity_id)}">Im Graph zeigen</button>
        <button class="btn sm" data-act="asset" data-v="${esc(evalue)}" data-t="${esc(etype)}">In Assets anzeigen</button>
        <button class="btn sm" data-act="copy">Link kopieren</button>
      </div>
    </header>
    ${section("Beschreibung", d.detail ? `<p class="fd-text">${linkify(d.detail)}</p>` : "")}
    ${section("Empfehlung", d.recommendation ? `<p class="fd-text">${esc(d.recommendation)}</p>` : "", "fd-rec")}
    ${section(`Evidenz`, ev.length ? `<div class="kv ev-kv">${ev.map(([k, v]) => `<span class="k">${esc(k)}</span><span class="v">${evValue(v)}</span>`).join("")}</div>`
      : '<div class="muted">Das Modul hat für dieses Finding keine strukturierten Belege gespeichert (Finding aus einem älteren Scan). Rohdaten des Assets siehe unten.</div>')}
    ${section("Details", `<div class="kv">
      <span class="k">Betroffenes Asset</span><span class="v"><span class="muted">${esc(typeLabel(etype))}</span><br><span class="mono">${esc(evalue)}</span>${ent && !ent.in_scope ? ' <span class="badge">außerhalb Scope</span>' : ""}</span>
      <span class="k">Modul</span><span class="v">${esc(mi.title)}${mi.active ? ' <span class="badge active">aktiv</span>' : ""}${mi.description ? `<div class="muted">${esc(mi.description)}</div>` : ""}${mi.notes ? `<div class="muted">${esc(mi.notes)}</div>` : ""}</span>
      <span class="k">Erkannt</span><span class="v">${esc(fmtTs(d.created))}</span>
      <span class="k">Verlauf</span><span class="v">${hist}</span>
      <span class="k">Finding-ID</span><span class="v mono">${esc(d.fid)}</span>
    </div>`)}
    ${section("Referenzen", d.references.length ? `<ul class="fd-links">${d.references.map((r) =>
      `<li><a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.title)}</a></li>`).join("")}</ul>` : "")}
    ${section(`Weitere Findings zu diesem Asset (${d.same_entity.length})`, d.same_entity.length ? `<ul class="fd-mini">${d.same_entity.map((o) =>
      `<li><a href="#" data-fid="${esc(o.fid)}"><span class="dot ${esc(o.severity)}"></span>${esc(o.title)}</a></li>`).join("")}</ul>` : "")}
    ${section(`Verknüpfte Assets (${d.related.length})`, d.related.length ? `<ul class="fd-rel">${d.related.map((r) =>
      `<li><span class="muted">${esc(r.direction === "out" ? r.label : `← ${r.label}`)}</span><a href="#" data-act="graph" data-id="${esc(r.id)}" class="mono ${r.in_scope ? "" : "oos"}">${esc(r.value)}</a><span class="muted">${esc(typeLabel(r.type))}</span></li>`).join("")}</ul>` : "")}
    ${ent ? `<details class="fd-raw"><summary>Rohdaten des Assets</summary><div class="muted">Quelle: ${esc(ent.source || "–")} · Tiefe ${esc(ent.depth)}</div><pre>${esc(JSON.stringify(ent.data, null, 2))}</pre></details>` : ""}`;
  el.scrollTop = 0;
}
async function onDetailClick(e) {
  const fl = e.target.closest("[data-fid]");
  if (fl) { e.preventDefault(); openFinding(fl.dataset.fid); return; }
  const b = e.target.closest("[data-act]");
  if (!b) return;
  e.preventDefault();
  const act = b.dataset.act;
  if (act === "close") closeFinding();
  if (act === "more") { const ul = b.closest("ul"); ul.querySelectorAll(":scope > li.ev-x").forEach((li) => li.classList.remove("hidden", "ev-x")); b.closest("li").remove(); }
  if (act === "graph") showInGraph(b.dataset.id);
  if (act === "asset") { switchTab("assets"); $("#a-q").value = b.dataset.v; $("#a-type").value = ""; $("#a-oos").checked = true; renderAssets(); }
  if (act === "copy") {
    const url = `${location.origin}${location.pathname}#${state.scanId}/finding/${state.fid}`;
    try { await navigator.clipboard.writeText(url); b.textContent = "Kopiert"; } catch { prompt("Link:", url); }
    setTimeout(() => (b.textContent = "Link kopieren"), 1500);
  }
}
async function showInGraph(id) {
  switchTab("graph");
  await state.graphTask;
  let n = state.cy?.$id(id);
  if ((!n || !n.length) && !$("#g-oos").checked) {   // Asset außerhalb Scope → Out-of-Scope einblenden
    $("#g-oos").checked = true;
    await loadGraph(true);
    n = state.cy?.$id(id);
  }
  if (!n || !n.length) { $("#g-info").textContent = "Asset ist im Graphen nicht enthalten (Limit oder außerhalb Scope)"; return; }
  state.cy.elements().unselect();
  n.select();
  state.cy.animate({ center: { eles: n }, zoom: Math.max(state.cy.zoom(), 1.4) }, { duration: 250 });
  n.emit("tap");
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
  if (e.type === "related_domain") p.push(`${d.confidence ?? "?"} % · ${d.status || "Kandidat"}`, ...(d.signals || []).slice(0, 3).map((x) => x.reason));
  if (d.relation) p.push(`${d.relation}${d.country ? ", " + d.country : ""}${d.source ? " · " + d.source : ""}`);
  if (d.cloud) p.push(`${d.cloud.provider}${d.cloud.region ? " " + d.cloud.region : ""}${d.cloud.service ? " · " + d.cloud.service : ""}`);
  if (e.type === "cloud_bucket") p.push(`${d.status} · ${d.attribution}`);
  if (d.owner_match) p.push(`registriert: ${d.netname || ""}`);
  if (d.m365) p.push(`M365-Tenant ${d.m365.tenant_id}${d.m365.brand ? " · " + d.m365.brand : ""}`);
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
  const status = $("#p-status").value;
  const people = state.entities.filter((e) => e.type === "person")
    .filter((p) => (!cat || p.data.role_category === cat) && (!status || pStatus(p) === status)
      && match(p.value, p.data.name, p.data.initials, p.data.role, p.data.role_category, p.data.platform, (p.data.sources || []).join(" ")))
    .sort((a, b) => (pStatus(a) === pStatus(b) ? 0 : pStatus(a) === "confirmed" ? -1 : 1) || ((b.data.confidence ?? 100) - (a.data.confidence ?? 100)));
  const nConf = state.entities.filter((e) => e.type === "person" && pStatus(e) === "confirmed").length;
  $("#cnt-people").textContent = people.length;
  $("#p-thresh").textContent = state.entities.some((e) => e.type === "person" && e.data.confidence !== undefined)
    ? `${nConf} zugeordnet · Zeile anklicken für Belege` : "";
  $("#people-body").innerHTML = people.map((p) => `<tr data-pid="${esc(p.value)}" class="p-row ${p.value === state.pid ? "sel" : ""} ${pStatus(p) === "unconfirmed" ? "unconf" : ""}">
    <td class="val">${esc(personLabel(p))}</td>
    <td><div>${esc(p.data.role_category || "Sonstige")}</div>${p.data.role ? `<div class="muted p-role">${esc(p.data.role)}</div>` : ""}</td>
    <td>${confCell(p)}</td>
    <td class="muted">${esc((p.data.sources || [p.data.platform]).filter(Boolean).join(", "))}</td></tr>`).join("")
    || '<tr><td colspan="4" class="empty">Keine Personen</td></tr>';
  if (state.pid && !people.some((p) => p.value === state.pid)) closePerson();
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

/* ---------- Personen: Zuordnung & Belege ---------- */
const pStatus = (p) => p.data.status || "confirmed";
const personLabel = (p) => p.data.name || `${p.data.initials || "?"} · ${p.value}`;
const EV_KIND = { profile_index: "Suchindex-Profil", imprint: "Impressum", doc_author: "Dokument-Metadaten" };
const DECISION = { confirmed: "zugeordnet", unconfirmed: "unbestätigt", discarded: "verworfen" };
const FLAG_DE = { former: "ehemalig?", homonym_org: "anderes Unternehmen gleichen Namens", other_employer: "anderer Arbeitgeber", education: "nur Ausbildung" };
function confMeter(v) {
  const cls = v >= 60 ? "hi" : v >= 25 ? "mid" : "lo";
  return `<span class="conf ${cls}" title="Konfidenz ${esc(v)} von 100"><span class="conf-bar"><i style="width:${Math.max(0, Math.min(100, v))}%"></i></span><span class="conf-n">${esc(v)}</span></span>`;
}
function confCell(p) {
  if (p.data.confidence === undefined) return '<span class="muted">– (älterer Scan)</span>';
  return `${confMeter(p.data.confidence)} <span class="st ${esc(pStatus(p))}">${esc(DECISION[pStatus(p)])}</span>`;
}
function reasonList(reasons) {
  return `<ul class="reasons">${(reasons || []).map((r) => `<li><span class="pts ${r.points > 0 ? "pos" : r.points < 0 ? "neg" : ""}">${r.points > 0 ? "+" : ""}${esc(r.points)}</span><span>${esc(r.text)}</span></li>`).join("")}</ul>`;
}
async function openPerson(pid) {
  state.pid = pid;
  $$("#people-body tr[data-pid]").forEach((r) => r.classList.toggle("sel", r.dataset.pid === pid));
  const el = $("#person-detail");
  el.classList.add("open");
  $(".p-split").classList.add("open");
  el.innerHTML = '<div class="empty fd-pad">Lade …</div>';
  try {
    const d = await api(`/api/scans/${state.scanId}/people/${encodeURIComponent(pid)}`);
    if (state.pid === pid) renderPersonDetail(d);
  } catch (err) {
    if (state.pid === pid) el.innerHTML = `<div class="fd-pad"><div class="error">${esc(err.message)}</div></div>`;
  }
}
function closePerson() {
  state.pid = null;
  $("#person-detail").classList.remove("open");
  $("#person-detail").innerHTML = "";
  $(".p-split").classList.remove("open");
  $$("#people-body tr.sel").forEach((r) => r.classList.remove("sel"));
}
function renderPersonDetail(d) {
  const p = d.entity, dt = p.data, el = $("#person-detail");
  const evs = [...(dt.evidence || [])].sort((a, b) => (b.confidence || 0) - (a.confidence || 0));
  const st = pStatus(p);
  const section = (title, body, extra = "") => body ? `<section class="fd-sec ${extra}"><h4>${title}</h4>${body}</section>` : "";
  const evCard = (ev) => {
    const where = ev.url ? `<a href="${esc(ev.url)}" target="_blank" rel="noopener noreferrer">${esc(ev.url)}</a>`
      : ev.url_note ? `<span class="muted">${esc(ev.url_note)}</span>` : '<span class="muted">–</span>';
    return `<div class="ev-card">
      <div class="ev-head"><span class="tag">${esc(ev.source || "?")}</span>${EV_KIND[ev.kind] && EV_KIND[ev.kind] !== ev.source ? `<span class="muted">${esc(EV_KIND[ev.kind])}</span>` : ""}
        <span class="ev-right">${ev.confidence !== undefined ? confMeter(ev.confidence) : ""} <span class="st ${esc(ev.decision || "")}">${esc(DECISION[ev.decision] || "")}</span></span></div>
      <div class="kv ev-kv">
        <span class="k">Fundstelle</span><span class="v">${where}</span>
        ${ev.query ? `<span class="k">Suchanfrage</span><span class="v">${esc(ev.query)}</span>` : ""}
        ${ev.title ? `<span class="k">Titel</span><span class="v">${esc(ev.title)}</span>` : ""}
        ${ev.snippet ? `<span class="k">Auszug</span><span class="v prose-v">${esc(ev.snippet)}</span>` : ""}
        ${ev.employer ? `<span class="k">Arbeitgeber laut Treffer</span><span class="v">${esc(ev.employer)}</span>` : ""}
        ${ev.role ? `<span class="k">Rolle</span><span class="v">${esc(ev.role)}</span>` : ev.role_category ? `<span class="k">Rollenkategorie</span><span class="v">${esc(ev.role_category)}</span>` : ""}
        <span class="k">Gefunden</span><span class="v">${esc(ev.seen ? new Date(ev.seen).toLocaleString("de-DE") : "–")} · Modul ${esc(modTitle(ev.module || "").replace(/\s*\(.*\)$/, "") || ev.module || "–")}</span>
        ${(ev.flags || []).length ? `<span class="k">Hinweise</span><span class="v">${ev.flags.map((f) => `<span class="badge warn">${esc(FLAG_DE[f] || f)}</span>`).join(" ")}</span>` : ""}
      </div>
      <details class="ev-why"><summary>Bewertung dieses Belegs</summary>${reasonList(ev.reasons)}</details>
    </div>`;
  };
  el.innerHTML = `
    <header class="fd-head">
      <div class="fd-top"><span class="st ${esc(st)}">${esc(DECISION[st])}</span><span class="muted">${esc(dt.role_category || "Sonstige")}</span>
        <button class="icon-btn" data-act="close" title="Schließen (Esc)" aria-label="Schließen">✕</button></div>
      <h2 class="mono-h">${esc(personLabel(p))}</h2>
      ${dt.confidence !== undefined ? `<div class="p-conf">${confMeter(dt.confidence)}<span class="muted">Zuordnung ab ${esc(d.thresholds.confirm)} · verworfen unter ${esc(d.thresholds.discard)}</span></div>` : ""}
      <div class="fd-actions"><button class="btn sm" data-act="graph" data-id="${esc(p.id)}">Im Graph zeigen</button></div>
    </header>
    ${section(st === "confirmed" ? "Warum zugeordnet" : "Warum unbestätigt", dt.reasons ? reasonList(dt.reasons)
      + `<div class="muted p-sum">Summe: ${esc(dt.confidence)} von 100 · ${esc(dt.evidence_count || evs.length)} Beleg(e) aus ${esc((dt.sources || []).length)} Quelle(n)</div>` : '<div class="muted">Person aus einem älteren Scan – keine Bewertung gespeichert.</div>', st === "confirmed" ? "fd-rec" : "fd-unconf")}
    ${section(`Belege (${evs.length})`, evs.length ? evs.map(evCard).join("") : "")}
    ${section(`Firmen-E-Mail-Adressen (${d.emails.length})`, d.emails.length ? `<ul class="fd-rel">${d.emails.map((e) =>
      `<li><span class="mono">${esc(e.address)}</span><span>${e.leaks.length ? `<span class="bad">${e.leaks.length} Leak(s)</span> <span class="muted">${esc(e.leaks.slice(0, 5).join(", "))}</span>` : '<span class="muted">keine Leaks</span>'}</span><span>${e.infostealer ? `<span class="bad">Infostealer: ${esc(e.infostealer)}</span>` : ""}</span></li>`).join("")}</ul>` : "")}
    ${section(`Verknüpfte Assets (${d.related.length})`, d.related.length ? `<ul class="fd-rel">${d.related.map((r) =>
      `<li><span class="muted">${esc(r.direction === "out" ? r.label : `← ${r.label}`)}</span><a href="#" data-act="graph" data-id="${esc(r.id)}" class="mono">${esc(r.value)}</a><span class="muted">${esc(typeLabel(r.type))}</span></li>`).join("")}</ul>` : "")}
    ${d.names_stored ? "" : '<div class="fd-pad muted p-privacy">Namen sind pseudonymisiert und in Titel/Auszug durch Initialen ersetzt. Profil-URLs werden nicht gespeichert; die Suchanfrage reicht, um den Fund nachzuvollziehen.</div>'}
    <details class="fd-raw"><summary>Rohdaten</summary><pre>${esc(JSON.stringify(dt, null, 2))}</pre></details>`;
  el.scrollTop = 0;
}
function onPersonDetailClick(e) {
  const b = e.target.closest("[data-act]");
  if (!b) return;
  e.preventDefault();
  if (b.dataset.act === "close") closePerson();
  if (b.dataset.act === "graph") showInGraph(b.dataset.id);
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
    if (!state.findings.length) state.findings = await api(`/api/scans/${state.scanId}/findings`);
    const nodeFindings = state.findings.filter((f) => f.entity_id === id).sort(SORTS.sev);
    const d = $("#g-detail");
    d.classList.remove("hidden");
    d.innerHTML = `<b>${esc(state.meta.entity_types[ev.target.data("type")] || "")}</b><div class="val" style="font-family:var(--mono);margin:4px 0 8px">${esc(ent?.value || id)}</div>
      <div class="muted">Quelle: ${esc(ent?.source || "–")} · ${ent?.in_scope ? "im Scope" : "außerhalb Scope"}</div>
      ${nodeFindings.length ? `<div class="g-findings"><b>Findings (${nodeFindings.length})</b><ul class="fd-mini">${nodeFindings.map((f) =>
        `<li><a href="#" data-fid="${esc(f.fid)}"><span class="dot ${esc(f.severity)}"></span>${esc(f.title)}</a></li>`).join("")}</ul></div>` : ""}
      <pre>${esc(JSON.stringify(ent?.data || {}, null, 2))}</pre>`;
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
