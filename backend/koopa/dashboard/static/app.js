// KOOPA dashboard: a dependency-free single-page app on top of the KOOPA REST API.
// Sign-in is either email + password (a session token, sent with X-Workspace) or one or
// more API keys (one per workspace). Both live in this browser's localStorage.

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];
const KEY_STORE = "koopa.apiKey"; // legacy single key, migrated into KEYS_STORE
const SESSION_STORE = "koopa.session"; // {token, user}
const KEYS_STORE = "koopa.keys"; // [{slug, name, key}]
const WS_STORE = "koopa.workspace"; // active workspace slug
const readJson = (k, d) => { try { return JSON.parse(localStorage.getItem(k) || "null") ?? d; } catch { return d; } };
const auth = {
  session: () => readJson(SESSION_STORE, null),
  keys: () => readJson(KEYS_STORE, []),
  saveKeys: (k) => localStorage.setItem(KEYS_STORE, JSON.stringify(k)),
  current: () => localStorage.getItem(WS_STORE) || "",
  workspaces: [], // [{slug, name, role}] shown in the switcher
};
function authHeaders(ws = auth.current()) {
  const s = auth.session();
  if (s) return { Authorization: `Bearer ${s.token}`, "X-Workspace": ws };
  const k = auth.keys().find((x) => x.slug === ws) || auth.keys()[0];
  return { "X-API-Key": k?.key || "" };
}
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const SEV_COLOR = { critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--sev-low)", info: "var(--sev-info)" };
const THEME_STORE = "koopa.theme";
function setTheme(t) { document.documentElement.dataset.theme = t; localStorage.setItem(THEME_STORE, t); }
document.documentElement.dataset.theme = localStorage.getItem(THEME_STORE) || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
const FINDING_STATUSES = ["new", "triaged", "in_progress", "resolved", "false_positive"];
const CASE_STATUSES = ["open", "in_progress", "closed"];
const ASSET_TYPES = ["domain", "brand", "keyword", "phone_number", "mobile_app", "social_account", "email_domain", "ip_range", "person", "vendor"];
const RULE_STATUSES = ["experimental", "test", "stable", "deprecated", "disabled"];

// ------------------------------------------------------------------ helpers

function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}
function fmtDate(v) {
  if (!v) return "—";
  const d = new Date(v);
  return isNaN(d) ? esc(v) : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
function ago(v) {
  if (!v) return "—";
  const s = (Date.now() - new Date(v).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
const label = (s) => esc(String(s ?? "").replace(/[_-]/g, " "));
const sevPill = (s) => `<span class="pill sev-${esc(s)}">${esc(s)}</span>`;
const stPill = (s) => `<span class="pill st st-${esc(s)}">${label(s)}</span>`;
function riskBar(score) {
  const n = Math.max(0, Math.min(100, Number(score) || 0));
  const color = n >= 80 ? SEV_COLOR.critical : n >= 60 ? SEV_COLOR.high : n >= 40 ? SEV_COLOR.medium : SEV_COLOR.low;
  return `<span class="riskbar"><i style="width:${n}%;background:${color}"></i></span><b>${n}</b>`;
}
function options(list, selected, blank) {
  return (blank !== undefined ? `<option value="">${esc(blank)}</option>` : "") +
    list.map((v) => `<option value="${esc(v)}" ${v === selected ? "selected" : ""}>${label(v)}</option>`).join("");
}
function toast(msg, err = false) {
  const t = document.createElement("div");
  t.className = "toast" + (err ? " err" : "");
  t.textContent = msg;
  document.body.append(t);
  setTimeout(() => { t.classList.add("out"); setTimeout(() => t.remove(), reducedMotion() ? 0 : 150); }, err ? 6000 : 3000);
}
function download(name, data, type = "application/json") {
  const blob = new Blob([typeof data === "string" ? data : JSON.stringify(data, null, 2)], { type });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
function busy(btn, on) {
  if (!btn) return;
  if (on) { btn.dataset.text = btn.innerHTML; btn.innerHTML = `<span class="spinner"></span>`; btn.disabled = true; }
  else { btn.innerHTML = btn.dataset.text || btn.innerHTML; btn.disabled = false; }
}
const lines = (text) => text.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
// Counts KPI numbers up once per load; skipped under reduced motion.
function animateCounts(root) {
  if (reducedMotion()) return;
  $$(".stat-tile b, .kpi .value, .kpi > b", root).forEach((b) => {
    const m = b.textContent.trim().match(/^([^\d-]*)(-?[\d,]+(?:\.\d+)?)(.*)$/);
    if (!m) return;
    const [, pre, num, suf] = m;
    const target = parseFloat(num.replace(/,/g, ""));
    if (!isFinite(target) || target === 0) return;
    const decimals = (num.split(".")[1] || "").length;
    const grouped = num.includes(",");
    const fmt = (v) => pre + (grouped ? Math.round(v).toLocaleString() : v.toFixed(decimals)) + suf;
    const start = performance.now(), dur = 520;
    const tick = (now) => {
      if (!b.isConnected) return;
      const p = Math.min(1, (now - start) / dur);
      b.textContent = fmt(target * (1 - Math.pow(1 - p, 3)));
      if (p < 1) requestAnimationFrame(tick);
    };
    b.textContent = fmt(0);
    requestAnimationFrame(tick);
  });
}

// ------------------------------------------------------------------ API

class ApiError extends Error {
  constructor(status, detail) { super(detail); this.status = status; }
}
async function api(path, { method = "GET", body, raw = false, ws } = {}) {
  const headers = authHeaders(ws);
  if (body !== undefined) headers["content-type"] = "application/json";
  // A stuck GET (dropped connection) fails after 60 s instead of leaving the page on its skeleton forever.
  const signal = method === "GET" ? AbortSignal.timeout(60000) : undefined;
  let res;
  try {
    res = await fetch(path, { method, headers, signal, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (e) {
    throw new ApiError(0, e.name === "TimeoutError" ? "The API did not answer in 60 s. Reload the page." : `Network error: ${e.message}`);
  }
  if (res.status === 401) { logout(); throw new ApiError(401, "Signed out: the key or session is no longer valid"); }
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const j = await res.json();
      detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail ?? j);
    } catch { /* not JSON */ }
    throw new ApiError(res.status, `${res.status}: ${detail}`);
  }
  if (raw) return res.text();
  return res.status === 204 ? null : res.json();
}
async function safe(fn, fallback = null) {
  try { return await fn(); } catch (e) { if (e.status !== 401) console.warn(e); return fallback; }
}
// A failed request becomes an Error value, so a card can say it failed instead of passing as empty.
const attempt = (fn) => fn().catch((e) => { if (e.status === 401) throw e; return e instanceof Error ? e : new Error(String(e)); });
const failed = (x) => x instanceof Error;
async function apiUpload(path, file) {
  const res = await fetch(path, { method: "POST", headers: authHeaders(), body: file });
  if (res.status === 401) { logout(); throw new ApiError(401, "Invalid or missing API key"); }
  if (!res.ok) {
    let detail = res.statusText;
    try { const j = await res.json(); detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail ?? j); } catch { /* not JSON */ }
    throw new ApiError(res.status, `${res.status}: ${detail}`);
  }
  return res.json();
}
const failHtml = (err, retry = true) => `<div class="fail" role="alert"><p><b>This didn't load.</b> Check that the API is running, then try again.</p>${err?.message ? `<p class="muted small mono">${esc(err.message)}</p>` : ""}${retry ? `<button type="button" class="ghost small" data-retry>Retry</button>` : ""}</div>`;
const emptyHtml = (text, action) => `<div class="empty"><p>${text}</p>${action ? `<a class="btn ghost" href="${action[1]}">${esc(action[0])}</a>` : ""}</div>`;
const skel = (rows = 4) => `<div class="skel" aria-busy="true" aria-label="Loading">${"<i></i>".repeat(rows)}</div>`;
const pageSkel = () => `<div class="skel-page" aria-busy="true" aria-label="Loading"><i class="h"></i><div class="skel-row"><i></i><i></i><i></i><i></i></div><div class="card">${skel(6)}</div></div>`;
const COLLECTORS = ["Open collectors", "#/collectors"];

// ------------------------------------------------------------------ icons

const ICON = {
  overview: "M4 13h6V4H4zM14 20h6v-9h-6zM14 4h6v4h-6zM4 20h6v-3H4z",
  findings: "M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13zM20 20l-4.8-4.8",
  cases: "M4 7h16v12H4zM9 7V5h6v2",
  takedowns: "M5 12l4 4 10-10",
  graph: "M6 8a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM18 10a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM12 20a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM8 6.3l8 1.4M7 8l4 8M17 10l-4 6",
  patterns: "M4 6h16M4 12h10M4 18h7M17 12l3 3-3 3",
  news: "M4 5h16v14H4zM8 9h8M8 13h8M8 17h5",
  setup: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4",
  exposure: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z",
  identity: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21c1-4 4.5-6 8-6s7 2 8 6",
  darkweb: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
  surface: "M4 6h16v5H4zM4 13h16v5H4zM7 8.5h.01M7 15.5h.01",
  fraud: "M7 3h10v18H7zM11 18h2",
  analyst: "M4 19V5M4 19h16M8 15l4-4 3 3 5-6",
  detection: "M12 4v3M12 17v3M4 12h3M17 12h3M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
  aithreats: "M8 8h8v8H8zM10 4v4M14 4v4M10 16v4M14 16v4M4 10h4M4 14h4M16 10h4M16 14h4",
  assets: "M4 7l8-4 8 4-8 4zM4 12l8 4 8-4M4 17l8 4 8-4",
  collectors: "M12 3v12M7 10l5 5 5-5M5 21h14",
  alerts: "M6 16V11a6 6 0 0 1 12 0v5l2 2H4zM10 21h4",
  sharing: "M18 8a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 22a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM8.6 13.5l6.8 4M15.4 6.5l-6.8 4",
  search: "M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13zM20 20l-4.8-4.8",
  out: "M14 4h5v16h-5M10 8l-4 4 4 4M6 12h10",
  workspaces: "M3 7h7v7H3zM14 7h7v7h-7zM8.5 17h7v4h-7zM6.5 14v3h11v-3",
  team: "M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM2.5 20c.8-3.6 3.4-5.5 6.5-5.5s5.7 1.9 6.5 5.5M16 4.5a3.5 3.5 0 0 1 0 6.5M18 14.8c1.9.7 3.1 2.4 3.5 5.2",
  theme: "M12 3a9 9 0 1 0 9 9 7 7 0 0 1-9-9z",
  menu: "M4 5h16M4 12h16M4 19h16",
  star: "m12 3 2.7 5.5 6 .9-4.3 4.2 1 6-5.4-2.9L6.6 19.6l1-6L3.3 9.4l6-.9z",
  chev: "m9 6 6 6-6 6",
  trendup: "M3 14l5-5 3 3 5-6M12 6h4v4",
  trenddown: "M3 6l5 5 3-3 5 6M12 14h4v-4",
};
const icon = (n) => `<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="${ICON[n]}"/></svg>`;

const PAGES = [
  { group: "Monitor" },
  { id: "overview", title: "Overview", render: pageOverview },
  { id: "findings", title: "Findings", render: pageFindings },
  { id: "patterns", title: "Patterns", render: pagePatterns },
  { id: "cases", title: "Cases", render: pageCases },
  { id: "takedowns", title: "Takedowns", render: pageTakedowns },
  { id: "graph", title: "Campaign Graph", render: pageGraph },
  { group: "Threat Modules" },
  { id: "brand", title: "Brand & Fraud", icon: "exposure", subs: [
    { id: "exposure", title: "Brand Protection", render: pageExposure },
    { id: "news", title: "News & Mentions", render: pageNews },
    { id: "fraud", title: "Fraud", render: pageFraud },
  ] },
  { id: "leaks", title: "Dark Web & Leaks", icon: "darkweb", subs: [
    { id: "darkweb", title: "Dark Web", render: pageDarkWeb },
    { id: "identity", title: "Identity", render: pageIdentity },
  ] },
  { id: "surface", title: "Attack Surface", render: pageSurface },
  { id: "aithreats", title: "AI Threats", render: pageAIThreats },
  { group: "Intelligence" },
  { id: "analyst", title: "AI Analyst", render: pageAnalyst },
  { id: "detection", title: "Detection", render: pageDetection },
  { group: "Setup" },
  { id: "workspaces", title: "Workspaces", render: pageWorkspaces },
  { id: "team", title: "Workspace & Team", render: pageTeam },
  { id: "setup", title: "Brand Setup", render: pageSetup },
  { id: "assets", title: "Assets", render: pageAssets },
  { id: "collectors", title: "Collectors", render: pageCollectors },
  { id: "alerts", title: "Alerts", render: pageAlerts },
  { id: "sharing", title: "Sharing", render: pageSharing },
];

// ------------------------------------------------------------------ shell & routing

function logout() {
  const sess = auth.session();
  if (sess) fetch("/v1/auth/logout", { method: "POST", headers: { Authorization: `Bearer ${sess.token}` } }).catch(() => {});
  for (const k of [SESSION_STORE, KEYS_STORE, KEY_STORE, WS_STORE]) localStorage.removeItem(k);
  auth.workspaces = [];
  renderLogin();
}

function renderLogin(error = "", mode = "password") {
  const pw = mode === "password";
  $("#root").innerHTML = `
    <div class="login">
      <form class="card" id="loginForm">
        <div class="brand"><b>KOOPA</b><span>Unified external threat intelligence</span></div>
        <h1>Sign in</h1>
        ${pw ? `<label for="email">Email</label>
        <input id="email" type="email" autocomplete="username" required>
        <label for="pw">Password</label>
        <input id="pw" type="password" autocomplete="current-password" required>`
        : `<p class="muted">Enter an API key created with <code>koopa create-api-key</code>. Each key opens one workspace; add more keys later from Workspaces.</p>
        <label for="key">API key</label>
        <input id="key" type="password" autocomplete="off" placeholder="kpa_…" required>`}
        ${error ? `<div class="banner" role="alert">${esc(error)}</div>` : ""}
        <button type="submit">Sign in</button>
        <button type="button" class="ghost" id="loginMode" style="width:100%;justify-content:center;margin-top:8px">${pw ? "Use an API key instead" : "Use email and password"}</button>
      </form>
    </div>`;
  $("#loginMode").onclick = () => renderLogin("", pw ? "key" : "password");
  $("#loginForm").onsubmit = async (e) => {
    e.preventDefault();
    const btn = $("button[type=submit]", e.target);
    busy(btn, true);
    try {
      if (pw) {
        const res = await fetch("/v1/auth/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: $("#email").value.trim(), password: $("#pw").value }) });
        const j = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(res.status === 401 ? "Wrong email or password." : j.detail || res.statusText);
        localStorage.setItem(SESSION_STORE, JSON.stringify({ token: j.token, user: j.user }));
        return j.user.must_change_password ? renderChangePassword() : boot();
      }
      await addKey($("#key").value.trim());
      boot();
    } catch (err) {
      renderLogin(err.message, mode);
    }
  };
}

// Check an API key, then keep it in the key list (one entry per workspace).
async function addKey(key) {
  const res = await fetch("/v1/workspace", { headers: { "X-API-Key": key } });
  if (!res.ok) throw new Error(res.status === 401 ? "That API key is not valid." : `${res.status}: ${res.statusText}`);
  const ws = await res.json();
  auth.saveKeys([...auth.keys().filter((k) => k.slug !== ws.slug), { slug: ws.slug, name: ws.name, key }]);
  localStorage.setItem(WS_STORE, ws.slug);
  return ws;
}

function renderChangePassword() {
  $("#root").innerHTML = `
    <div class="login">
      <form class="card" id="pwForm">
        <div class="brand"><b>KOOPA</b><span>Unified external threat intelligence</span></div>
        <h1>Choose a new password</h1>
        <p class="muted">You signed in with a temporary password. Pick your own (at least 10 characters).</p>
        <label for="cur">Temporary password</label><input id="cur" type="password" autocomplete="current-password" required>
        <label for="npw">New password</label><input id="npw" type="password" autocomplete="new-password" minlength="10" required>
        <div id="pwErr"></div>
        <button type="submit">Save and continue</button>
      </form>
    </div>`;
  $("#pwForm").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await changePassword($("#cur").value, $("#npw").value);
      boot();
    } catch (err) { $("#pwErr").innerHTML = `<div class="banner" role="alert">${esc(err.message)}</div>`; }
  };
}

async function changePassword(current, next) {
  const s = auth.session();
  const res = await fetch("/v1/auth/password", { method: "POST", headers: { Authorization: `Bearer ${s.token}`, "content-type": "application/json" }, body: JSON.stringify({ current_password: current, new_password: next }) });
  if (!res.ok) { const j = await res.json().catch(() => ({})); throw new Error(typeof j.detail === "string" ? j.detail : "Password not changed (at least 10 characters)"); }
  localStorage.setItem(SESSION_STORE, JSON.stringify({ ...s, user: { ...s.user, must_change_password: false } }));
}

// Load the workspaces this browser can open, pick the active one, then draw the app.
async function boot() {
  const legacy = localStorage.getItem(KEY_STORE);
  if (legacy && !auth.keys().length) { try { await addKey(legacy); } catch { /* dropped below */ } }
  localStorage.removeItem(KEY_STORE);
  const sess = auth.session();
  if (sess) {
    const res = await fetch("/v1/auth/me", { headers: { Authorization: `Bearer ${sess.token}` } }).catch(() => null);
    if (!res || res.status === 401) return logout();
    const me = await res.json();
    localStorage.setItem(SESSION_STORE, JSON.stringify({ ...sess, user: me.user }));
    if (me.user.must_change_password) return renderChangePassword();
    auth.workspaces = me.workspaces;
  } else {
    auth.workspaces = auth.keys().map((k) => ({ slug: k.slug, name: k.name, role: "" }));
    if (!auth.workspaces.length) return renderLogin();
  }
  if (!auth.workspaces.some((w) => w.slug === auth.current())) localStorage.setItem(WS_STORE, auth.workspaces[0]?.slug || "");
  if (!auth.workspaces.length && !sess?.user?.is_platform_admin) return renderLogin("Your account is not in any workspace yet. Ask a workspace admin to add you.");
  if (!auth.workspaces.length) location.hash = "#/workspaces";
  start();
}

function switchWorkspace(slug) {
  localStorage.setItem(WS_STORE, slug);
  location.hash = "#/overview";
  start();
}

const MODULE_ICON = { brand: "exposure", identity: "identity", darkweb: "darkweb", surface: "surface", fraud: "fraud", ai_threats: "aithreats", core: "findings" };
const SEV_LETTER = { critical: "C", high: "H", medium: "M", low: "L", info: "I" };
const railRow = (href, lead, title, sub, attrs = "") =>
  `<li><a class="rail-item" href="${href}" ${attrs} title="${esc(title)}">${lead}<span class="rail-txt"><span class="rail-t">${esc(title)}</span>${sub ? `<span class="rail-s">${esc(sub)}</span>` : ""}</span></a></li>`;

// Right rail: real KOOPA data in the SnowUI Notifications / Activities / Contacts layout.
async function loadRail() {
  const rail = $("#rail");
  if (!rail) return;
  const [findings, people] = await Promise.all([
    attempt(() => api("/v1/findings?limit=20")),
    attempt(() => api("/v1/identity/people?limit=6")),
  ]);
  const items = failed(findings) ? [] : (findings.items || []);
  const notes = [...items].sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0)).slice(0, 4);
  const acts = [...items].sort((a, b) => new Date(b.last_seen) - new Date(a.last_seen)).slice(0, 5);
  const ppl = failed(people) ? [] : (people.items || []);
  const noteHtml = notes.map((f) => railRow("#", `<span class="rail-ico">${icon(MODULE_ICON[f.module] || "findings")}</span>`, f.title, ago(f.last_seen), `data-finding="${esc(f.id)}"`)).join("");
  const actHtml = acts.map((f) => railRow("#", `<span class="rail-ava ava-${esc(f.severity)}">${SEV_LETTER[f.severity] || "•"}</span>`, f.title, ago(f.last_seen), `data-finding="${esc(f.id)}"`)).join("");
  const pplHtml = ppl.map((p) => {
    const name = p.display || (p.person_key || "Identity").slice(0, 12);
    const initial = (name.replace(/[^A-Za-z0-9]/g, "").slice(0, 1) || "•").toUpperCase();
    return railRow("#/leaks?sub=identity", `<span class="rail-ava">${esc(initial)}</span>`, name);
  }).join("");
  rail.innerHTML = `
    <section class="rail-sec"><h2>Notifications</h2>${noteHtml ? `<ul class="rail-list">${noteHtml}</ul>` : `<p class="rail-empty">${failed(findings) ? "Findings didn't load." : "No findings yet."}</p>`}</section>
    <section class="rail-sec"><h2>Activities</h2>${actHtml ? `<ul class="rail-list">${actHtml}</ul>` : `<p class="rail-empty">${failed(findings) ? "Findings didn't load." : "No activity yet."}</p>`}</section>
    <section class="rail-sec rail-contacts"><h2>Contacts</h2>${pplHtml ? `<ul class="rail-list">${pplHtml}</ul>` : `<p class="rail-empty">${failed(people) ? "Identity data didn't load." : "No exposed people yet."}</p>`}</section>`;
  bindFindingLinks(rail);
}

function start() {
  let group = "";
  const nav = PAGES.map((p) => p.group ? ((group = p.group), `<h2>${p.group}</h2>`) :
    `<a href="#/${p.id}" data-page="${p.id}" data-group="${group}" title="${p.title}"><span class="chev" aria-hidden="true">›</span>${icon(p.icon || p.id)}<span>${p.title}</span></a>`).join("");
  $("#root").innerHTML = `
    <a class="skip" href="#" id="skip">Skip to content</a>
    <div class="shell">
      <aside class="side" id="side" aria-label="Primary">
        <div class="ws"><span class="mark" aria-hidden="true">K</span><b>KOOPA</b></div>
        <div class="ws-switch">
          <label for="wsSel" class="sr-only">Workspace</label>
          <select id="wsSel" title="Switch workspace">${auth.workspaces.map((w) => `<option value="${esc(w.slug)}" ${w.slug === auth.current() ? "selected" : ""}>${esc(w.name)}</option>`).join("")}<option value="__manage">All workspaces…</option></select>
        </div>
        <nav class="nav">${nav}</nav>
        <div class="side-foot"><span class="health" id="health">Checking API…</span></div>
      </aside>
      <div class="content">
        <header class="top">
          <button class="menu-btn icon-btn" id="menuBtn" type="button" aria-controls="side" aria-expanded="false" aria-label="Menu">${icon("menu")}</button>
          <span class="top-star" aria-hidden="true">${icon("star")}</span>
          <div class="crumb" id="crumb"></div>
          <button class="search" id="jump" type="button" aria-label="Search pages and findings (Ctrl K)">${icon("search")}<span>Search</span><kbd>Ctrl K</kbd></button>
          <button class="icon-btn" id="theme" type="button" aria-label="Dark mode" title="Dark mode">${icon("theme")}<span class="sr-only">Dark mode</span></button>
          <button class="icon-btn" id="logout" type="button" aria-label="Sign out" title="Sign out">${icon("out")}</button>
        </header>
        <div class="offline" id="offline" role="status" hidden>Can't reach the KOOPA API. Checking again every 30 seconds; what's on screen may be out of date.</div>
        <main class="main" id="page" tabindex="-1"></main>
      </div>
      <aside class="rail" id="rail" aria-label="Workspace activity"></aside>
      <div class="side-scrim" id="sideScrim" hidden></div>
    </div>
    <dialog class="palette" id="palette" aria-label="Jump to">
      <form method="dialog"><input id="pq" autocomplete="off" placeholder="Overview, findings, assets" aria-label="Page or search"></form>
      <ul id="pl" role="listbox"></ul>
    </dialog>`;
  $("#logout").onclick = logout;
  $("#wsSel").onchange = (e) => {
    if (e.target.value === "__manage") { e.target.value = auth.current(); location.hash = "#/workspaces"; return; }
    switchWorkspace(e.target.value);
  };
  $("#skip").onclick = (e) => { e.preventDefault(); $("#page").focus(); };
  const menu = $("#menuBtn"), scrim = $("#sideScrim"), narrow = matchMedia("(max-width: 960px)");
  // Off-canvas sidebar stays out of the tab order and the accessibility tree until opened.
  const setMenu = (open) => {
    document.body.classList.toggle("nav-open", open);
    $("#side").inert = narrow.matches && !open;
    menu.setAttribute("aria-expanded", String(open));
    scrim.hidden = !open;
    if (open) $(".nav a[aria-current]")?.focus();
  };
  setMenu(false);
  narrow.onchange = () => setMenu(false);
  menu.onclick = () => setMenu(!document.body.classList.contains("nav-open"));
  scrim.onclick = () => { setMenu(false); menu.focus(); };
  $(".nav").addEventListener("click", (e) => { if (e.target.closest("a")) setMenu(false); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && document.body.classList.contains("nav-open")) { setMenu(false); menu.focus(); } });
  const themeBtn = $("#theme");
  const themeLabel = () => {
    const t = document.documentElement.dataset.theme === "dark" ? "Light mode" : "Dark mode";
    $("span", themeBtn).textContent = t;
    themeBtn.setAttribute("aria-label", t);
    themeBtn.title = t;
  };
  themeLabel();
  themeBtn.onclick = () => { setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"); themeLabel(); };
  bindPalette();
  const health = async () => {
    const r = await attempt(() => api("/ready"));
    const h = $("#health");
    if (!h) return;
    const up = !failed(r);
    h.textContent = up ? "API online" : r.status ? "API not ready" : "API offline";
    h.classList.toggle("up", up);
    h.classList.toggle("down", !up);
    $("#offline").hidden = up;
  };
  health();
  clearInterval(window.koopaHealth);
  window.koopaHealth = setInterval(health, 30000);
  window.ononline = window.onoffline = health;
  $("#page").addEventListener("click", (e) => {
    if (e.target.closest("[data-retry]")) return route();
    const tab = e.target.closest(".tabs [data-tab]");
    if (tab) setHashParams({ tab: tab.dataset.tab });
  });
  window.onhashchange = route;
  route();
  loadRail().catch(() => {});
}

// Keeps view state (filters, page, tab) in the hash without re-rendering.
function setHashParams(changes) {
  const [path, query] = location.hash.split("?");
  const qs = new URLSearchParams(query || "");
  for (const [k, v] of Object.entries(changes)) { if (v === "" || v == null || v === 0) qs.delete(k); else qs.set(k, v); }
  history.replaceState(null, "", `${path || "#/overview"}${qs.toString() ? "?" + qs : ""}`);
}

// Findings first seen after the previous page load, and KPI values changed since, glow once.
let lastLoad = null, prevLoad = null;
const kpiPrev = {};
const isFresh = (f) => prevLoad != null && new Date(f.first_seen) > prevLoad;
function markFreshKpis(el, pageId) {
  $$(".kpi, .stat-tile", el).forEach((k) => {
    const b = $("b", k), key = pageId + "|" + ($("span", k)?.textContent || "");
    if (!b) return;
    if (key in kpiPrev && kpiPrev[key] !== b.textContent) b.classList.add("fresh", "keep-motion");
    kpiPrev[key] = b.textContent;
  });
}

async function route() {
  prevLoad = lastLoad; lastLoad = Date.now();
  const id = (location.hash.replace(/^#\//, "").split("?")[0]) || "overview";
  // Old bookmarks of pages that became sub-tabs (#/fraud) go to their merged page.
  const parent = PAGES.find((p) => p.subs?.some((s) => s.id === id));
  if (parent) { const q = location.hash.split("?")[1]; return location.replace(`#/${parent.id}?sub=${id}${q ? "&" + q : ""}`); }
  const page = PAGES.find((p) => p.id === id) || PAGES[1];
  let current;
  $$(".nav a").forEach((a) => { const on = a.dataset.page === page.id; if (on) { a.setAttribute("aria-current", "page"); current = a; } else a.removeAttribute("aria-current"); });
  $("#crumb").innerHTML = `${esc(current?.dataset.group || "")} <i>/</i> <b>${esc(page.title)}</b>`;
  document.body.dataset.page = page.id;
  document.title = `${page.title} - KOOPA`;
  const el = $("#page");
  el.innerHTML = pageSkel();
  closeDrawer(true);
  try {
    await (page.subs ? renderSubs(page, el) : page.render(el));
    labelFields(el);
    markFreshKpis(el, page.id);
    animateCounts(el);
    $$(":scope > *", el).forEach((c, i) => c.style.setProperty("--i", Math.min(i, 8)));
    el.classList.toggle("settle", false); void el.offsetWidth; el.classList.add("settle");
    const tab = new URLSearchParams(location.hash.split("?")[1] || "").get("tab");
    if (tab) $(`.tabs [data-tab="${CSS.escape(tab)}"]`, el)?.click();
  } catch (e) {
    if (e.status !== 401) el.innerHTML = `<div class="card">${failHtml(e)}</div>`;
  }
}

// A merged menu entry: the old pages as tabs above, the chosen one (?sub=) rendered below.
async function renderSubs(page, el) {
  const want = new URLSearchParams(location.hash.split("?")[1] || "").get("sub");
  const cur = page.subs.find((s) => s.id === want) || page.subs[0];
  el.innerHTML = `<div class="tabs" role="tablist" aria-label="${esc(page.title)}">${page.subs.map((s) =>
    `<button type="button" role="tab" data-sub="${s.id}" aria-selected="${s === cur}" class="${s === cur ? "on" : ""}">${esc(s.title)}</button>`).join("")}</div><div></div>`;
  $$("[data-sub]", el).forEach((b) => { b.onclick = () => { location.hash = `#/${page.id}?sub=${b.dataset.sub}`; }; });
  document.title = `${cur.title} - KOOPA`;
  const body = el.lastElementChild;
  // Keep the tabs when one sub-page fails, so the others stay reachable.
  try { await cur.render(body); } catch (e) { if (e.status === 401) throw e; body.innerHTML = `<div class="card">${failHtml(e)}</div>`; }
}

function bindPalette() {
  const dlg = $("#palette"), q = $("#pq"), list = $("#pl");
  let items = [], sel = 0;
  const draw = () => {
    const t = q.value.trim().toLowerCase();
    items = PAGES.flatMap((p) => p.subs ? p.subs.map((s) => ({ ...s, go: `#/${p.id}?sub=${s.id}` })) : p.id ? [{ ...p, go: `#/${p.id}` }] : [])
      .filter((p) => !t || p.title.toLowerCase().includes(t)).map((p) => ({ text: p.title, hint: "Page", go: p.go }));
    if (t) items.push({ text: `Search findings for "${q.value.trim()}"`, hint: "Findings", go: `#/findings?q=${encodeURIComponent(q.value.trim())}` });
    sel = Math.min(sel, items.length - 1);
    list.innerHTML = items.map((x, i) => `<li role="option" aria-selected="${i === sel}" data-i="${i}">${esc(x.text)}<small>${x.hint}</small></li>`).join("");
  };
  const go = (i) => { if (!items[i]) return; dlg.close(); location.hash = items[i].go; };
  const open = () => { q.value = ""; sel = 0; draw(); dlg.showModal(); q.focus(); };
  $("#jump").onclick = open;
  document.addEventListener("keydown", (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); dlg.open ? dlg.close() : open(); } });
  q.oninput = () => { sel = 0; draw(); };
  q.onkeydown = (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); sel = Math.min(items.length - 1, sel + 1); draw(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); sel = Math.max(0, sel - 1); draw(); }
    else if (e.key === "Enter") { e.preventDefault(); go(sel); }
  };
  list.onclick = (e) => { const li = e.target.closest("[data-i]"); if (li) go(Number(li.dataset.i)); };
  dlg.onclick = (e) => { if (e.target === dlg) dlg.close(); };
}

function header(title, sub = "", actions = "") {
  return `<div class="topbar"><div><h1>${esc(title)}</h1><div class="muted">${sub}</div></div><div class="row">${actions}</div></div>`;
}

// Every table scrolls inside its own strip, so wide data never spills past (and gets clipped by) its card.
new MutationObserver(() => {
  for (const t of document.querySelectorAll("table:not(.tbl-wrap > table)")) {
    const wrap = document.createElement("div");
    wrap.className = "tbl-wrap";
    t.before(wrap);
    wrap.append(t);
  }
}).observe(document.body, { childList: true, subtree: true });

function openDrawer(title, bodyHtml, sub = "") {
  closeDrawer(true);
  const ov = document.createElement("div");
  ov.className = "overlay";
  ov.onclick = closeDrawer;
  const d = document.createElement("aside");
  d.className = "drawer";
  d.innerHTML = `<header><div><h2>${title}</h2><div class="muted small">${sub}</div></div><button class="x" aria-label="Close">×</button></header><div class="body">${bodyHtml}</div>`;
  $(".x", d).onclick = closeDrawer;
  document.body.append(ov, d);
  setTimeout(() => labelFields(d));
  return $(".body", d);
}
// Ties each visible label to the control after it, and names controls that only had a placeholder.
let fieldSeq = 0;
function labelFields(root) {
  $$("label:not([for]):not(.check)", root).forEach((l) => {
    const c = l.nextElementSibling;
    if (c && /^(INPUT|SELECT|TEXTAREA)$/.test(c.tagName) && !l.contains(c)) { c.id ||= `fld${++fieldSeq}`; l.htmlFor = c.id; }
  });
  $$("input:not([type=hidden]):not([type=checkbox]), select, textarea", root).forEach((c) => {
    if (!c.labels?.length && !c.getAttribute("aria-label")) c.setAttribute("aria-label", c.placeholder || c.name.replace(/_/g, " "));
  });
}
function closeDrawer(instant = false) {
  const els = $$(".overlay, .drawer");
  if (instant || reducedMotion()) { els.forEach((x) => x.remove()); return; }
  els.forEach((x) => {
    if (x.classList.contains("closing")) return;
    x.classList.add("closing");
    setTimeout(() => x.remove(), 160);
  });
}
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

// ------------------------------------------------------------------ charts

function bars(data, colors = {}) {
  const max = Math.max(1, ...Object.values(data));
  return `<div class="bars">${Object.entries(data).map(([k, v]) => `
    <div class="bar"><span>${label(k)}</span><div class="track"><div class="fill" style="width:${(100 * v) / max}%;background:${colors[k] || "var(--color-cool)"}"></div></div><span class="n">${v}</span></div>`).join("")}</div>`;
}
function donut(data, colors) {
  const entries = Object.entries(data);
  const total = entries.reduce((a, [, v]) => a + v, 0);
  const r = 44, c = 2 * Math.PI * r, gap = 3;
  let acc = 0;
  const arcs = entries.filter(([, v]) => v > 0).map(([k, v]) => {
    const len = (v / total) * c, dash = Math.max(0.5, len - gap);
    const s = `<circle class="arc" data-k="${esc(k)}" r="${r}" cx="60" cy="60" fill="none" stroke="${colors[k]}" stroke-width="15" stroke-dasharray="${dash} ${c - dash}" stroke-dashoffset="${-acc}" transform="rotate(-90 60 60)"/>`;
    acc += len;
    return s;
  }).join("");
  const labelText = entries.map(([k, v]) => `${label(k)} ${total ? Math.round((v / total) * 100) : 0}%`).join(", ");
  return `<div class="donut"><svg width="128" height="128" viewBox="0 0 120 120" role="img" aria-label="${esc(labelText)}"><circle class="ring" r="${r}" cx="60" cy="60" fill="none" stroke-width="15"/>${arcs}</svg>
    <div class="legend">${entries.map(([k, v]) => `<div data-k="${esc(k)}"><i style="background:${colors[k]}"></i><span>${label(k)}</span><b>${total ? ((v / total) * 100).toFixed(1) : "0.0"}%</b></div>`).join("")}</div></div>`;
}

// ------------------------------------------------------------------ Overview

const STAT_COLOR = { critical: "var(--chart-3)", high: "var(--chart-4)", medium: "var(--chart-5)", low: "var(--chart-2)", info: "var(--chart-1)" };
const STATUS_COLOR = { new: "var(--chart-3)", triaged: "var(--chart-4)", in_progress: "var(--chart-5)", resolved: "var(--chart-6)", false_positive: "var(--chart-1)" };
const TREND_DAYS = 30;
function niceMax(v) {
  if (v <= 30) return Math.ceil(v / 3) * 3;
  const pow = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (m * pow >= v) return m * pow;
  return 10 * pow;
}
const axisNum = (n) => (n >= 1000 ? Math.round(n / 100) / 10 + "K" : String(Math.round(n)));
function smoothPath(pts) {
  if (!pts.length) return "";
  let d = `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[i - 1] || pts[i], p1 = pts[i], p2 = pts[i + 1], p3 = pts[i + 2] || p2;
    // Clamp control points between the two ends so the curve never overshoots (no dip below 0).
    const lo = Math.min(p1[1], p2[1]), hi = Math.max(p1[1], p2[1]), clampY = (y) => Math.min(hi, Math.max(lo, y));
    const c1x = p1[0] + (p2[0] - p0[0]) / 6, c1y = clampY(p1[1] + (p2[1] - p0[1]) / 6);
    const c2x = p2[0] - (p3[0] - p1[0]) / 6, c2y = clampY(p2[1] - (p3[1] - p1[1]) / 6);
    d += ` C${c1x.toFixed(1)},${c1y.toFixed(1)} ${c2x.toFixed(1)},${c2y.toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`;
  }
  return d;
}
// SnowUI line chart: solid primary line with a soft area fill, dotted comparison line, hover crosshair.
const OV = { W: 600, H: 216, L: 36, R: 10, T: 12, B: 28 };
function lineChart(labels, a, b) {
  const { W, H, L, R, T, B } = OV;
  const max = niceMax(Math.max(1, ...a, ...b));
  const stepX = (W - L - R) / Math.max(1, labels.length - 1);
  const px = (i) => L + i * stepX, py = (v) => T + (H - T - B) * (1 - v / max);
  const ptsA = a.map((v, i) => [px(i), py(v)]), ptsB = b.map((v, i) => [px(i), py(v)]);
  const dA = smoothPath(ptsA), dB = smoothPath(ptsB);
  const area = `${dA} L${px(a.length - 1).toFixed(1)},${(H - B).toFixed(1)} L${L.toFixed(1)},${(H - B).toFixed(1)} Z`;
  const ticks = [0, 1 / 3, 2 / 3, 1].map((f) => `<text class="ov-tick" x="0" y="${(py(max * f) + 4).toFixed(1)}">${axisNum(max * f)}</text>`).join("");
  // Show about 6 date labels, always including the last (today); the tooltip names every day.
  const every = Math.max(1, Math.ceil(labels.length / 6));
  const xl = labels.map((l, i) => (labels.length - 1 - i) % every ? "" : `<text class="ov-tick" x="${px(i).toFixed(1)}" y="${H - 6}" text-anchor="${i === labels.length - 1 ? "end" : "middle"}">${esc(l)}</text>`).join("");
  return `<svg class="ov-line" viewBox="0 0 ${W} ${H}" role="img" aria-label="Findings trend over the last ${labels.length} days">
    <defs><linearGradient id="ovgrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--color-ink)" stop-opacity="0.16"/><stop offset="1" stop-color="var(--color-ink)" stop-opacity="0"/></linearGradient></defs>
    ${ticks}${xl}
    <path class="ov-area" d="${area}" fill="url(#ovgrad)"/>
    <path class="ov-line-b" d="${dB}" fill="none" stroke="var(--chart-1)" stroke-width="1.3" stroke-dasharray="2 4" stroke-linecap="round"/>
    <path class="ov-line-a" d="${dA}" pathLength="1" fill="none" stroke="var(--color-ink)" stroke-width="1.5" stroke-linejoin="round" stroke-linecap="round"/>
    <g class="ov-hover" aria-hidden="true">
      <line class="ov-hover-line" x1="0" x2="0" y1="${T}" y2="${H - B}"/>
      <circle class="ov-hover-dot dot-b" r="3"/>
      <circle class="ov-hover-dot dot-a" r="3.5"/>
    </g>
  </svg><div class="ov-tip" hidden></div>`;
}
function vbars(data, colors) {
  const entries = Object.entries(data);
  const top = niceMax(Math.max(1, ...entries.map(([, v]) => v)));
  const aria = entries.map(([k, v]) => `${label(k)} ${v}`).join(", ");
  return `<div class="vbars" role="img" aria-label="${esc(aria)}">
    <div class="vaxis" aria-hidden="true"><span>${axisNum(top)}</span><span>${axisNum((top * 2) / 3)}</span><span>${axisNum(top / 3)}</span><span>0</span></div>
    <div class="vcols">${entries.map(([k, v], i) => `<div class="vcol" data-v="${esc(label(k))}: ${v}"><div class="vslot"><i style="--h:${v > 0 ? Math.max(0.03, v / top).toFixed(3) : 0};--i:${i};background:${colors[k] || "var(--chart-1)"}" title="${esc(label(k))}: ${v}"></i></div><span class="vname">${label(k)}</span></div>`).join("")}</div>
  </div>`;
}
function dayBuckets(items) {
  // One bucket per local calendar day, oldest first, today last (setDate handles DST and month ends).
  const buckets = Array.from({ length: TREND_DAYS }, (_, i) => {
    const s = new Date(); s.setHours(0, 0, 0, 0); s.setDate(s.getDate() - (TREND_DAYS - 1 - i));
    const e = new Date(s); e.setDate(e.getDate() + 1);
    return { start: s.getTime(), end: e.getTime(), all: 0, hi: 0, riskSum: 0, riskMax: 0, riskN: 0 };
  });
  for (const f of items) {
    const t = new Date(f.first_seen).getTime();
    if (!isFinite(t)) continue;
    const b = buckets.find((x) => t >= x.start && t < x.end);
    if (!b) continue;
    b.all += 1;
    if (f.severity === "critical" || f.severity === "high") b.hi += 1;
    const r = Number(f.risk_score) || 0;
    b.riskSum += r; b.riskMax = Math.max(b.riskMax, r); b.riskN += 1;
  }
  return { buckets, labels: buckets.map((b) => new Date(b.start).toLocaleDateString(undefined, { month: "short", day: "numeric" })) };
}

async function pageOverview(el) {
  const [brief, numbers, coverage, cases, all, tds] = await Promise.all([
    attempt(() => api("/v1/analyst/briefing", { method: "POST", body: { days: 30, narrative: false } })),
    attempt(() => api("/v1/fraud/numbers?limit=8")),
    attempt(() => api("/v1/detection/coverage")),
    attempt(() => api("/v1/cases?limit=5")),
    attempt(() => api("/v1/findings?limit=500")),
    attempt(() => api("/v1/takedowns?limit=8")),
  ]);
  const d = (!failed(brief) && brief?.digest) || {};
  const t = d.totals || {};
  const sev = d.by_severity || {};
  const covPct = coverage?.summary?.observed_coverage_pct;
  const items = (!failed(all) && all.items) || [];
  const byRisk = (a, b) => (b.risk_score || 0) - (a.risk_score || 0);
  const feed = [...items].sort((a, b) => new Date(b.last_seen) - new Date(a.last_seen)).slice(0, 9);
  const PASTEL = ["--p-blue", "--p-lime", "--p-sun", "--p-coral", "--p-mint", "--p-slate"];
  const tiles = Object.entries(d.by_module || {}).sort((a, b) => b[1] - a[1]).map(([m, n], i) => {
    const top = items.filter((f) => f.module === m).sort(byRisk)[0];
    return `<a class="tile" style="--tile:var(${PASTEL[i % PASTEL.length]})" href="#/findings?module=${esc(m)}">
      <span class="name">${label(m)}</span><span class="n">${n}</span><span class="top-f">${top ? esc(top.title) : failed(all) ? "" : "No open findings"}</span></a>`;
  }).join("");
  const COLS = [["new", "New"], ["triaged", "Triaged"], ["in_progress", "In progress"]];
  const queue = COLS.map(([st, name]) => {
    const list = items.filter((f) => f.status === st).sort(byRisk);
    return `<section class="col" aria-label="${name}"><h3>${name}<span class="mono">${list.length}</span></h3>${list.length
      ? list.slice(0, 4).map((f) => `<a class="kc" href="#" data-finding="${esc(f.id)}" style="--c:${SEV_COLOR[f.severity] || "var(--sev-info)"}"><div class="t">${esc(f.title)}</div>
        <div class="m">${label(f.module)}, ${label(f.severity)}, risk <span class="mono">${esc(f.risk_score)}</span></div></a>`).join("")
      : `<div class="none">Nothing here</div>`}</section>`;
  }).join("");

  // SnowUI top: four pastel tiles, line chart, module mini-bars, severity bars, status donut, recent findings.
  const tile = (cls, href, name, val, delta, ok) => `<a class="stat-tile ${cls}" href="${href}">
    <span class="stat-label">${name}</span>
    <span class="stat-row"><b>${ok ? esc(val) : "—"}</b><span class="delta">${ok ? esc(delta) : "Didn't load"}${ok ? icon("trendup") : ""}</span></span></a>`;
  const modMap = Object.entries(failed(brief) ? items.reduce((o, f) => ((o[f.module] = (o[f.module] || 0) + 1), o), {}) : (d.by_module || {})).sort((a, b) => b[1] - a[1]).slice(0, 6);
  const modMax = Math.max(1, ...modMap.map(([, v]) => v));
  const modHtml = modMap.map(([m, n], i) => `<div class="mini-row" title="${label(m)}: ${n}"><span class="mini-name">${label(m)}</span><span class="mini" aria-hidden="true"><i style="--w:${(n / modMax).toFixed(3)};--i:${i}"></i></span><span class="visually-hidden">${n}</span></div>`).join("");
  const sevMap = SEVERITIES.reduce((o, s) => { o[s] = failed(brief) ? items.filter((f) => f.severity === s).length : (sev[s] ?? 0); return o; }, {});
  const sevTotal = Object.values(sevMap).reduce((a, b) => a + b, 0);
  const statusMap = FINDING_STATUSES.reduce((o, s) => { o[s] = items.filter((f) => f.status === s).length; return o; }, {});
  const statusTotal = Object.values(statusMap).reduce((a, b) => a + b, 0);
  const { buckets, labels } = dayBuckets(items);
  const cumulative = (key) => { let sum = 0; return buckets.map((b) => (sum += b[key])); };
  const series = {
    weekly: { a: buckets.map((b) => b.all), b: buckets.map((b) => b.hi), la: "All findings", lb: "High & critical" },
    cumulative: { a: cumulative("all"), b: cumulative("hi"), la: "All findings", lb: "High & critical" },
    risk: { a: buckets.map((b) => (b.riskN ? Math.round(b.riskSum / b.riskN) : 0)), b: buckets.map((b) => b.riskMax), la: "Average risk", lb: "Peak risk" },
  };
  const recent = [...items].sort((a, b) => new Date(b.first_seen) - new Date(a.first_seen)).slice(0, 6);

  el.innerHTML = `
    <div class="ov-head"><h1>Overview</h1><span class="date-pill">Last 30 days ${icon("chev")}</span></div>
    <section class="ov-tiles" aria-label="Key figures">
      ${tile("tile-a", "#/findings", "Open findings", t.open_findings ?? "—", `${t.new_findings ?? 0} new`, !failed(brief))}
      ${tile("tile-b", "#/findings?severity=critical", "Critical", sev.critical ?? 0, `${sev.high ?? 0} high`, !failed(brief))}
      ${tile("tile-a", "#/cases", "Cases opened", t.cases_opened ?? 0, `${failed(cases) ? "—" : cases.total} total`, !failed(brief))}
      ${tile("tile-b", "#/detection", "ATT&amp;CK coverage", covPct == null ? "—" : covPct + "%", `${coverage?.summary?.gaps ?? 0} gaps`, !failed(coverage))}
    </section>
    <div class="ov-grid">
      <section class="block span-3">
        <div class="chart-tabs" role="tablist" aria-label="Findings trend">
          <button type="button" class="chart-tab on" role="tab" aria-selected="true" data-ov="weekly">New findings</button>
          <button type="button" class="chart-tab" role="tab" aria-selected="false" data-ov="cumulative">Cumulative</button>
          <button type="button" class="chart-tab" role="tab" aria-selected="false" data-ov="risk">Risk score</button>
          <span class="chart-sep" aria-hidden="true"></span>
          <span class="chart-legend"><i aria-hidden="true"></i><span id="ovLegA">All findings</span></span>
          <span class="chart-legend"><i class="dash" aria-hidden="true"></i><span id="ovLegB">High &amp; critical</span></span>
        </div>
        <div class="line-chart" id="ovLine">${failed(all) ? failHtml(all) : lineChart(labels, series.weekly.a, series.weekly.b)}</div>
      </section>
      <section class="block span-1">
        <h2 class="block-title">Top modules</h2>
        ${failed(brief) && failed(all) ? failHtml(brief) : modHtml ? `<div class="mini-bars">${modHtml}</div>` : emptyHtml("No findings by module in the last 30 days.")}
      </section>
      <section class="block span-2">
        <h2 class="block-title">Findings by severity</h2>
        ${sevTotal ? vbars(sevMap, STAT_COLOR) : emptyHtml("No active findings in the last 30 days.")}
      </section>
      <section class="block span-2">
        <h2 class="block-title">Findings by status</h2>
        ${statusTotal ? donut(statusMap, STATUS_COLOR) : emptyHtml("No findings yet. Collectors add them as they run.")}
      </section>
      <section class="block span-4">
        <header class="card-head"><h2 class="block-title">Recent findings</h2><a href="#/findings">View all</a></header>
        ${failed(all) ? failHtml(all) : recent.length ? findingsTable(recent) : emptyHtml("No findings yet. Collectors add them as they run.", COLLECTORS)}
      </section>
    </div>
    <div class="row2">
      <section class="card"><header class="card-head"><h2>Threat radar</h2><a href="#/findings">All findings</a></header>
        <div class="radar-wrap">${failed(all) ? failHtml(all) : items.length ? radar(items) : emptyHtml("No findings on the radar yet. Run the collectors to fill it.", COLLECTORS)}</div>
        <div class="legend">${SEVERITIES.filter((s) => items.some((f) => f.severity === s)).map((s) => `<span><i style="--c:${SEV_COLOR[s]}"></i>${label(s)}</span>`).join("")}<span>Closer to the centre means a higher risk score</span></div></section>
      <section class="card"><header class="card-head"><h2>Incoming</h2><a href="#/findings">View all</a></header>
        ${failed(all) ? failHtml(all) : feed.length ? `<ul class="feed">${feed.map((f) => `<li><a href="#" data-finding="${esc(f.id)}"><i style="--c:${SEV_COLOR[f.severity] || "var(--sev-info)"}"></i><span>
          <span class="t">${esc(f.title)}</span><span class="m">${label(f.severity)}, ${label(f.module)}, ${ago(f.last_seen)}</span></span></a></li>`).join("")}</ul>` : emptyHtml("No findings yet. Collectors add them as they run.", COLLECTORS)}</section>
    </div>
    <section class="tiles" aria-label="Findings by module">${failed(brief) ? `<div class="card wide">${failHtml(brief)}</div>` : tiles || `<div class="card wide">${emptyHtml("No findings by module in the last 30 days.")}</div>`}</section>
    <section class="card"><header class="card-head"><h2>Work queue</h2><a href="#/findings">Open findings</a></header>${failed(all) ? failHtml(all) : `<div class="queue-board">${queue}</div>`}</section>
    <div class="grid g2">
      <section class="card"><header class="card-head"><h2>Scam numbers</h2><a href="#/brand?sub=fraud">Fraud</a></header>${failed(numbers) ? failHtml(numbers) : numbersTable(numbers.items)}</section>
      <section class="card"><header class="card-head"><h2>Takedowns</h2><a href="#/takedowns">All takedowns</a></header>${failed(tds) ? failHtml(tds) : (tds.items || []).length ? `<div class="tbl-wrap"><table><thead><tr><th>Reference</th><th>Target</th><th>Status</th></tr></thead><tbody>${tds.items.map((x) =>
        `<tr><td class="mono small">${esc(x.reference)}</td><td class="mono small"><div class="trunc">${esc(x.target)}</div></td><td>${stPill(x.status)}</td></tr>`).join("")}</tbody></table></div>` : emptyHtml("No takedowns filed yet. Open a finding and choose Request takedown.")}</section>
    </div>
    <div class="grid g2">
      <section class="card"><header class="card-head"><h2>Notable changes</h2></header>${failed(brief) ? failHtml(brief) : (d.notable_changes || []).length ? `<ul class="changes">${d.notable_changes.slice(0, 6).map((n) => `
        <li><span class="tag">${label(n.kind)}</span> <a href="#" data-finding="${esc(n.finding_id)}">${esc(n.title)}</a><div class="muted small">${esc(n.detail)}</div></li>`).join("")}</ul>` : emptyHtml("Nothing notable changed in the last 30 days.")}</section>
      <section class="card"><header class="card-head"><h2>Biggest detection gaps</h2><a href="#/detection">Detection</a></header>${failed(coverage) ? failHtml(coverage) : gapsTable((coverage?.gaps || []).slice(0, 5))}</section>
    </div>`;

  if (!failed(all)) {
    const chartBox = $("#ovLine", el);
    let active = series.weekly;
    const drawChart = (key) => {
      const s = series[key] || series.weekly;
      active = s;
      chartBox.innerHTML = lineChart(labels, s.a, s.b);
      $("#ovLegA", el).textContent = s.la;
      $("#ovLegB", el).textContent = s.lb;
      $$(".chart-tab", el).forEach((b) => { const on = b.dataset.ov === key; b.classList.toggle("on", on); b.setAttribute("aria-selected", String(on)); });
    };
    $$(".chart-tab", el).forEach((b) => (b.onclick = () => drawChart(b.dataset.ov)));
    // Hover crosshair: nearest day, both series values, and a small tooltip.
    chartBox.addEventListener("pointermove", (e) => {
      const svg = chartBox.querySelector("svg");
      const tip = chartBox.querySelector(".ov-tip");
      const hover = svg?.querySelector(".ov-hover");
      if (!svg || !tip || !hover) return;
      const rect = svg.getBoundingClientRect();
      if (!rect.width) return;
      const xv = ((e.clientX - rect.left) / rect.width) * OV.W;
      const step = (OV.W - OV.L - OV.R) / Math.max(1, labels.length - 1);
      const i = Math.max(0, Math.min(labels.length - 1, Math.round((xv - OV.L) / step)));
      const x = OV.L + i * step;
      const max = niceMax(Math.max(1, ...active.a, ...active.b));
      const py = (v) => OV.T + (OV.H - OV.T - OV.B) * (1 - v / max);
      const ya = py(active.a[i]), yb = py(active.b[i]);
      hover.style.opacity = "1";
      const hl = svg.querySelector(".ov-hover-line"), da = svg.querySelector(".dot-a"), db = svg.querySelector(".dot-b");
      hl.setAttribute("x1", x); hl.setAttribute("x2", x);
      da.setAttribute("cx", x); da.setAttribute("cy", ya);
      db.setAttribute("cx", x); db.setAttribute("cy", yb);
      tip.hidden = false;
      tip.innerHTML = `<b>${esc(labels[i])}</b><span><i class="ta"></i>${esc(active.la)} <b>${active.a[i]}</b></span><span><i class="tb"></i>${esc(active.lb)} <b>${active.b[i]}</b></span>`;
      tip.style.left = `${Math.min(Math.max((x / OV.W) * rect.width, 86), rect.width - 86)}px`;
      tip.style.top = `${Math.max(66, (ya / OV.H) * rect.height)}px`;
    });
    chartBox.addEventListener("pointerleave", () => {
      const hover = chartBox.querySelector(".ov-hover"), tip = chartBox.querySelector(".ov-tip");
      if (hover) hover.style.opacity = "0";
      if (tip) tip.hidden = true;
    });
    drawChart("weekly");
  }
  // Donut hover: highlight one slice and its legend row at a time.
  const donutBox = $(".donut", el);
  if (donutBox) {
    const setHot = (key) => {
      donutBox.classList.toggle("has-hover", !!key);
      $$(".arc", donutBox).forEach((c) => c.classList.toggle("hot", c.dataset.k === key));
    };
    $$(".legend div, .arc", donutBox).forEach((n) => {
      n.addEventListener("pointerenter", () => setHot(n.dataset.k));
      n.addEventListener("pointerleave", () => setHot(null));
    });
  }
  bindFindingLinks(el);
}

// Radar: one sector per module, each finding a blip; distance from the centre is 100 minus its risk score.
function radar(findings) {
  const R = 180, SIZE = { critical: 6.5, high: 4.8, medium: 3.6, low: 3, info: 3 };
  const pt = (deg, r) => { const a = (deg - 90) * Math.PI / 180; return [Math.cos(a) * r, Math.sin(a) * r]; };
  const mods = [...new Set(findings.map((f) => f.module))].sort();
  const span = 360 / Math.max(mods.length, 1);
  let out = "";
  for (const k of [1, 0.75, 0.5, 0.25]) out += `<circle class="ring${k === 1 ? " outer" : ""}" r="${R * k}"/><text class="ringlbl" x="3" y="${-R * k + 10}">risk ${Math.round(100 - k * 100)}</text>`;
  const blips = [];
  mods.forEach((m, i) => {
    const [lx, ly] = pt(i * span, R), [tx, ty] = pt(i * span + span / 2, R + 20);
    const list = findings.filter((f) => f.module === m);
    out += `<line class="spoke" x2="${lx.toFixed(1)}" y2="${ly.toFixed(1)}"/><text class="sector" text-anchor="middle" x="${tx.toFixed(1)}" y="${ty.toFixed(1)}">${label(m)}<tspan class="sector-n" dx="5">${list.length}</tspan></text>`;
    list.forEach((f, j) => {
      const [x, y] = pt(i * span + span * (0.1 + 0.8 * (j + 0.5) / list.length), Math.max(10, (100 - (f.risk_score || 0)) / 100 * R));
      const sv = SIZE[f.severity] ? f.severity : "info", c = `cx="${x.toFixed(1)}" cy="${y.toFixed(1)}"`;
      blips.push([SEVERITIES.indexOf(sv), `<a class="blip" href="#" data-finding="${esc(f.id)}" style="--c:${SEV_COLOR[sv]}"><title>${esc(f.title)} (${esc(f.severity)}, risk ${esc(f.risk_score)})</title>` +
        (sv === "critical" ? `<circle class="halo" ${c} r="${SIZE[sv]}"/>` : "") + `<circle class="dot" ${c} r="${SIZE[sv]}"/></a>`]);
    });
  });
  out += blips.sort((a, b) => b[0] - a[0]).map((b) => b[1]).join("") + `<circle class="core" r="3"/>`;
  return `<svg class="radar" viewBox="-240 -222 480 444" role="img" aria-label="Threat radar: ${findings.length} findings by module and risk">${out}</svg>`;
}

// ------------------------------------------------------------------ Findings

function findingsTable(items, compact = false) {
  if (!items.length) return `<div class="empty">No findings</div>`;
  return `<div class="tbl-wrap"><table><thead><tr><th>Severity</th><th>Finding</th><th>Risk</th>${compact ? "" : "<th>Module</th><th>Status</th>"}<th>Last seen</th></tr></thead><tbody>
    ${items.map((f) => `<tr class="click${isFresh(f) ? " fresh keep-motion" : ""}${f.status === "false_positive" ? " row-fp" : ""}" tabindex="0" data-sev="${esc(f.severity)}" data-finding="${esc(f.id)}"${f.status === "false_positive" ? ' title="False positive"' : ""}><td>${sevPill(f.severity)}</td>
      <td><div class="trunc">${esc(f.title)}</div><div class="muted small">${label(f.category)}${f.occurrences > 1 ? `, seen ${f.occurrences} times` : ""}</div></td>
      <td style="white-space:nowrap">${riskBar(f.risk_score)}</td>${compact ? "" : `<td>${label(f.module)}</td><td>${stPill(f.status)}</td>`}
      <td class="muted small">${ago(f.last_seen)}</td></tr>`).join("")}</tbody></table></div>`;
}
function bindFindingLinks(el) {
  $$("[data-finding]", el).forEach((r) => r.addEventListener("click", (e) => { e.preventDefault(); showFinding(r.dataset.finding); }));
}

async function pageFindings(el) {
  const params = new URLSearchParams(location.hash.split("?")[1] || "");
  const state = { severity: params.get("severity") || "", status: params.get("status") || "", module: params.get("module") || "", q: params.get("q") || "", offset: Number(params.get("offset")) || 0, limit: 25 };
  el.innerHTML = header("Findings", "Every observation matched to your assets, scored and deduplicated") + `
    <div class="card">
      <form class="row filters" id="ff">
        <div class="grow"><label>Search</label><input class="grow" name="q" placeholder="domain, URL, number…" style="width:100%"></div>
        <div><label>Severity</label><select name="severity">${options(SEVERITIES, "", "All")}</select></div>
        <div><label>Status</label><select name="status">${options(FINDING_STATUSES, "", "All")}</select></div>
        <div><label>Module</label><select name="module">${options(["brand", "identity", "surface", "darkweb", "fraud", "ai_threats", "core"], "", "All")}</select></div>
        <button type="submit">Filter</button>
      </form>
      <div id="flist">${skel()}</div>
    </div>`;
  for (const k of ["q", "severity", "status", "module"]) if (state[k]) $(`[name=${k}]`, el).value = state[k];
  const load = async () => {
    const qs = new URLSearchParams({ limit: state.limit, offset: state.offset });
    for (const k of ["severity", "status", "module", "q"]) if (state[k]) qs.set(k, state[k]);
    setHashParams({ severity: state.severity, status: state.status, module: state.module, q: state.q, offset: state.offset });
    const page = await api(`/v1/findings?${qs}`);
    if (!page.items.length && !state.offset) {
      const filtered = ["severity", "status", "module", "q"].some((k) => state[k]);
      $("#flist").innerHTML = filtered
        ? `<div class="empty"><p>No findings match these filters.</p><button type="button" class="ghost" id="fclear">Clear filters</button></div>`
        : emptyHtml("No findings yet. Collectors add them as they run.", COLLECTORS);
      const clear = $("#fclear");
      if (clear) clear.onclick = () => {
        $("#ff").reset();
        Object.assign(state, { severity: "", status: "", module: "", q: "", offset: 0 });
        history.replaceState(null, "", "#/findings");
        load().catch((err) => { $("#flist").innerHTML = failHtml(err); });
      };
      return;
    }
    $("#flist").innerHTML = findingsTable(page.items) + pager(page, state);
    bindFindingLinks($("#flist"));
    $$("tr[data-finding]", $("#flist")).forEach((tr) => tr.addEventListener("keydown", (e) => { if (e.key === "Enter") tr.click(); }));
    bindPager($("#flist"), state, load);
  };
  $("#ff").onsubmit = (e) => {
    e.preventDefault();
    Object.assign(state, Object.fromEntries(new FormData(e.target)), { offset: 0 });
    load().catch((err) => { $("#flist").innerHTML = failHtml(err); });
  };
  await load();
}

function pager(page, state) {
  const end = Math.min(page.total, state.offset + page.items.length);
  return `<div class="row" style="justify-content:space-between;margin-top:12px"><span class="muted small">${page.total ? state.offset + 1 : 0}–${end} of ${page.total}</span>
    <div class="row"><button class="ghost small" data-pg="-1" ${state.offset === 0 ? "disabled" : ""}>Previous</button><button class="ghost small" data-pg="1" ${end >= page.total ? "disabled" : ""}>Next</button></div></div>`;
}
function bindPager(el, state, load) {
  $$("[data-pg]", el).forEach((b) => b.onclick = () => { state.offset = Math.max(0, state.offset + Number(b.dataset.pg) * state.limit); load(); });
}

// triage.inspect: what the Obscura sandbox saw on the live page and the AI verdict.
function inspectionHtml(ins) {
  if (!ins) return "";
  const ai = ins.ai;
  const RISK_SEV = { critical: "critical", high: "high", medium: "medium", low: "low", none: "info" };
  const post = ins.source === "leak-post"; // darkweb.inspect: tracker's screenshot of a leak-site post
  const status = post
    ? { ok: "Screenshot from ransomware.live", no_screenshot: "No screenshot published for this post", unreachable: "Screenshot download failed" }[ins.status] || ins.status
    : { ok: "Opened", blocked: "Blocked by bot protection (Cloudflare/captcha)", unreachable: "Site unreachable", headline_only: "Article not opened; AI read the headline and snippet" }[ins.status] || ins.status;
  const onion = ins.source === "onion-capture"; // darkweb.capture: Lacus opened the .onion over Tor
  const news = ins.source === "news-review"; // exposure.news-review: AI read the article
  return `<h3>${post ? "Leak-site post" : onion ? "Onion page (opened over Tor)" : news ? "News article (AI review)" : "Sandbox inspection"}</h3>
    <dl class="kv"><dt>Result</dt><dd>${esc(status)} <span class="muted">${fmtDate(ins.checked_at)}</span></dd>
      ${ins.final_url ? `<dt>${post ? "Post" : "Landed on"}</dt><dd class="mono">${esc(ins.final_url)}</dd>` : ""}
      ${ins.title ? `<dt>Title</dt><dd>${esc(ins.title)}</dd>` : ""}
      ${ai ? `<dt>AI verdict</dt><dd>${sevPill(RISK_SEV[ai.risk] || "low")} <span class="tag">${label(ai.kind)}</span>${ai.impersonates_brand ? ` <span class="tag">impersonates ${esc(ai.brand || "brand")}</span>` : ""} <span class="muted">${Math.round((ai.confidence || 0) * 100)}%</span></dd>
        ${news ? `<dt>About you</dt><dd>${ai.about_brand ? "Yes" : "No, unrelated"}</dd>` : ""}
        ${post || onion ? `<dt>Names you</dt><dd>${ai.names_victim ? "Yes" : "No"}${ai.data_published ? " · data already published" : ""}</dd>` : ""}
        ${(ai.data_types || []).length ? `<dt>Data claimed</dt><dd>${ai.data_types.map((d) => `<span class="tag">${esc(d)}</span>`).join("")}${ai.data_volume ? ` <span class="muted">${esc(ai.data_volume)}</span>` : ""}</dd>` : ""}
        <dt>AI remarks</dt><dd>${esc(ai.summary)}</dd>
        ${(ai.reasons || []).length ? `<dt>Why</dt><dd><ul style="margin:0;padding-left:18px">${ai.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul></dd>` : ""}` : ""}
      ${(ins.data_requested || []).length ? `<dt>Asks for</dt><dd>${ins.data_requested.map((d) => `<span class="tag">${esc(d)}</span>`).join("")}</dd>` : ""}
      ${(ins.exfil_hosts || []).length ? `<dt>Sends data to</dt><dd class="mono">${ins.exfil_hosts.map(esc).join(", ")}</dd>` : ""}
      ${ins.error || ins.ai_error ? `<dt>Error</dt><dd class="muted small">${esc(ins.error || ins.ai_error)}</dd>` : ""}</dl>
    ${typeof ins.screenshot === "string" && ins.screenshot.startsWith("data:image/") ? `<img src="${esc(ins.screenshot)}" alt="Screenshot of ${esc(ins.final_url || ins.url || "the page")} ${post ? "published by the tracker" : onion ? "captured over Tor" : news ? "of the news article" : "taken in the sandbox"}" style="max-width:100%;border:1px solid var(--line, #8884);border-radius:6px;margin-top:6px">` : ""}`;
}

// identity.hudsonrock aggregate: who is infected, and which of the tenant's sites they log in to.
function hudsonrockHtml(hr) {
  if (!hr) return "";
  const n = (v) => Number(v || 0).toLocaleString();
  const urls = hr.url_examples?.employees_urls || [];
  return `<h3>Infected devices (Hudson Rock)</h3>
    <dl class="kv"><dt>Employees</dt><dd><b>${n(hr.employees)}</b> <span class="muted">their saved logins can reach your systems</span></dd>
      <dt>Vendors</dt><dd><b>${n(hr.third_party)}</b></dd>
      <dt>Customers</dt><dd>${n(hr.users)} <span class="muted">customers' own PCs; normal for a big consumer site</span></dd>
      ${urls.length ? `<dt>Employee logins to</dt><dd class="mono">${urls.map(esc).join("<br>")}</dd>` : ""}
      ${(hr.stealer_families || []).length ? `<dt>Malware</dt><dd>${hr.stealer_families.map((s) => `<span class="tag">${esc(s)}</span>`).join("")}</dd>` : ""}
      ${hr.last_employee_compromised ? `<dt>Last employee infection</dt><dd>${fmtDate(hr.last_employee_compromised)}</dd>` : ""}</dl>`;
}

// Where a finding came from, in words an analyst can check: the feed or tool behind each collector.
const SOURCE_NAMES = {
  "darkweb.ransomware-feed": "Ransomware leak-site trackers (ransomware.live, RansomLook, DLS monitor)",
  "ransomware.live": "ransomware.live leak-site tracker", ransomlook: "RansomLook leak-site tracker",
  "dls-monitor": "DLS monitor leak-site tracker", ransomwatch: "ransomwatch leak-site tracker",
  "darkweb.onion-watch": "Ransomware leak sites read directly over Tor",
  "darkweb.inspect": "Leak-post screenshot from ransomware.live, rated by the AI",
  "darkweb.capture": "Onion page opened over Tor by Lacus, rated by the AI",
  "darkweb.onion-search": "Onion search engines (Ahmia, Torch, Tor66 and others) over Tor",
  "darkweb.telegram": "Telegram chats you watch", "darkweb.keyword-feed": "Imported dark web keyword file",
  "exposure.ct-stream": "Certificate Transparency logs (new TLS certificates)",
  "exposure.typosquat": "Look-alike domain generator + DNS checks", "exposure.nrd": "Newly registered domains list",
  "exposure.phish-feeds": "Public phishing feeds (OpenPhish, PhishTank, URLhaus…)",
  "exposure.page-check": "KOOPA fetched and compared the page", "exposure.news": "News search (Google News + your feeds)",
  "exposure.dorks": "Web search dorks (Google / Apify)", "exposure.social-impersonation": "Social network account search",
  "exposure.fake-apps": "App store search (Google Play)",
  "fraud.phaas": "Phishing-as-a-service tracker feed", "fraud.telegram": "Telegram scam channels",
  "fraud.reports-file": "Imported fraud reports file",
  "identity.hudsonrock": "Hudson Rock infostealer database", "identity.stealer-import": "Imported stealer logs",
  "identity.secret-leaks": "GitHub code search", "identity.hibp": "Have I Been Pwned",
  "surface.subdomains": "Subdomain discovery", "surface.http-probe": "KOOPA probed the web server",
  "surface.tls-cert": "TLS certificate check", "surface.vuln-scan": "Vulnerability scan",
  "surface.email-security": "Email DNS records (SPF / DMARC)",
  "ai_threats.model-watch": "Hugging Face model scan", "ai_threats.package-watch": "PyPI / npm package scan",
  "triage.auto": "Reputation lookups (VirusTotal, URLhaus, IntelOwl…)", "triage.inspect": "Sandbox browser + AI",
};
const sourceName = (c) => esc(SOURCE_NAMES[c] || c || "unknown");

function matchWhy(m) {
  const d = (k) => `<b>${esc(m[k])}</b>`;
  const why = {
    collector: "The collector looked up this asset of yours directly",
    official: "It is your own asset",
    "tld-swap": `Same name as ${d("official_domain")} on a different ending (TLD)`,
    homoglyph: `Uses look-alike characters to imitate ${d("official_domain")}`,
    combosquat: `Contains your brand ${d("brand_term")} plus other words`,
    keyword: `Mentions your keyword ${d("keyword")}`,
    "lookalike-email-domain": "Email domain imitates yours",
    "in-range": `Inside your network ${d("network")}`,
    "lookalike-number": `Phone number close to your official ${d("official_number")}`,
    "repackaged-app": `Repackaged copy of your app ${d("official_package")}`,
    impersonation: `Account name uses your brand ${d("brand_term")}`,
  }[m.kind];
  return why || (m.official_domain ? `Imitates ${d("official_domain")}` : label(m.kind) || "—");
}

// Collector name → latest time any linked entity was seen by it.
function seenBy(entities) {
  const last = {};
  for (const e of entities || []) for (const [c, t] of Object.entries(e.sources || {})) if (!last[c] || t > last[c]) last[c] = t;
  return Object.entries(last).sort((a, b) => (a[1] < b[1] ? 1 : -1));
}

async function showFinding(id) {
  const body = openDrawer("Finding", `${skel()}`);
  const [f, cases] = await Promise.all([api(`/v1/findings/${id}`), safe(() => api("/v1/cases?limit=100"), { items: [] })]);
  const m = f.match || {};
  const rf = f.risk_factors || {};
  const prov = f.evidence?.provenance || {};
  const seen = seenBy(f.entities);
  // Takedowns and SIEM rules need an external domain/IP/hash; identity findings have none.
  const external = f.module !== "identity";
  body.innerHTML = `
    <div class="row" style="margin-bottom:10px">${sevPill(f.severity)} ${stPill(f.status)} <span class="muted small">${label(f.module)}, ${label(f.category)}</span></div>
    <h2>${esc(f.title)}</h2>
    <div class="grid g3" style="margin:12px 0">
      <div class="card kpi"><span class="label">Risk score</span><span class="value">${f.risk_score}</span></div>
      <div class="card kpi"><span class="label">Confidence</span><span class="value">${Math.round((f.confidence || 0) * 100)}%</span></div>
      <div class="card kpi"><span class="label">Seen</span><span class="value">${f.occurrences}×</span></div>
    </div>
    <h3>Where it came from</h3>
    <dl class="kv"><dt>Source</dt><dd>${sourceName(prov.collector || seen[0]?.[0])}${prov.collector ? ` <span class="muted small mono">${esc(prov.collector)}</span>` : ""}</dd>
      ${prov.source_url ? `<dt>Found at</dt><dd class="mono small" style="word-break:break-all">${!/^https?:\/\//i.test(prov.source_url) || /\.onion([/:]|$)/i.test(prov.source_url) ? `${esc(prov.source_url)}${/\.onion/i.test(prov.source_url) ? ` <span class="muted">(Tor only)</span>` : ""}` : `<a href="${esc(prov.source_url)}" target="_blank" rel="noopener noreferrer">${esc(prov.source_url)}</a>`}</dd>` : ""}
      ${seen.length ? `<dt>Seen by</dt><dd>${seen.map(([c, t]) => `${sourceName(c)} <span class="muted small">${fmtDate(t)}</span>`).join("<br>")}</dd>` : ""}
      <dt>First seen</dt><dd>${fmtDate(f.first_seen)}</dd><dt>Last seen</dt><dd>${fmtDate(f.last_seen)} <span class="muted">(${f.occurrences}× in total)</span></dd></dl>
    <h3>Why it matched</h3>
    <dl class="kv"><dt>Your asset</dt><dd>${esc(m.asset_value || "—")} <span class="muted">${label(m.asset_type)}</span></dd>
      <dt>Because</dt><dd>${matchWhy(m)} ${m.score != null ? `<span class="muted">(${Math.round(m.score * 100)}% sure)</span>` : ""}</dd>
      ${m.observable ? `<dt>Observed</dt><dd class="mono">${esc(m.observable)}</dd>` : ""}</dl>
    <h3>Risk factors</h3>
    <dl class="kv">${["likelihood", "impact", "criticality", "match_score", "category_base", "event_confidence"].filter((k) => rf[k] != null).map((k) => `<dt>${label(k)}</dt><dd>${esc(rf[k])}</dd>`).join("")}
      ${rf.signals && Object.keys(rf.signals).length ? `<dt>Signals</dt><dd>${Object.entries(rf.signals).map(([k, v]) => `<span class="tag">${label(k)} +${v}</span>`).join("")}</dd>` : ""}
      ${f.evidence?.triage ? `<dt>Reputation</dt><dd>${esc(f.evidence.triage.verdict)} <span class="muted">(${esc(f.evidence.triage.score)}, ${fmtDate(f.evidence.triage.checked_at)})</span></dd>` : ""}</dl>
    ${inspectionHtml(f.evidence?.inspection)}
    ${hudsonrockHtml(f.evidence?.hudsonrock)}
    <h3>Linked entities</h3>
    ${(f.entities || []).length ? `<table><tbody>${f.entities.map((e) => `<tr><td><span class="tag">${esc(e.type)}</span></td><td class="mono">${esc(e.value)}</td><td class="muted small">${e.sightings} sightings</td></tr>`).join("")}</tbody></table>` : `<div class="muted">None</div>`}
    <h3>Actions</h3>
    <div class="row">
      <div><label>Status</label><select id="fst">${options(FINDING_STATUSES, f.status)}</select></div>
      <div><label>Case</label><select id="fcase"><option value="">No case</option>${cases.items.map((c) => `<option value="${esc(c.id)}" ${c.id === f.case_id ? "selected" : ""}>${esc(c.title)}</option>`).join("")}</select></div>
      <button id="fsave">Save</button>
    </div>
    <div class="row" style="margin-top:12px">
      ${external ? `<button class="ghost" id="frules">Generate detection rules</button>` : ""}
      <button class="ghost" id="fstix">Export STIX 2.1</button>
      ${external ? `<button id="ftd">Request takedown</button>` : ""}
    </div>
    <div id="fout" style="margin-top:14px"></div>`;
  $("#fsave", body).onclick = async (e) => {
    busy(e.target, true);
    try {
      const caseId = $("#fcase", body).value;
      await api(`/v1/findings/${id}`, { method: "PATCH", body: { status: $("#fst", body).value, ...(caseId ? { case_id: caseId } : {}) } });
      toast("Finding updated");
      if (location.hash.startsWith("#/findings") || location.hash.startsWith("#/cases")) route();
      else showFinding(id);
    } catch (err) { toast(err.message, true); } finally { busy(e.target, false); }
  };
  if (external) $("#frules", body).onclick = async (e) => {
    busy(e.target, true);
    try {
      const r = await api("/v1/detection/rules/generate", { method: "POST", body: { finding_ids: [id] } });
      $("#fout", body).innerHTML = r.rules.length
        ? `<div class="banner ok">${r.rules.length} rules generated and stored (${[...new Set(r.rules.map((x) => x.format))].join(", ")}).</div>` + rulesList(r.rules)
        : `<div class="banner">No domains, IPs or hashes in this finding to build rules from.</div>`;
      bindRuleView($("#fout", body), r.rules);
    } catch (err) { toast(err.message, true); } finally { busy(e.target, false); }
  };
  $("#fstix", body).onclick = async (e) => {
    busy(e.target, true);
    try { download(`koopa-finding-${id}.stix.json`, await api(`/v1/analyst/stix?finding_id=${id}`)); }
    catch (err) { toast(err.message, true); } finally { busy(e.target, false); }
  };
  if (external) $("#ftd", body).onclick = async (e) => {
    busy(e.target, true);
    try {
      const td = await api("/v1/takedowns", {
        method: "POST",
        body: { finding_id: id, reason: "phishing", send_mode: "email" },
      });
      toast(`Takedown ${td.reference} drafted`);
      closeDrawer();
      location.hash = `#/takedowns?id=${td.id}`;
      route();
    } catch (err) { toast(err.message, true); } finally { busy(e.target, false); }
  };
}

// ------------------------------------------------------------------ Cases

async function pageCases(el) {
  el.innerHTML = header("Cases", "Group related findings into an investigation", `<button id="newCase">New case</button>`) + `<div class="card" id="clist">${skel()}</div>`;
  const load = async () => {
    const page = await api("/v1/cases?limit=100");
    $("#clist").innerHTML = page.items.length ? `<div class="tbl-wrap"><table><thead><tr><th>Severity</th><th>Title</th><th>Status</th><th>Assignee</th><th>Updated</th></tr></thead><tbody>
      ${page.items.map((c) => `<tr class="click" data-case="${esc(c.id)}"><td>${sevPill(c.severity)}</td><td><b>${esc(c.title)}</b><div class="muted small trunc">${esc(c.description)}</div></td><td>${stPill(c.status)}</td><td>${esc(c.assignee || "—")}</td><td class="muted small">${ago(c.updated_at)}</td></tr>`).join("")}
      </tbody></table></div>` : `<div class="empty">No cases yet. Create one and attach findings from the Findings page.</div>`;
    $$("[data-case]", el).forEach((r) => r.onclick = () => showCase(page.items.find((c) => c.id === r.dataset.case), load));
  };
  $("#newCase").onclick = () => {
    const body = openDrawer("New case", `
      <form id="cf"><label>Title</label><input name="title" required style="width:100%;margin-bottom:10px">
        <label>Description</label><textarea name="description"></textarea>
        <div class="row" style="margin:10px 0"><div><label>Severity</label><select name="severity">${options(SEVERITIES, "high")}</select></div>
          <div class="grow"><label>Assignee</label><input name="assignee" style="width:100%"></div></div>
        <button type="submit">Create case</button></form>`);
    $("#cf", body).onsubmit = async (e) => {
      e.preventDefault();
      const v = Object.fromEntries(new FormData(e.target));
      try {
        await api("/v1/cases", { method: "POST", body: { ...v, assignee: v.assignee || null } });
        toast("Case created"); closeDrawer(); load();
      } catch (err) { toast(err.message, true); }
    };
  };
  await load();
}

async function showCase(c, reload) {
  const body = openDrawer(esc(c.title), `${skel()}`, `Created ${fmtDate(c.created_at)}`);
  const findings = await api(`/v1/cases/${c.id}/findings`);
  const items = Array.isArray(findings) ? findings : findings.items || [];
  body.innerHTML = `
    <p>${esc(c.description) || '<span class="muted">No description</span>'}</p>
    <div class="row" style="margin-bottom:14px">
      <div><label>Status</label><select id="cst">${options(CASE_STATUSES, c.status)}</select></div>
      <div><label>Severity</label><select id="csev">${options(SEVERITIES, c.severity)}</select></div>
      <div class="grow"><label>Assignee</label><input id="cas" value="${esc(c.assignee || "")}" style="width:100%"></div>
      <button id="csave">Save</button>
    </div>
    <h3>Findings in this case (${items.length})</h3>${findingsTable(items, true)}
    <div class="row" style="margin-top:14px"><button class="ghost" id="crules" ${items.length ? "" : "disabled"}>Generate rules for case</button><button class="ghost" id="cstix">Export STIX 2.1</button></div>
    <div id="cout" style="margin-top:12px"></div>`;
  bindFindingLinks(body);
  $("#csave", body).onclick = async () => {
    try {
      await api(`/v1/cases/${c.id}`, { method: "PATCH", body: { status: $("#cst", body).value, severity: $("#csev", body).value, assignee: $("#cas", body).value || null } });
      toast("Case updated"); closeDrawer(); reload();
    } catch (err) { toast(err.message, true); }
  };
  $("#crules", body).onclick = async (e) => {
    busy(e.target, true);
    try {
      const r = await api("/v1/detection/rules/generate", { method: "POST", body: { case_ids: [c.id] } });
      $("#cout", body).innerHTML = `<div class="banner ok">${r.rules.length} rules generated.</div>` + rulesList(r.rules);
      bindRuleView($("#cout", body), r.rules);
    } catch (err) { toast(err.message, true); } finally { busy(e.target, false); }
  };
  $("#cstix", body).onclick = async () => {
    try { download(`koopa-case-${c.id}.stix.json`, await api(`/v1/analyst/stix?case_id=${c.id}`)); } catch (err) { toast(err.message, true); }
  };
}

// ------------------------------------------------------------------ Assets

let SURFACE_ATTESTATION = "";

async function pageAssets(el) {
  if (!SURFACE_ATTESTATION) {
    const st = await safe(() => api("/v1/surface/status"), {});
    SURFACE_ATTESTATION = st.attestation_required || "";
  }
  el.innerHTML = header("Assets", "What KOOPA protects: your domains, brands, people, helplines and apps") + `
    <div class="card" style="margin-bottom:16px"><h2>Add an asset</h2>
      <form class="row" id="af">
        <div><label>Type</label><select name="type">${options(ASSET_TYPES, "domain")}</select></div>
        <div class="grow"><label>Value</label><input name="value" required placeholder="company.com" style="width:100%"></div>
        <div><label>Criticality (1–5)</label><input name="criticality" type="number" min="1" max="5" value="3" style="width:90px"></div>
        <div class="grow"><label>Aliases / email / vendor domains</label><input name="aliases" style="width:100%" placeholder="brand aliases, person email, or vendor domains"></div>
        <label class="row" style="align-items:center;gap:6px"><input type="checkbox" name="vip"> VIP person</label>
        <button type="submit">Add</button>
      </form>
      <div id="authzPanel" class="small muted" style="margin-top:10px;display:none"></div></div>
    <div class="card" id="alist">${skel()}</div>`;
  const syncAuthzPanel = () => {
    const t = $("#af [name=type]")?.value;
    const panel = $("#authzPanel");
    if (!panel) return;
    if (t === "domain" || t === "ip_range") {
      panel.style.display = "block";
      panel.innerHTML = `<b>Active scan consent</b> (admin, after the asset is saved): tick the exact attestation below, then Authorize.<br>
        <label class="row" style="margin-top:6px;align-items:flex-start;gap:6px"><input type="checkbox" id="attestChk" disabled>
        <span>${esc(SURFACE_ATTESTATION || "Loading attestation…")}</span></label>
        <span class="muted">Use Authorize in the table row once the asset exists.</span>`;
    } else {
      panel.style.display = "none";
      panel.innerHTML = "";
    }
  };
  const load = async () => {
    const page = await api("/v1/assets?limit=500");
    $("#alist").innerHTML = page.items.length ? `<table><thead><tr><th>Type</th><th>Value</th><th>Criticality</th><th>Details</th><th>Scan</th><th>Added</th><th></th></tr></thead><tbody>
      ${page.items.map((a) => {
        const scan = a.type === "domain" || a.type === "ip_range";
        const on = a.attributes?.scan_authorized;
        return `<tr data-aid="${esc(a.id)}"><td><span class="tag">${label(a.type)}</span></td><td class="mono">${esc(a.value)}</td><td>${"★".repeat(a.criticality)}<span class="muted">${"★".repeat(5 - a.criticality)}</span></td>
        <td class="muted small">${Object.entries(a.attributes || {}).filter(([k]) => !k.startsWith("scan_authorized")).map(([k, v]) => `${esc(k)}: ${esc(Array.isArray(v) ? v.join(", ") : v)}`).join("; ") || "—"}</td>
        <td class="small">${scan ? (on ? '<span class="pill sev-low">authorized</span>' : '<span class="pill sev-info">not authorized</span>') : "—"}
          ${scan ? `<div class="row" style="margin-top:4px;gap:4px"><button class="small" data-auth="${esc(a.id)}">Authorize</button><button class="small danger" data-revoke="${esc(a.id)}">Revoke</button></div>` : ""}</td>
        <td class="muted small">${fmtDate(a.created_at)}</td>
        <td><div class="row" style="gap:4px;flex-wrap:nowrap"><button class="small" data-edit="${esc(a.id)}">Edit</button><button class="danger small" data-del="${esc(a.id)}">Delete</button></div></td></tr>`;
      }).join("")}</tbody></table>` : emptyHtml("No assets yet. Add your main domain and brand name first.");
    const byId = Object.fromEntries(page.items.map((a) => [a.id, a]));
    $$("[data-edit]", el).forEach((b) => b.onclick = () => editAssetRow(b.closest("tr"), byId[b.dataset.edit], load));
    $$("[data-del]", el).forEach((b) => b.onclick = async () => {
      if (!confirm("Delete this asset? KOOPA will stop matching against it.")) return;
      try { await api(`/v1/assets/${b.dataset.del}`, { method: "DELETE" }); toast("Asset deleted"); load(); } catch (err) { toast(err.message, true); }
    });
    $$("[data-auth]", el).forEach((b) => b.onclick = async () => {
      if (!SURFACE_ATTESTATION) { toast("Attestation text not loaded", true); return; }
      if (!confirm(`Authorize active scanning?\n\n${SURFACE_ATTESTATION}`)) return;
      try {
        await api(`/v1/surface/assets/${b.dataset.auth}/authorize`, { method: "POST", body: { attestation: SURFACE_ATTESTATION } });
        toast("Scan authorized"); load();
      } catch (err) { toast(err.message, true); }
    });
    $$("[data-revoke]", el).forEach((b) => b.onclick = async () => {
      if (!confirm("Revoke active scan consent for this asset?")) return;
      try {
        await api(`/v1/surface/assets/${b.dataset.revoke}/revoke`, { method: "POST" });
        toast("Scan consent revoked"); load();
      } catch (err) { toast(err.message, true); }
    });
  };
  $("#af [name=type]").onchange = syncAuthzPanel;
  syncAuthzPanel();
  $("#af").onsubmit = async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const v = Object.fromEntries(fd);
    const attributes = {};
    const aliases = (v.aliases || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (v.type === "brand" && aliases.length) attributes.aliases = aliases;
    if (v.type === "person") {
      if (aliases[0]) attributes.email = aliases[0];
      if (fd.get("vip") === "on") { attributes.vip = true; v.criticality = Math.max(Number(v.criticality) || 3, 5); }
    }
    if (v.type === "vendor" && aliases.length) attributes.domains = aliases;
    try {
      await api("/v1/assets", { method: "POST", body: { type: v.type, value: v.value.trim(), criticality: Number(v.criticality), attributes } });
      toast("Asset added"); e.target.reset(); load();
    } catch (err) { toast(err.message, true); }
  };
  await load();
}

// Inline edit of one asset row: value, criticality and attributes as "key: a, b" lines.
const LIST_ATTRS = new Set(["aliases", "keywords", "domains", "terms"]);
function editAssetRow(tr, a, reload) {
  const attrs = Object.entries(a.attributes || {}).filter(([k]) => !k.startsWith("scan_"));
  if (a.type === "brand") ["aliases", "keywords"].forEach((k) => { if (!(k in (a.attributes || {}))) attrs.push([k, []]); });
  const text = attrs.map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : typeof v === "object" ? JSON.stringify(v) : v}`).join("\n");
  tr.innerHTML = `<td colspan="7"><form class="row asset-edit" style="align-items:flex-end;gap:10px">
    <div><label>Type</label><div><span class="tag">${label(a.type)}</span></div></div>
    <div class="grow"><label>Value</label><input name="value" required value="${esc(a.value)}" style="width:100%"></div>
    <div><label>Criticality (1–5)</label><input name="criticality" type="number" min="1" max="5" value="${a.criticality}" style="width:90px"></div>
    <div class="grow" style="flex-basis:100%"><label>Details (one per line, key: value; lists comma separated)</label>
      <textarea name="attrs" rows="${Math.max(2, attrs.length)}" style="width:100%" placeholder="keywords: acme scam, acme fake app">${esc(text)}</textarea></div>
    <div class="row" style="gap:6px"><button type="submit">Save</button><button type="button" class="ghost" data-cancel>Cancel</button></div>
  </form>${a.attributes?.scan_authorized ? '<p class="small muted">Changing the value removes its scan authorization.</p>' : ""}</td>`;
  $("[data-cancel]", tr).onclick = reload;
  $("form", tr).onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    const attributes = {};
    for (const line of f.attrs.value.split("\n")) {
      const i = line.indexOf(":");
      if (i < 1) continue;
      const k = line.slice(0, i).trim(), raw = line.slice(i + 1).trim();
      const old = (a.attributes || {})[k];
      if (Array.isArray(old) || LIST_ATTRS.has(k)) attributes[k] = raw.split(",").map((x) => x.trim()).filter(Boolean);
      else if (typeof old === "boolean" || raw === "true" || raw === "false") attributes[k] = raw === "true";
      else if (old && typeof old === "object") { try { attributes[k] = JSON.parse(raw); } catch { toast(`${k}: not valid JSON`, true); return; } }
      else if (typeof old === "number" && raw !== "" && !isNaN(Number(raw))) attributes[k] = Number(raw);
      else if (raw) attributes[k] = raw;
    }
    try {
      await api(`/v1/assets/${a.id}`, { method: "PATCH", body: { value: f.value.value.trim(), criticality: Number(f.criticality.value), attributes } });
      toast("Asset saved"); reload();
    } catch (err) { toast(err.message, true); }
  };
  $("input[name=value]", tr).focus();
}

// ------------------------------------------------------------------ Attack Surface

async function pageSurface(el) {
  el.innerHTML = header("Attack Surface", "Owned domains: subdomains, live services, CVE exposure, email authentication. Active scans need consent per asset") + `
    <div class="grid g4" style="margin-bottom:16px" id="sfcards">${skel()}</div>
    <div class="grid g2" style="margin-bottom:16px">
      <div class="card span2"><h2>Host inventory</h2><div id="sfinv">${skel()}</div></div>
    </div>
    <div class="card" style="margin-bottom:16px" id="sfdrawer"></div>
    <div class="card"><h2>Exposures</h2><div id="sfexps">${skel()}</div></div>
    <details class="card" style="margin-top:16px"><summary><b>Manual tools</b> <span class="muted small">one-off checks; the collectors run on their own</span></summary>
      <h3 style="margin-top:12px">Email security preview</h3>
      <form class="row" id="sfem"><input class="grow" name="domain" placeholder="company.com" required>
        <button type="submit">Check DNS</button></form>
      <div id="sfemout" class="small" style="margin-top:8px"></div></details>`;

  const showHost = async (id) => {
    const d = await api(`/v1/surface/hosts/${id}`);
    const h = d.host || {};
    $("#sfdrawer").innerHTML = `<h3>${esc(h.fqdn || "Host")}</h3>
      <dl class="kv"><dt>Root</dt><dd>${esc(h.root_domain)}</dd>
      <dt>Addresses</dt><dd class="mono">${(h.addresses || []).map(esc).join(", ") || "—"}</dd>
      <dt>Stale</dt><dd>${h.stale ? '<span class="pill sev-medium">stale</span>' : '<span class="pill sev-low">live</span>'}</dd>
      <dt>Sources</dt><dd>${(h.sources || []).map((s) => `<span class="tag">${esc(s)}</span>`).join("") || "—"}</dd></dl>
      <h3>Services</h3>${(d.services || []).length ? `<table><thead><tr><th>URL</th><th>Status</th><th>Server</th></tr></thead><tbody>
        ${d.services.map((s) => `<tr><td class="mono small">${esc(s.url)}</td><td>${esc(s.status_code)}</td><td>${esc(s.server || s.title || "—")}</td></tr>`).join("")}
        </tbody></table>` : `<div class="muted small">No HTTP services probed yet</div>`}
      ${d.asset ? `<p class="small muted">Linked asset scan: ${d.asset.scan_authorized ? "authorized" : "not authorized"}</p>` : ""}`;
  };

  const load = async () => {
    const [st, inv, exps] = await Promise.all([
      safe(() => api("/v1/surface/status"), {}),
      api("/v1/surface/inventory?limit=200"),
      api("/v1/surface/exposures?limit=80"),
    ]);
    const items = inv.items || [];
    const now = Date.now();
    const new7 = items.filter((h) => (now - Date.parse(h.first_seen || 0)) < 7 * 864e5).length;
    const liveHosts = items.filter((h) => !h.stale).length;
    const kev = (exps.items || []).filter((e) => e.in_kev).length;
    const emailScores = (exps.items || []).filter((e) => e.category === "email-security");
    const emailScore = emailScores.length ? Math.min(...emailScores.map((e) => e.signals?.email_score ?? 100)) : "—";
    $("#sfcards").innerHTML = [
      ["New subdomains (7d)", new7],
      ["Live hosts", liveHosts],
      ["KEV exposures", kev],
      ["Email security score", emailScore],
    ].map(([t, n]) => `<div class="card"><div class="muted small">${esc(t)}</div><div style="font-size:28px;font-weight:700">${esc(n)}</div></div>`).join("");

    $("#sfinv").innerHTML = items.length ? `<table><thead><tr><th>FQDN</th><th>Root</th><th>IPs</th><th>Stale</th><th>Last seen</th></tr></thead><tbody>
      ${items.map((h) => `<tr data-hid="${esc(h.id)}" style="cursor:pointer"><td class="mono">${esc(h.fqdn)}</td><td class="muted small">${esc(h.root_domain)}</td>
        <td class="mono small">${(h.addresses || []).slice(0, 2).map(esc).join(", ")}</td>
        <td>${h.stale ? '<span class="pill sev-medium">yes</span>' : "—"}</td>
        <td class="muted small">${ago(h.last_seen)}</td></tr>`).join("")}
      </tbody></table>` : emptyHtml("No hosts yet. Run the surface collectors.", COLLECTORS);
    $$("[data-hid]", $("#sfinv")).forEach((r) => r.onclick = () => showHost(r.dataset.hid));

    $("#sfexps").innerHTML = (exps.items || []).length ? `<table><thead><tr><th>Category</th><th>Title</th><th>KEV</th><th>EPSS</th><th>When</th></tr></thead><tbody>
      ${exps.items.map((e) => `<tr>
        <td><span class="tag">${label(e.category)}</span></td>
        <td class="small">${esc(e.title)}${e.cve_id ? `<div class="mono muted">${esc(e.cve_id)}</div>` : ""}</td>
        <td>${e.in_kev ? '<span class="pill sev-high">KEV</span>' : "—"}</td>
        <td>${e.epss != null ? `<span class="pill${e.epss >= 0.5 ? " sev-medium" : ""}">${Math.round(e.epss * 100)}%</span>` : "—"}</td>
        <td class="muted small">${ago(e.observed_at)}</td></tr>`).join("")}
      </tbody></table>` : emptyHtml("No exposures recorded yet. The surface collectors add them when they find open services.", COLLECTORS);

    if (st.attestation_required) {
      SURFACE_ATTESTATION = st.attestation_required;
    }
  };

  $("#sfem").onsubmit = async (e) => {
    e.preventDefault();
    const domain = new FormData(e.target).get("domain");
    busy(e.submitter, true);
    try {
      const r = await api(`/v1/surface/email-security?domain=${encodeURIComponent(domain)}`);
      $("#sfemout").innerHTML = `<div class="banner ok">Score ${r.score} (not stored)</div>
        ${(r.issues || []).map((i) => `<div><span class="tag">${esc(i.code)}</span> ${esc(i.detail)}</div>`).join("") || "<div class='muted'>No issues</div>"}`;
    } catch (err) { toast(err.message, true); } finally { busy(e.submitter, false); }
  };

  await load();
}

// ------------------------------------------------------------------ Graph

const NODE_COLOR = { "domain-name": "var(--node-domain)", url: "var(--node-url)", "ipv4-addr": "var(--node-ip)", "ipv6-addr": "var(--node-ip)", "phone-number": "var(--node-phone)", "email-addr": "var(--node-email)", file: "var(--node-file)", "attack-pattern": "var(--node-pattern)", "x-koopa-wallet": "var(--node-wallet)" };

async function pageGraph(el) {
  el.innerHTML = header("Campaign Graph", "Entities that share infrastructure are grouped into campaigns") + `
    <div class="graph-layout">
      <div class="card"><h2>Campaign clusters</h2><div id="clusters">${skel()}</div>
        <h3>Search entity</h3><form class="row" id="gs"><input class="grow" name="q" placeholder="domain, IP, number…"><button>Find</button></form><div id="gsr"></div></div>
      <div class="card"><div class="row" style="justify-content:space-between"><h2 id="gtitle">Select a cluster</h2><span class="muted small">Drag a node to move it. Click a node to expand it.</span></div>
        <svg class="graph-box" id="gsvg"></svg><div class="legend row" style="margin-top:8px">${Object.entries(NODE_COLOR).map(([k, c]) => `<div><i style="background:${c}"></i>${esc(k)}</div>`).join("")}</div></div>
    </div>`;
  const data = await api("/v1/graph/clusters?min_size=2&min_weight=0&limit=50");
  $("#clusters").innerHTML = data.clusters.length ? data.clusters.map((c, i) => `
    <div class="cluster" role="button" tabindex="0" data-cl="${i}"><b>Campaign #${i + 1}</b> <span class="muted small">${c.size} entities</span>
      <div class="small">${Object.entries(c.types).map(([t, n]) => `<span class="tag">${esc(t)} ${n}</span>`).join("")}</div>
      <div class="muted small trunc">${c.entities.slice(0, 3).map((e) => esc(e.value)).join(", ")}</div></div>`).join("") : `<div class="empty">No clusters yet. Clusters form when findings share domains, IPs or numbers.</div>`;
  $$("[data-cl]", el).forEach((d) => d.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); d.click(); } });
  $$("[data-cl]", el).forEach((d) => d.onclick = () => {
    $$("[data-cl]", el).forEach((x) => x.classList.toggle("on", x === d));
    const c = data.clusters[Number(d.dataset.cl)];
    $("#gtitle").textContent = `Campaign #${Number(d.dataset.cl) + 1}`;
    expand(c.entities[0].id, true);
  });
  $("#gs").onsubmit = async (e) => {
    e.preventDefault();
    const q = new FormData(e.target).get("q");
    const r = await api(`/v1/entities?limit=10&q=${encodeURIComponent(q)}`);
    $("#gsr").innerHTML = r.items.map((x) => `<div class="small" style="margin:4px 0"><a href="#" data-ent="${esc(x.id)}"><span class="tag">${esc(x.type)}</span>${esc(x.value)}</a></div>`).join("") || `<div class="muted small">No match</div>`;
    $$("[data-ent]", el).forEach((a) => a.onclick = (ev) => { ev.preventDefault(); $("#gtitle").textContent = a.textContent; expand(a.dataset.ent, true); });
  };
  if (data.clusters.length) $("[data-cl]", el).click();

  let graph = { nodes: new Map(), edges: [] };
  async function expand(id, reset) {
    const g = await api(`/v1/graph/expand/${id}?depth=2&max_nodes=60`);
    if (reset) graph = { nodes: new Map(), edges: [] };
    for (const n of g.nodes) if (!graph.nodes.has(n.id)) graph.nodes.set(n.id, { ...n, x: 300 + Math.random() * 200, y: 220 + Math.random() * 120, vx: 0, vy: 0 });
    const seen = new Set(graph.edges.map((e) => e.source + e.target));
    for (const e of g.edges) if (!seen.has(e.source + e.target)) graph.edges.push(e);
    drawForce($("#gsvg"), graph, expand);
  }
}

function drawForce(svg, graph, onClick) {
  const W = svg.clientWidth || 700, H = svg.clientHeight || 520;
  const nodes = [...graph.nodes.values()];
  const edges = graph.edges.filter((e) => graph.nodes.has(e.source) && graph.nodes.has(e.target));
  for (let it = 0; it < 300; it++) {
    for (const a of nodes) {
      for (const b of nodes) {
        if (a === b) continue;
        const dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy + 0.01;
        const f = 2200 / d2;
        a.vx += dx * f / Math.sqrt(d2); a.vy += dy * f / Math.sqrt(d2);
      }
      a.vx += (W / 2 - a.x) * 0.004; a.vy += (H / 2 - a.y) * 0.004;
    }
    for (const e of edges) {
      const a = graph.nodes.get(e.source), b = graph.nodes.get(e.target);
      const dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
      const f = (d - 110) * 0.02;
      a.vx += dx / d * f; a.vy += dy / d * f; b.vx -= dx / d * f; b.vy -= dy / d * f;
    }
    for (const n of nodes) {
      n.x = Math.max(30, Math.min(W - 30, n.x + n.vx * 0.5)); n.y = Math.max(30, Math.min(H - 30, n.y + n.vy * 0.5));
      n.vx *= 0.6; n.vy *= 0.6;
    }
  }
  const render = () => {
    svg.innerHTML = edges.map((e) => {
      const a = graph.nodes.get(e.source), b = graph.nodes.get(e.target);
      return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke-width="${1 + (e.weight || 0.5) * 2}"><title>${esc(e.type)}</title></line>`;
    }).join("") + nodes.map((n) => `<g data-n="${esc(n.id)}" tabindex="0" role="button" aria-label="${esc(n.type)}: ${esc(n.value)}" style="cursor:pointer"><circle cx="${n.x}" cy="${n.y}" r="10" fill="${NODE_COLOR[n.type] || "var(--node-other)"}" stroke-width="2"><title>${esc(n.type)}: ${esc(n.value)}</title></circle>
      <text x="${n.x + 13}" y="${n.y + 4}">${esc(n.value.length > 34 ? n.value.slice(0, 32) + "…" : n.value)}</text></g>`).join("");
    $$("[data-n]", svg).forEach((g) => {
      const n = graph.nodes.get(g.dataset.n);
      let drag = null;
      g.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onClick(n.id, false); } };
      g.onmousedown = (e) => { drag = { x: e.clientX, y: e.clientY, moved: false }; e.preventDefault(); };
      window.addEventListener("mousemove", (e) => {
        if (!drag) return;
        n.x += e.clientX - drag.x; n.y += e.clientY - drag.y; drag.x = e.clientX; drag.y = e.clientY; drag.moved = true;
        render();
      });
      window.addEventListener("mouseup", () => { if (drag && !drag.moved) onClick(n.id, false); drag = null; }, { once: true });
    });
  };
  render();
}

// ------------------------------------------------------------------ Brand Protection

async function pageExposure(el) {
  const [findings, collectors] = await Promise.all([
    attempt(() => api("/v1/findings?module=brand&limit=500")),
    attempt(() => api("/v1/collectors")),
  ]);
  const items = failed(findings) ? [] : (findings.items || []);
  const cats = [
    ["lookalike-domain", "Lookalike domains", "exposure.typosquat"],
    ["phishing-url", "Phishing URLs", "exposure.phish-feeds"],
    ["phishing-site", "Phishing pages", "exposure.page-check"],
    ["social-impersonation", "Social impersonation", "exposure.social-impersonation"],
    ["fake-app", "Fake apps", "exposure.fake-apps"],
    ["news-mention", "News mentions", "exposure.news"],
  ];
  const byCat = {};
  items.forEach((f) => { byCat[f.category] = (byCat[f.category] || 0) + 1; });
  const cols = failed(collectors) ? [] : collectors;
  const colState = (name) => {
    const c = cols.find((x) => x.name === name);
    if (!c) return { text: "—", ok: false, title: "" };
    if (c.ready) return { text: c.last_status || "ready", ok: true, title: "" };
    return { text: "not ready", ok: false, title: c.need || "" };
  };
  el.innerHTML = header("Brand Protection", "Lookalike domains, phishing feeds, phishing pages, social impersonation, fake apps and news mentions") + `
    <div class="grid g3" style="margin-bottom:16px">
      ${cats.map(([cat, title, col]) => {
        const st = colState(col);
        return `<div class="card"><div class="row" style="justify-content:space-between;align-items:flex-start">
          <div><div class="muted small">${esc(title)}</div><div style="font-size:28px;font-weight:700">${byCat[cat] || 0}</div></div>
          <button class="ghost small" data-run="${esc(col)}" ${st.ok ? "" : "disabled"} title="${esc(st.title)}">Run</button></div>
          <div class="muted small">${esc(st.text + (st.title ? ": " + st.title : ""))}</div></div>`;
      }).join("")}
    </div>
    <div class="card" style="margin-bottom:16px"><div class="row" style="justify-content:space-between;align-items:center">
      <h2>Brand findings</h2><a class="btn ghost small" href="#/findings">All findings</a></div>
      <div id="bpf">${failed(findings) ? failHtml(findings) : items.length ? findingsTable(items.slice(0, 50)) : emptyHtml("No brand findings yet. Add your brand and domains in Brand Setup, then run the collectors.", ["Brand Setup", "#/setup"])}</div></div>
    <div class="card"><h2>Analyse a suspicious URL</h2>
      <p class="muted small">Fetches the page and checks for login forms, brand use, redirects and similarity to your official site.</p>
      <form class="row" id="uf"><input class="grow" name="url" placeholder="https://suspicious-site.top/login" required>
        <label style="display:flex;gap:6px;align-items:center;margin:0"><input type="checkbox" name="submit"> create finding</label><button>Analyse</button></form>
      <div id="uout" style="margin-top:12px"></div></div>`;
  $$("[data-run]", el).forEach((b) => b.onclick = async () => {
    busy(b, true);
    try { await api(`/v1/collectors/${encodeURIComponent(b.dataset.run)}/run`, { method: "POST" }); toast(`Queued ${b.dataset.run}`); }
    catch (err) { toast(err.message, true); } finally { busy(b, false); }
  });
  bindFindingLinks(el);
  $("#uf").onsubmit = async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const btn = $("button", e.target); busy(btn, true);
    try {
      const r = await api("/v1/exposure/analyze-url", { method: "POST", body: { url: fd.get("url").trim(), submit: fd.get("submit") === "on" } });
      const a = r.analysis || {};
      $("#uout").innerHTML = `<div class="banner ${r.is_phishing ? "" : "ok"}"><b>${r.is_phishing ? "Likely phishing" : "No phishing verdict"}</b>, confidence ${Math.round(r.confidence * 100)}%${a.error ? `<div class="small">${esc(a.error)}</div>` : ""}</div>
        <dl class="kv">${["final_url", "status", "live", "title", "has_login_form", "has_password_field", "cross_domain_redirect", "external_form_action", "tls_verified", "brand_visual_match"].filter((k) => a[k] !== undefined && a[k] !== null && a[k] !== "").map((k) => `<dt>${label(k)}</dt><dd>${esc(a[k])}</dd>`).join("")}
        ${Object.keys(r.signals || {}).length ? `<dt>Signals</dt><dd>${Object.entries(r.signals).map(([k, v]) => `<span class="tag">${label(k)}${v === true ? "" : ": " + esc(v)}</span>`).join("")}</dd>` : ""}</dl>
        ${r.submitted?.finding_id ? `<p><a href="#" data-finding="${esc(r.submitted.finding_id)}">Open the finding</a></p>` : ""}`;
      bindFindingLinks($("#uout"));
    } catch (err) { toast(err.message, true); } finally { busy(btn, false); }
  };
}

// ------------------------------------------------------------------ News & Mentions

async function pageNews(el) {
  el.innerHTML = header("News & Mentions", "Brand mentions in public news (Google News RSS and custom feeds)") + `
    <div class="card"><div class="row" style="justify-content:space-between;align-items:center">
      <h2>News mentions</h2>
      <button class="ghost small" id="newsRun">Run news check</button></div>
      <div id="newsList">${skel()}</div></div>`;
  const load = async () => {
    const r = await attempt(() => api("/v1/findings?category=news-mention&limit=100"));
    if (failed(r)) { $("#newsList").innerHTML = failHtml(r); return; }
    const items = r.items || [];
    $("#newsList").innerHTML = items.length ? findingsTable(items, true) : emptyHtml("No news mentions yet. Add your brand in Brand Setup and run the news check.", ["Brand Setup", "#/setup"]);
    bindFindingLinks($("#newsList"));
  };
  $("#newsRun").onclick = async (e) => {
    busy(e.target, true);
    try { await api("/v1/collectors/exposure.news/run", { method: "POST" }); toast("News check queued"); setTimeout(load, 4000); }
    catch (err) { toast(err.message, true); } finally { busy(e.target, false); }
  };
  await load();
}

// ------------------------------------------------------------------ Patterns

async function pagePatterns(el) {
  el.innerHTML = header("Patterns", "Recurring impersonation and scam patterns across your findings") + `
    <div class="grid g2" id="ptGrid">${skel()}${skel()}${skel()}${skel()}</div>`;
  const [findings, fraud, clusters] = await Promise.all([
    attempt(() => api("/v1/findings?limit=500")),
    attempt(() => api("/v1/fraud/numbers?limit=100")),
    attempt(() => api("/v1/graph/clusters?min_size=2&min_weight=0&limit=50")),
  ]);
  const items = failed(findings) ? [] : (findings.items || []);
  const tally = (fn) => {
    const m = {};
    items.forEach((f) => { const k = fn(f); if (k) m[k] = (m[k] || 0) + 1; });
    return Object.entries(m).sort((a, b) => b[1] - a[1]);
  };
  const renderRows = (rows, empty) => rows.length ? `<table><tbody>${rows.map(([k, v]) => `<tr><td>${label(k)}</td><td><div style="background:var(--chart-1);height:8px;border-radius:4px;min-width:4px;width:${Math.round((v / rows[0][1]) * 100)}%"></div></td><td>${v}</td></tr>`).join("")}</tbody></table>` : emptyHtml(empty);
  const cats = tally((f) => f.category);
  const perms = tally((f) => f.category === "lookalike-domain" ? (f.evidence?.permutation?.type || "unknown") : null);
  const sites = tally((f) => f.category === "social-impersonation" ? (f.evidence?.site || "unknown") : null);
  const labels = {};
  if (!failed(fraud)) (fraud.items || []).forEach((n) => (n.labels || []).forEach((l) => { labels[l] = (labels[l] || 0) + 1; }));
  const labelRows = Object.entries(labels).sort((a, b) => b[1] - a[1]);
  const clusterCount = failed(clusters) ? 0 : (clusters.clusters || []).length;
  $("#ptGrid").innerHTML = `
    <div class="card"><h2>Findings by category</h2>${renderRows(cats, "No findings yet.")}</div>
    <div class="card"><h2>Lookalike patterns</h2><p class="muted small">How the impersonating domains were generated (dictionary, tld-swap, homoglyph, …).</p>${renderRows(perms, "No lookalike findings yet.")}</div>
    <div class="card"><h2>Social impersonation sites</h2>${renderRows(sites, "No social impersonation findings yet.")}</div>
    <div class="card"><h2>Scam patterns &amp; campaigns</h2>
      <p class="muted small">Fraud report labels and graph clusters of shared infrastructure.</p>
      ${renderRows(labelRows, "No fraud reports yet.")}
      <p class="muted small" style="margin-top:10px">Campaign clusters (2+ linked entities): <b>${clusterCount}</b> — <a href="#/graph">open Campaign Graph</a></p></div>`;
}

// ------------------------------------------------------------------ Brand Setup

async function pageSetup(el) {
  el.innerHTML = header("Brand Setup", "Your brand and what KOOPA watches for it. Edit and save again any time") + `
    <div class="grid g2">
      <div class="card"><h2>1. Brand</h2>
        <label for="suBrand">Brand name</label><input id="suBrand" placeholder="e.g. Acme Bank">
        <label for="suAliases">Aliases (comma separated)</label><input id="suAliases" placeholder="Acme, Acme Bank Ltd">
        <label for="suDomains">Official domains (one per line)</label><textarea id="suDomains" rows="3" placeholder="acme.com&#10;acme.com.pk"></textarea>
        <label for="suKeywords">Keywords / news terms (comma separated)</label><input id="suKeywords" placeholder="acme scam, acme fake app">
      </div>
      <div class="card"><h2>2. More assets (optional)</h2>
        <label for="suEmailDomains">Email domains (one per line)</label><textarea id="suEmailDomains" rows="2"></textarea>
        <label for="suSocial">Social accounts (platform:handle, one per line)</label><textarea id="suSocial" rows="2" placeholder="twitter:acmebank&#10;facebook:acmebank"></textarea>
        <label for="suApps">Mobile apps (package id, one per line)</label><textarea id="suApps" rows="2" placeholder="com.acme.bank"></textarea>
        <label for="suPhones">Helplines / phone numbers (one per line)</label><textarea id="suPhones" rows="2"></textarea>
        <label for="suPeople">People / VIPs (one per line)</label><textarea id="suPeople" rows="2"></textarea>
        <label for="suVendors">Vendors (name | domain, one per line)</label><textarea id="suVendors" rows="2" placeholder="Payments Co | payments.example"></textarea>
      </div>
    </div>
    <div class="card" style="margin-top:16px"><h2>3. Run</h2>
      <label style="display:flex;gap:8px;align-items:center"><input type="checkbox" id="suRunAll" checked> Run all ready collectors after saving</label>
      <label for="suWebhook">Alert webhook URL (optional)</label><input id="suWebhook" placeholder="https://hooks.example/koopa">
      <button id="suSave" style="margin-top:10px">Save setup</button>
      <div id="suOut" style="margin-top:12px"></div>
    </div>`;
  const lines = (id) => ($(id).value || "").split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);
  // Pre-fill from saved assets so this page edits them instead of only adding.
  const saved = (await safe(() => api("/v1/assets?limit=1000"), { items: [] })).items || [];
  const of = (t) => saved.filter((a) => a.type === t);
  const savedBrand = of("brand")[0];
  const fill = (id, v) => { $(id).value = v; };
  if (savedBrand) {
    fill("#suBrand", savedBrand.value);
    fill("#suAliases", (savedBrand.attributes?.aliases || []).join(", "));
    fill("#suKeywords", (savedBrand.attributes?.keywords || []).join(", "));
  }
  fill("#suDomains", of("domain").map((a) => a.value).join("\n"));
  fill("#suEmailDomains", of("email_domain").map((a) => a.value).join("\n"));
  fill("#suSocial", of("social_account").map((a) => `${a.attributes?.platform || "web"}:${a.value}`).join("\n"));
  fill("#suApps", of("mobile_app").map((a) => a.value).join("\n"));
  fill("#suPhones", of("phone_number").map((a) => a.value).join("\n"));
  fill("#suPeople", of("person").map((a) => a.value).join("\n"));
  fill("#suVendors", of("vendor").map((a) => a.value + (a.attributes?.domains?.[0] ? ` | ${a.attributes.domains[0]}` : "")).join("\n"));
  if (of("brand").length > 1) $("#suOut").innerHTML = `<div class="banner">This workspace has ${of("brand").length} brands; this page edits "${esc(savedBrand.value)}". Edit the others in Assets.</div>`;
  $("#suSave").onclick = async (e) => {
    const btn = e.target; busy(btn, true);
    const out = [];
    try {
      const brand = $("#suBrand").value.trim();
      if (!brand) throw new Error("Brand name is required");
      const brandAttrs = { aliases: lines("#suAliases"), keywords: lines("#suKeywords") };
      const tasks = [];
      if (savedBrand && savedBrand.value !== brand) {
        // Renamed: update the same brand asset rather than adding a second brand.
        const r = await attempt(() => api(`/v1/assets/${savedBrand.id}`, { method: "PATCH", body: { value: brand, attributes: { ...savedBrand.attributes, ...brandAttrs } } }));
        if (failed(r)) out.push(`✗ brand ${brand}: ${r.message}`);
      } else tasks.push(["brand", brand, brandAttrs]);
      lines("#suDomains").forEach((d) => tasks.push(["domain", d, {}]));
      lines("#suEmailDomains").forEach((d) => tasks.push(["email_domain", d, {}]));
      lines("#suSocial").forEach((row) => { const [p, h] = row.split(":").map((x) => (x || "").trim()); if (p && h) tasks.push(["social_account", h, { platform: p }]); });
      lines("#suApps").forEach((p) => tasks.push(["mobile_app", p, {}]));
      lines("#suPhones").forEach((p) => tasks.push(["phone_number", p, {}]));
      lines("#suPeople").forEach((p) => tasks.push(["person", p, {}]));
      lines("#suVendors").forEach((row) => { const [n, d] = row.split("|").map((x) => (x || "").trim()); if (n) tasks.push(["vendor", n, d ? { domains: [d] } : {}]); });
      // Lines removed from the form: delete those assets (after confirming).
      const keep = new Set(tasks.map(([t, v]) => `${t}|${v}`));
      const managed = ["domain", "email_domain", "social_account", "mobile_app", "phone_number", "person", "vendor"];
      const gone = saved.filter((a) => managed.includes(a.type) && !keep.has(`${a.type}|${a.value}`));
      if (gone.length && !confirm(`Remove ${gone.length} asset(s) you deleted from this form?\n\n${gone.map((a) => `${label(a.type)}: ${a.value}`).join("\n")}`)) throw new Error("Not saved");
      let created = 0;
      for (const [type, value, attrs] of tasks) {
        const prev = saved.find((a) => a.type === type && a.value === value);
        const crit = prev ? prev.criticality : 5;
        const r = await attempt(() => api("/v1/assets", { method: "POST", body: { type, value, attributes: attrs, criticality: crit } }));
        if (failed(r)) out.push(`✗ ${type} ${value}: ${r.message}`); else created += 1;
      }
      for (const a of gone) {
        const r = await attempt(() => api(`/v1/assets/${a.id}`, { method: "DELETE" }));
        if (failed(r)) out.push(`✗ remove ${a.value}: ${r.message}`);
      }
      out.unshift(`Saved ${created} asset(s)${gone.length ? `, removed ${gone.length}` : ""}.`);
      if ($("#suRunAll").checked) {
        const q = await attempt(() => api("/v1/collectors/run-all", { method: "POST" }));
        out.push(failed(q) ? `Collectors: ${q.message}` : `Queued ${(q || []).length} collector(s).`);
      }
      const webhook = $("#suWebhook").value.trim();
      if (webhook) {
        const ch = await attempt(() => api("/v1/alerts/channels", { method: "POST", body: { type: "webhook", name: "Brand alerts", secrets: { url: webhook } } }));
        if (failed(ch)) out.push(`Alert channel: ${ch.message}`);
        else {
          const rule = await attempt(() => api("/v1/alerts/rules", { method: "POST", body: { name: "High findings", min_severity: "high", channel_ids: [ch.id] } }));
          out.push(failed(rule) ? `Alert rule: ${rule.message}` : "Alert channel + high-severity rule created.");
        }
      }
      $("#suOut").innerHTML = `<div class="banner ok">${out.map(esc).join("<br>")}</div>`;
    } catch (err) { toast(err.message, true); } finally { busy(btn, false); }
  };
}

// ------------------------------------------------------------------ Dark Web

async function pageDarkWeb(el) {
  el.innerHTML = header("Dark Web", "Ransomware leak-site claims and chatter. KOOPA keeps metadata only, never the dumps") + `
    <div class="grid g4" style="margin-bottom:16px" id="dwcards">${skel()}</div>
    <div class="grid g2" style="margin-bottom:16px">
      <div class="card"><h2>Sources</h2><div id="dwstatus">${skel()}</div>
        <h3 style="margin-top:12px">Preview ransomware feed</h3>
        <form class="row" id="dwsearch"><input class="grow" name="q" placeholder="brand name or domain" required>
          <button type="submit">Search</button></form>
        <div id="dwsearchout" style="margin-top:8px"></div></div>
      <div class="card"><h2>Groups</h2><div id="dwgroups">${skel()}</div></div>
    </div>
    <div class="card"><div class="row" style="justify-content:space-between;align-items:center">
      <h2>Mentions</h2>
      <select id="dwcat"><option value="">All</option>
        ${["ransomware-victim","vendor-breach","data-leak-mention","darkweb-chatter"].map((c) => `<option value="${c}">${label(c)}</option>`).join("")}
      </select></div>
      <div id="dwmentions">${skel()}</div></div>`;

  const load = async () => {
    const [st, mentions, groups] = await Promise.all([
      attempt(() => api("/v1/darkweb/status")),
      api("/v1/darkweb/mentions?limit=50"),
      attempt(() => api("/v1/darkweb/groups")),
    ]);
    const items = mentions.items || [];
    const tenant = items.filter((m) => m.category === "ransomware-victim").length;
    const vendors = items.filter((m) => m.category === "vendor-breach").length;
    const recent = items.filter((m) => (Date.now() - Date.parse(m.observed_at || 0)) < 30 * 864e5).length;
    $("#dwcards").innerHTML = [
      ["Tenant listings", tenant],
      ["Vendor listings", vendors],
      ["Mentions (30d)", recent],
      ["Active groups", failed(groups) ? "—" : (groups.items || []).length],
    ].map(([t, n]) => `<div class="card"><div class="muted small">${esc(t)}</div><div style="font-size:28px;font-weight:700">${n}</div></div>`).join("");
    const src = failed(st) ? "" : Object.entries(st.sources || {}).map(([k, v]) =>
      `<tr><td>${label(k)}</td><td>${typeof v === "boolean" ? (v ? '<span class="pill sev-low">on</span>' : '<span class="pill sev-info">off</span>') : esc(v)}</td></tr>`).join("");
    $("#dwstatus").innerHTML = failed(st) ? failHtml(st) : src ? `<table><tbody>${src}</tbody></table>` : emptyHtml("The API reports no dark web sources.");
    $("#dwgroups").innerHTML = failed(groups) ? failHtml(groups) : (groups.items || []).length ? `<table><thead><tr><th>Group</th><th>Mentions</th><th>Last seen</th></tr></thead><tbody>
      ${(groups.items || []).map((g) => `<tr data-group="${esc(g.group)}"><td><b>${esc(g.group)}</b><div class="muted small">${(g.categories||[]).map(label).join(", ")}</div></td>
        <td>${g.mentions}</td><td class="muted small">${ago(g.last_seen)}</td></tr>`).join("")}</tbody></table>` : emptyHtml("No threat groups seen in mentions yet.");
    $$("[data-group]", $("#dwgroups")).forEach((row) => row.onclick = () => {
      $("#dwcat").value = "";
      toast(`Group ${row.dataset.group}: open mentions filtered by group via API`);
    });
    const cat = $("#dwcat").value;
    const qs = new URLSearchParams({ limit: "50" });
    if (cat) qs.set("category", cat);
    const page = cat ? await api(`/v1/darkweb/mentions?${qs}`) : mentions;
    $("#dwmentions").innerHTML = page.items.length ? `<table><thead><tr><th>Category</th><th>Victim</th><th>Group</th><th>Confidence</th><th>Source</th><th>When</th></tr></thead><tbody>
      ${page.items.map((m) => `<tr${m.finding_id ? ` data-finding="${esc(m.finding_id)}" tabindex="0" style="cursor:pointer" title="Open the finding"` : ""}>
        <td><span class="tag">${label(m.category)}</span>${m.suspicious ? ' <span class="pill sev-medium">suspicious</span>' : ""}${m.screenshot ? ' <span class="tag">screenshot</span>' : ""}${m.ai_risk ? ` <span class="muted small">AI: ${esc(m.ai_risk)}</span>` : ""}</td>
        <td>${esc(m.victim)}${m.domain ? `<div class="muted small mono">${esc(m.domain)}</div>` : ""}
          <div class="muted small trunc">${esc(m.snippet || "")}</div></td>
        <td>${esc(m.group)}</td>
        <td><span class="pill">${Math.round((m.confidence || 0) * 100)}%</span> <span class="muted small">${label(m.match_kind)}</span></td>
        <td><span class="tag">${esc(m.source)}</span></td>
        <td class="muted small">${ago(m.observed_at)}</td>
      </tr>`).join("")}</tbody></table>` : emptyHtml("No mentions yet. Run the collectors or import a keyword feed.", COLLECTORS);
    $$("tr[data-finding]", $("#dwmentions")).forEach((tr) => {
      tr.onclick = () => showFinding(tr.dataset.finding);
      tr.onkeydown = (e) => { if (e.key === "Enter") tr.click(); };
    });
  };
  $("#dwcat").onchange = () => load();
  $("#dwsearch").onsubmit = async (e) => {
    e.preventDefault();
    const q = new FormData(e.target).get("q");
    busy(e.submitter, true);
    try {
      const r = await api(`/v1/darkweb/search?q=${encodeURIComponent(q)}`, { method: "POST" });
      $("#dwsearchout").innerHTML = `<div class="banner ok">Preview only (not stored): ${r.total} hit(s)</div>
        ${(r.items || []).slice(0, 8).map((i) => `<div class="small"><b>${esc(i.victim)}</b>, listed by ${esc(i.group)}, <span class="mono">${esc(i.domain || "—")}</span></div>`).join("") || "<div class='muted small'>No hits</div>"}`;
    } catch (err) { toast(err.message, true); } finally { busy(e.submitter, false); }
  };
  await load();
}

// ------------------------------------------------------------------ Identity

async function pageIdentity(el) {
  el.innerHTML = header("Identity Exposure", "Stealer logs, session cookies and secret leaks. Identities stay masked until an analyst reveals them") + `
    <div class="card" style="margin-bottom:16px"><h2>Sources</h2><div id="istatus">${skel()}</div></div>
    <div class="card" style="margin-bottom:16px"><h2>Exposed people</h2><div id="ipeople">${skel()}</div></div>
    <div class="card"><div class="row" style="justify-content:space-between;align-items:center">
      <h2>Exposures</h2>
      <select id="icat"><option value="">All categories</option>
        ${["leaked-credential","infostealer-infection","session-cookie-exposure","breach-exposure","secret-leak","vip-exposure"].map((c) => `<option value="${c}">${label(c)}</option>`).join("")}
      </select></div>
      <div id="iexps">${skel()}</div></div>
    <details class="card" style="margin-top:16px"><summary><b>Manual tools</b> <span class="muted small">one-off checks; the collectors above run on their own</span></summary>
      <div class="grid g2" style="margin-top:12px">
        <div><h3>Hudson Rock domain check</h3>
          <form class="row" id="ihr"><input class="grow" name="domain" placeholder="company.com" required>
            <button type="submit">Check</button></form>
          <div id="ihrout" style="margin-top:8px"></div></div>
        <div><h3>Import stealer log</h3>
          <p class="muted small">Upload a combo list or Passwords.txt zip. Plaintext never appears in list views.</p>
          <form id="iimp"><input type="file" name="file" required>
            <label class="row" style="margin-top:8px;align-items:center;gap:6px"><input type="checkbox" name="require_match" checked> Require asset match</label>
            <button type="submit" style="margin-top:8px">Import</button></form>
          <div id="iimpout" style="margin-top:8px"></div></div>
      </div></details>`;

  const statusBox = $("#istatus");
  const peopleBox = $("#ipeople");
  const expsBox = $("#iexps");

  const loadStatus = async () => {
    const s = await attempt(() => api("/v1/identity/status"));
    if (failed(s)) { statusBox.innerHTML = failHtml(s); return; }
    const rows = Object.entries(s.sources || {}).map(([k, v]) =>
      `<tr><td>${label(k)}</td><td>${v ? '<span class="pill sev-low">configured</span>' : '<span class="pill sev-info">not configured</span>'}</td></tr>`).join("");
    statusBox.innerHTML = rows ? `<table><tbody>${rows}</tbody></table>` : emptyHtml("The API reports no identity sources.");
  };

  const loadPeople = async () => {
    const page = await attempt(() => api("/v1/identity/people?limit=20"));
    if (failed(page)) { peopleBox.innerHTML = failHtml(page); return; }
    peopleBox.innerHTML = page.items.length ? `<table><thead><tr><th>Identity</th><th>Exposures</th><th>Live cookie</th><th>Last seen</th></tr></thead><tbody>
      ${page.items.map((p) => `<tr><td class="mono">${esc(p.display || p.person_key.slice(0, 12) + "…")}</td><td>${p.exposures}</td>
        <td>${p.has_live_cookie ? '<span class="pill sev-high">yes</span>' : "—"}</td><td class="muted small">${ago(p.last_seen)}</td></tr>`).join("")}
      </tbody></table>` : emptyHtml("No exposed people yet. Import a stealer log below or run the collectors.", COLLECTORS);
  };

  const loadExposures = async () => {
    const cat = $("#icat").value;
    const qs = new URLSearchParams({ limit: "50" });
    if (cat) qs.set("category", cat);
    const page = await api(`/v1/identity/exposures?${qs}`);
    expsBox.innerHTML = page.items.length ? `<table><thead><tr><th>Category</th><th>Identity</th><th>Service</th><th>Signals</th><th>When</th><th></th></tr></thead><tbody>
      ${page.items.map((x) => `<tr>
        <td><span class="tag">${label(x.category)}</span></td>
        <td class="mono">${esc(x.email || x.username || "—")}${x.password ? `<div class="muted small">pwd ${esc(x.password)}</div>` : ""}</td>
        <td class="small trunc">${esc(x.service_domain || x.service_url || "—")}</td>
        <td class="small">${Object.keys(x.signals || {}).filter((k) => x.signals[k]).map((k) => `<span class="tag">${label(k)}</span>`).join(" ") || "—"}</td>
        <td class="muted small">${ago(x.observed_at)}</td>
        <td><button class="ghost small" data-reveal="${esc(x.id)}">Reveal</button>
          ${x.finding_id ? `<a class="small" href="#/findings/${esc(x.finding_id)}">Finding</a>` : ""}</td>
      </tr>`).join("")}</tbody></table>` : emptyHtml("No exposures yet. Import a stealer log or run the collectors.", COLLECTORS);
    $$("[data-reveal]", expsBox).forEach((b) => b.onclick = async () => {
      try {
        const r = await api(`/v1/identity/exposures/${b.dataset.reveal}/reveal`, { method: "POST" });
        toast(`Revealed (audited): ${r.email || r.username || "—"}`);
      } catch (err) { toast(err.message, true); }
    });
  };

  $("#icat").onchange = () => loadExposures();
  $("#ihr").onsubmit = async (e) => {
    e.preventDefault();
    const domain = new FormData(e.target).get("domain");
    busy(e.submitter, true);
    try {
      const r = await api(`/v1/identity/check/hudsonrock?domain=${encodeURIComponent(domain)}`, { method: "POST" });
      $("#ihrout").innerHTML = `<dl class="kv"><dt>Total</dt><dd>${r.total_compromised}</dd>
        <dt>Employees</dt><dd>${r.employees}</dd><dt>Third party</dt><dd>${r.third_party}</dd>
        <dt>Families</dt><dd>${(r.stealer_families || []).map((f) => `<span class="tag">${esc(f)}</span>`).join(" ") || "—"}</dd></dl>
        <p class="muted small">Aggregates only. This check stores no per-person rows.</p>`;
    } catch (err) { toast(err.message, true); } finally { busy(e.submitter, false); }
  };
  $("#iimp").onsubmit = async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const file = fd.get("file");
    if (!file || !file.size) { toast("Choose a file", true); return; }
    const qs = new URLSearchParams({
      filename: file.name || "upload.txt",
      require_match: fd.get("require_match") === "on" ? "true" : "false",
      process: "true",
    });
    busy(e.submitter, true);
    try {
      const res = await fetch(`/v1/identity/import?${qs}`, {
        method: "POST",
        headers: { ...authHeaders(), "Content-Type": "application/octet-stream" },
        body: file,
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.detail || res.statusText);
      $("#iimpout").innerHTML = `<div class="banner ok">Matched ${body.matched}, created ${body.exposures_created}, duplicates ${body.duplicates}, ignored ${body.ignored}</div>`;
      toast("Import complete");
      await Promise.all([loadPeople(), loadExposures()]);
    } catch (err) { toast(err.message, true); } finally { busy(e.submitter, false); }
  };

  await Promise.all([loadStatus(), loadPeople(), loadExposures()]);
}

// ------------------------------------------------------------------ Fraud

function numbersTable(items) {
  if (!items.length) return emptyHtml("No scam numbers yet. They come from the Telegram collector and saved complaints.");
  return `<table><thead><tr><th>Number</th><th>Reports</th><th>Type</th><th>Channels</th><th>Last seen</th></tr></thead><tbody>${items.map((n) => `
    <tr><td class="mono nowrap"><b>${esc(n.number)}</b></td><td>${n.reports}</td><td>${n.labels.map((l) => `<span class="tag">${label(l)}</span>`).join("")}</td><td class="small">${n.channels.map(label).join(", ")}</td><td class="muted small">${ago(n.last_seen)}</td></tr>`).join("")}</tbody></table>`;
}

async function pageFraud(el) {
  el.innerHTML = header("Fraud Intelligence", "Scam numbers, mule accounts, phishing links and scam channels found by the collectors") + `
    <div class="card" style="margin-bottom:16px"><h2>Sources</h2><div id="fsrc">${skel(2)}</div></div>
    <div class="card" style="margin-bottom:16px"><h2>Fraud findings</h2><div id="ffind">${skel()}</div></div>
    <div class="grid g2">
      <div class="card"><h2>Top scam numbers</h2><div id="nums">${skel()}</div></div>
      <div class="card"><h2>Recent complaints</h2><div id="reps">${skel()}</div></div>
    </div>`;
  const [cols, finds, nums, reps] = await Promise.all([
    attempt(() => api("/v1/collectors")),
    attempt(() => api("/v1/findings?module=fraud&limit=100")),
    attempt(() => api("/v1/fraud/numbers?limit=10")),
    attempt(() => api("/v1/fraud/reports?limit=20")),
  ]);
  const fraudCols = failed(cols) ? [] : cols.filter((c) => c.module === "fraud");
  $("#fsrc").innerHTML = failed(cols) ? failHtml(cols) : `<table><thead><tr><th>Collector</th><th>Status</th><th>Events</th><th>Last run</th><th></th></tr></thead><tbody>${fraudCols.map((c) => `
    <tr><td class="mono">${esc(c.name)}${c.need ? `<span class="muted small block">${esc(c.need)}</span>` : ""}</td>
      <td>${runStatusPill(c.last_status, c.last_error || c.need, collectorReady(c))}</td>
      <td>${c.last_event_count ?? "—"}</td><td class="muted small">${ago(c.last_run_at)}</td>
      <td><button class="ghost small" data-run="${esc(c.name)}" ${collectorReady(c) ? "" : "disabled"}>Run now</button></td></tr>`).join("")}</tbody></table>`;
  const fitems = failed(finds) ? [] : finds.items;
  $("#ffind").innerHTML = failed(finds) ? failHtml(finds) : fitems.length ? findingsTable(fitems) : emptyHtml("No fraud findings yet. Turn on a source above and run it.", ["Collectors", "#/collectors"]);
  $("#nums").innerHTML = failed(nums) ? failHtml(nums) : numbersTable(nums.items);
  $("#reps").innerHTML = failed(reps) ? failHtml(reps) : reps.items.length ? `<table><thead><tr><th>Channel</th><th>Message</th><th>Type</th><th>Score</th><th>Received</th></tr></thead><tbody>${reps.items.map((r) => `
      <tr><td><span class="tag">${label(r.channel)}</span></td><td><div class="trunc">${esc(r.raw_text)}</div><div class="muted small">${(r.numbers || []).join(", ")}</div></td><td>${r.scam_label ? `<span class="pill sev-high">${label(r.scam_label)}</span>` : '<span class="muted">—</span>'}</td><td>${r.scam_score != null ? Math.round(r.scam_score * 100) + "%" : "—"}</td><td class="muted small">${ago(r.reported_at || r.created_at)}</td></tr>`).join("")}</tbody></table>` : `<div class="empty">No complaints yet</div>`;
  $$("[data-run]", el).forEach((b) => b.onclick = async () => {
    busy(b, true);
    try { await api(`/v1/collectors/${encodeURIComponent(b.dataset.run)}/run`, { method: "POST" }); toast(`Queued ${b.dataset.run}`); }
    catch (err) { toast(err.message, true); } finally { busy(b, false); }
  });
  bindFindingLinks(el);
}

// ------------------------------------------------------------------ AI Analyst

async function pageAnalyst(el) {
  const status = await safe(() => api("/v1/analyst/status"));
  const llm = status?.llm?.configured;
  el.innerHTML = header("AI Analyst", "Turn reports into STIX, ask questions about your threats, get briefings") + `
    ${llm ? `<div class="banner ok">Connected to ${esc(status.llm.provider)}, model ${esc(status.llm.model)}</div>` :
      `<div class="banner">No LLM key configured: report extraction and STIX export work; Ask and AI narratives need <code>KOOPA_ANTHROPIC_API_KEY</code>.</div>`}
    <div class="tabs"><button class="on" data-tab="ask">Ask</button><button data-tab="report">Report to STIX</button><button data-tab="brief">Briefing</button></div>
    <div data-pane="ask" class="card"><h2>Ask about your threats</h2>
      <form id="af"><textarea name="question" placeholder="Who is targeting us this week and how?" required style="min-height:70px"></textarea>
        <div class="row" style="margin-top:8px">${["Which campaigns target us this week?", "What are our most critical open findings?", "Which scam numbers are most reported?"].map((q) => `<button type="button" class="ghost small" data-q="${esc(q)}">${esc(q)}</button>`).join("")}
        <button type="submit" style="margin-left:auto" ${llm ? "" : "disabled"}>Ask</button></div></form>
      <div id="aout" style="margin-top:14px"></div></div>
    <div data-pane="report" class="card hidden"><h2>Threat report to STIX 2.1</h2>
      <form id="rf"><input name="title" placeholder="Report title" style="width:100%;margin-bottom:8px"><textarea name="text" placeholder="Paste threat report text (defanged IOCs like hxxp://evil[.]top are handled)" required style="min-height:160px"></textarea>
        <div class="row" style="margin-top:8px"><label style="display:flex;gap:6px;align-items:center;margin:0"><input type="checkbox" name="submit"> add IOCs to the graph</label>
          <label style="display:flex;gap:6px;align-items:center;margin:0"><input type="checkbox" name="enrich" ${llm ? "checked" : "disabled"}> AI enrichment</label><button type="submit" style="margin-left:auto">Extract</button></div></form>
      <div id="rout" style="margin-top:14px"></div></div>
    <div data-pane="brief" class="card hidden"><h2>Threat briefing</h2>
      <form class="row" id="bf"><div><label>Period (days)</label><input name="days" type="number" value="7" min="1" max="90" style="width:100px"></div><button>Generate briefing</button></form>
      <div id="bout" style="margin-top:14px"></div></div>`;
  $$("[data-tab]", el).forEach((b) => b.onclick = () => {
    $$("[data-tab]", el).forEach((x) => x.classList.toggle("on", x === b));
    $$("[data-pane]", el).forEach((p) => p.classList.toggle("hidden", p.dataset.pane !== b.dataset.tab));
  });
  $$("[data-q]", el).forEach((b) => b.onclick = () => { $("#af textarea").value = b.dataset.q; });
  $("#af").onsubmit = async (e) => {
    e.preventDefault();
    const btn = $("button[type=submit]", e.target); busy(btn, true);
    $("#aout").innerHTML = `<div class="loading">Claude is investigating your data…</div>`;
    try {
      const r = await api("/v1/analyst/ask", { method: "POST", body: { question: new FormData(e.target).get("question") } });
      const answer = esc(r.answer).replace(/\[(finding|entity|case):\s*([0-9a-f-]{36})\]/gi, (_, t, id) => t === "finding" ? `<a href="#" data-finding="${id}">[finding]</a>` : `<span class="tag">${t}</span>`);
      $("#aout").innerHTML = `<div class="answer">${answer}</div>
        ${r.citations.length ? `<h3>Evidence</h3>${r.citations.map((c) => `<div class="small"><span class="tag">${esc(c.type)}</span>${c.type === "finding" ? `<a href="#" data-finding="${esc(c.id)}">${esc(c.label)}</a>` : esc(c.label)}</div>`).join("")}` : ""}
        <p class="muted small">${r.tool_calls.length} tool calls in ${r.iterations} steps, model ${esc(r.model)}</p>`;
      bindFindingLinks($("#aout"));
    } catch (err) { $("#aout").innerHTML = `<div class="banner">${esc(err.message)}</div>`; } finally { busy(btn, false); }
  };
  $("#rf").onsubmit = async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const btn = $("button[type=submit]", e.target); busy(btn, true);
    try {
      const r = await api("/v1/analyst/reports", { method: "POST", body: { title: fd.get("title") || null, text: fd.get("text"), submit: fd.get("submit") === "on", enrich: fd.get("enrich") === "on", mode: "sync" } });
      $("#rout").innerHTML = `<div class="row" style="margin-bottom:10px">${Object.entries(r.counts || {}).map(([k, n]) => `<span class="tag">${label(k)} ${n}</span>`).join("")}<button class="small" style="margin-left:auto" id="dlstix">Download STIX bundle</button></div>
        <div class="grid g2"><div><h3>Indicators (${r.iocs.length})</h3><table><tbody>${r.iocs.map((i) => `<tr><td><span class="tag">${esc(i.type)}</span></td><td class="mono">${esc(i.value)}</td><td class="muted small">${i.defanged ? "re-fanged" : ""}</td></tr>`).join("") || '<tr><td class="muted">None</td></tr>'}</tbody></table></div>
          <div><h3>ATT&amp;CK techniques (${r.ttps.length})</h3><table><tbody>${r.ttps.map((t) => `<tr><td class="mono"><a href="https://attack.mitre.org/techniques/${esc(t.value.replace(".", "/"))}/" target="_blank" rel="noopener">${esc(t.value)}</a></td><td>${esc(t.attributes?.name || "")}</td></tr>`).join("") || '<tr><td class="muted">None</td></tr>'}</tbody></table>
          ${(r.cves || []).length ? `<h3>CVEs</h3>${r.cves.map((c) => `<span class="tag">${esc(c.value)}</span>`).join("")}` : ""}</div></div>
        ${r.enrichment?.summary ? `<h3>AI summary</h3><p class="answer">${esc(r.enrichment.summary)}</p>` : ""}`;
      $("#dlstix").onclick = () => download(`${(fd.get("title") || "report").replace(/\W+/g, "-")}.stix.json`, r.stix);
    } catch (err) { toast(err.message, true); } finally { busy(btn, false); }
  };
  $("#bf").onsubmit = async (e) => {
    e.preventDefault();
    const btn = $("button", e.target); busy(btn, true);
    try {
      const r = await api("/v1/analyst/briefing", { method: "POST", body: { days: Number(new FormData(e.target).get("days")), narrative: !!llm } });
      const d = r.digest, t = d.totals;
      $("#bout").innerHTML = `${r.narrative ? `<div class="answer card" style="margin-bottom:14px">${esc(r.narrative)}</div>` : ""}
        <div class="grid g4" style="margin-bottom:12px">${Object.entries(t).slice(0, 8).map(([k, v]) => `<div class="card kpi"><span class="label">${label(k)}</span><span class="value" style="font-size:22px">${v}</span></div>`).join("")}</div>
        <h3>Top risks</h3>${findingsTable(d.top_risks, true)}`;
      bindFindingLinks($("#bout"));
    } catch (err) { toast(err.message, true); } finally { busy(btn, false); }
  };
}

// ------------------------------------------------------------------ Detection

function gapsTable(gaps) {
  if (!gaps.length) return `<div class="empty">No gaps: every observed technique is covered</div>`;
  return `<table><thead><tr><th>#</th><th>Technique</th><th>Tactic</th><th>Seen</th><th>Max risk</th></tr></thead><tbody>${gaps.map((g) => `
    <tr><td>${g.rank}</td><td><a href="${esc(g.url)}" target="_blank" rel="noopener" class="mono">${esc(g.technique_id)}</a> ${esc(g.name)}</td><td class="small">${g.tactics.map(label).join(", ")}</td><td>${g.observations}</td><td>${g.max_risk ?? "—"}</td></tr>`).join("")}</tbody></table>`;
}
function rulesList(rules) {
  return `<table><thead><tr><th>Format</th><th>Rule</th><th>IOCs</th><th></th></tr></thead><tbody>${rules.map((r, i) => `
    <tr><td><span class="tag">${esc(r.format)}</span></td><td><div class="trunc">${esc(r.title)}</div><div class="muted small">${(r.techniques || []).join(", ")}</div></td><td>${r.indicator_count}</td><td><button class="ghost small" data-rv="${i}">View</button></td></tr>`).join("")}</tbody></table>`;
}
function bindRuleView(el, rules) {
  $$("[data-rv]", el).forEach((b) => b.onclick = () => showRule(rules[Number(b.dataset.rv)]));
}
async function showRule(rule) {
  const full = rule.content ? rule : await api(`/v1/detection/rules/${rule.id}`);
  const ext = { sigma: "yml", yara: "yar", kql: "kql", spl: "spl" }[full.format];
  const body = openDrawer(esc(full.title), `
    <div class="row" style="margin-bottom:10px"><span class="tag">${esc(full.format)}</span>${sevPill(full.level)}${full.status ? stPill(full.status) : ""}<span class="muted small">${full.indicator_count} indicators</span></div>
    <pre class="code">${esc(full.content)}</pre>
    <div class="row" style="margin-top:12px"><button id="rdl">Download .${ext}</button><button class="ghost" id="rcp">Copy</button>
      ${full.id ? `<div style="margin-left:auto"><label>Status</label><select id="rst">${options(RULE_STATUSES, full.status)}</select></div><button class="ghost" id="rsave">Save</button>` : ""}</div>`, `Rule ${esc(full.rule_id)}`);
  $("#rdl", body).onclick = () => download(`${full.rule_id}.${ext}`, full.content, "text/plain");
  $("#rcp", body).onclick = async () => { await navigator.clipboard.writeText(full.content); toast("Copied"); };
  if (full.id && $("#rsave", body)) $("#rsave", body).onclick = async () => {
    try { await api(`/v1/detection/rules/${full.id}`, { method: "PATCH", body: { status: $("#rst", body).value } }); toast("Rule status saved"); if (location.hash.startsWith("#/detection")) route(); }
    catch (err) { toast(err.message, true); }
  };
}

async function pageDetection(el) {
  el.innerHTML = header("Intel to detection", "Rules for your SIEM and an ATT&CK map of what you can and cannot detect", `<button class="ghost" id="nav">Download Navigator layer</button>`) + `
    <div class="tabs"><button class="on" data-tab="coverage">ATT&amp;CK coverage</button><button data-tab="rules">Rules</button><button data-tab="gen">Generate from IOCs</button></div>
    <div data-pane="coverage"><div id="cov">${skel()}</div></div>
    <div data-pane="rules" class="hidden card">
      <form class="row filters" id="rfil"><div><label>Format</label><select name="format">${options(["sigma", "yara", "kql", "spl"], "", "All")}</select></div>
        <div><label>Status</label><select name="status">${options(RULE_STATUSES, "", "All")}</select></div><div><label>Technique</label><input name="technique" placeholder="T1566"></div><button>Filter</button></form>
      <div id="rlist"></div></div>
    <div data-pane="gen" class="hidden card"><h2>Generate rules from an IOC list</h2>
      <form id="gf"><div class="row"><div class="grow"><label>Name</label><input name="name" placeholder="Scam wave December" style="width:100%"></div>
        <div><label>Severity</label><select name="severity">${options(SEVERITIES, "high")}</select></div></div>
        <div class="grid g3" style="margin-top:10px">${["domains", "urls", "ips", "hashes", "phones", "techniques"].map((k) => `<div><label>${label(k)}</label><textarea name="${k}" style="min-height:90px" placeholder="one per line"></textarea></div>`).join("")}</div>
        <div class="row" style="margin-top:10px">${["sigma", "yara", "kql", "spl"].map((f) => `<label style="display:flex;gap:5px;align-items:center;margin:0"><input type="checkbox" name="fmt" value="${f}" checked>${f.toUpperCase()}</label>`).join("")}
          <label style="display:flex;gap:5px;align-items:center;margin:0 0 0 14px"><input type="checkbox" name="store" checked> store rules</label><button style="margin-left:auto">Generate</button></div></form>
      <div id="gout" style="margin-top:14px"></div></div>`;
  $$("[data-tab]", el).forEach((b) => b.onclick = () => {
    $$("[data-tab]", el).forEach((x) => x.classList.toggle("on", x === b));
    $$("[data-pane]", el).forEach((p) => p.classList.toggle("hidden", p.dataset.pane !== b.dataset.tab));
  });
  $("#nav").onclick = async () => { try { download("koopa-attack-layer.json", await api("/v1/detection/coverage/navigator")); } catch (err) { toast(err.message, true); } };

  const cov = await api("/v1/detection/coverage");
  const s = cov.summary;
  $("#cov").innerHTML = `
    <div class="grid g4" style="margin-bottom:16px">
      <div class="card kpi accent"><span class="label">Techniques observed</span><span class="value">${s.observed}</span><span class="sub">in your intelligence</span></div>
      <div class="card kpi danger"><span class="label">Gaps</span><span class="value">${s.gaps}</span><span class="sub">observed, not detected</span></div>
      <div class="card kpi accent"><span class="label">Covered</span><span class="value">${s.covered}</span><span class="sub">${s.partial} partially</span></div>
      <div class="card kpi accent"><span class="label">Observed coverage</span><span class="value">${s.observed_coverage_pct == null ? "—" : s.observed_coverage_pct + "%"}</span><span class="sub">of ${s.techniques} in catalog</span></div>
    </div>
    <div class="grid g2"><div class="card"><h2>Ranked gaps</h2>${gapsTable(cov.gaps.slice(0, 15))}</div>
      <div class="card"><h2>By tactic</h2>${bars(Object.fromEntries(cov.matrix.filter((m) => m.counts.gap + m.counts.covered > 0).map((m) => [m.tactic.name, m.counts.gap + m.counts.covered])))}
        <h3>Declare an existing detection</h3>
        <form class="row" id="decl"><input name="technique_id" placeholder="T1566.002" required style="width:120px"><input name="source" placeholder="sentinel" value="manual" style="width:110px"><input class="grow" name="rule_name" placeholder="Rule name"><button>Add</button></form></div></div>`;
  $("#decl").onsubmit = async (e) => {
    e.preventDefault();
    try { await api("/v1/detection/coverage", { method: "POST", body: { entries: [Object.fromEntries(new FormData(e.target))] } }); toast("Coverage added"); route(); }
    catch (err) { toast(err.message, true); }
  };

  const loadRules = async (filters = {}) => {
    const qs = new URLSearchParams({ limit: 200 });
    for (const [k, v] of Object.entries(filters)) if (v) qs.set(k, v);
    const page = await api(`/v1/detection/rules?${qs}`);
    $("#rlist").innerHTML = page.items.length ? `<table><thead><tr><th>Format</th><th>Rule</th><th>Level</th><th>Status</th><th>IOCs</th><th>Version</th><th>Updated</th></tr></thead><tbody>${page.items.map((r, i) => `
      <tr class="click" data-rr="${i}"><td><span class="tag">${esc(r.format)}</span></td><td><div class="trunc">${esc(r.title)}</div><div class="muted small">${(r.techniques || []).join(", ")}</div></td><td>${sevPill(r.level)}</td><td>${stPill(r.status)}</td><td>${r.indicator_count}</td><td>v${r.version}</td><td class="muted small">${ago(r.updated_at)}</td></tr>`).join("")}</tbody></table>
      <p class="muted small">${page.total} rules. Rules in <b>test</b> or <b>stable</b> status count as coverage.</p>` : `<div class="empty">No stored rules yet. Generate them from a finding, a case or an IOC list.</div>`;
    $$("[data-rr]", el).forEach((r) => r.onclick = () => showRule(page.items[Number(r.dataset.rr)]));
  };
  $("#rfil").onsubmit = (e) => { e.preventDefault(); loadRules(Object.fromEntries(new FormData(e.target))); };
  loadRules();

  $("#gf").onsubmit = async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const iocs = Object.fromEntries(["domains", "urls", "ips", "hashes", "phones"].map((k) => [k, lines(fd.get(k) || "")]));
    const btn = $("button", e.target.lastElementChild); busy(btn, true);
    try {
      const r = await api("/v1/detection/rules/generate", { method: "POST", body: { name: fd.get("name") || null, severity: fd.get("severity"), iocs, techniques: lines(fd.get("techniques") || ""), formats: fd.getAll("fmt"), store: fd.get("store") === "on" } });
      $("#gout").innerHTML = `<div class="banner ok">${r.rules.length} rules from ${Object.entries(r.indicators).map(([k, n]) => `${n} ${esc(k)}`).join(", ")}${r.stored ? `. ${r.stored} stored` : ""}</div>
        ${r.excluded.length ? `<p class="small muted">Excluded (safe-listed or private): ${r.excluded.map((x) => esc(x.value)).join(", ")}</p>` : ""}
        ${r.rejected.length ? `<p class="small muted">Rejected: ${r.rejected.map((x) => `${esc(x.value)} (${esc(x.reason)})`).join(", ")}</p>` : ""}
        ${r.warnings.map((w) => `<div class="banner">${esc(w)}</div>`).join("")}${rulesList(r.rules)}`;
      bindRuleView($("#gout"), r.rules);
      loadRules();
    } catch (err) { toast(err.message, true); } finally { busy(btn, false); }
  };
}

// ------------------------------------------------------------------ AI Threats

const VERDICT_CLASS = { malicious: "sev-critical", suspicious: "sev-medium", clean: "st-resolved", not_found: "st-closed", unsupported: "st-closed" };
const verdictPill = (v) => `<span class="pill ${VERDICT_CLASS[v] || "st-closed"}">${label(v)}</span>`;

function aiReport(r) {
  const bad = r.verdict === "malicious" || r.verdict === "suspicious";
  const target = r.target || r.filename;
  let html = `<div class="banner ${bad ? "" : "ok"}"><b>${label(r.verdict)}</b>: ${esc(target)}${r.version ? " " + esc(r.version) : ""}, risk ${r.risk ?? 0} of 100
    ${r.url ? ` <a href="${esc(r.url)}" target="_blank" rel="noopener">open</a>` : ""}</div>`;
  if ((r.reasons || []).length) html += `<h3>Why</h3><ul>${r.reasons.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>`;
  const squat = (r.typosquat_of || [])[0] || r.impersonation;
  if (squat) html += `<p><span class="tag">typosquat</span> imitates <b>${esc(squat.target)}</b> (${label(squat.technique)})</p>`;
  if (r.metadata) {
    const m = r.metadata;
    html += `<h3>Metadata</h3><dl class="kv">${["author", "summary", "version", "first_release", "latest_release", "releases", "maintainers", "repository", "downloads", "likes", "created_at", "last_modified", "library", "pipeline_tag"]
      .filter((k) => m[k] !== undefined && m[k] !== null && m[k] !== "").map((k) => `<dt>${label(k)}</dt><dd>${/_release|_at|modified/.test(k) ? fmtDate(m[k]) : esc(m[k])}</dd>`).join("")}</dl>`;
  }
  if ((r.files || []).length) {
    html += `<h3>Model files (${r.files.length})</h3><table><thead><tr><th>File</th><th>Format</th><th>Verdict</th><th>Imports</th></tr></thead><tbody>${r.files.map((f) => `
      <tr><td class="mono">${esc(f.filename)}${f.partial ? ' <span class="muted small">(partial)</span>' : ""}</td><td>${esc(f.format)}</td><td>${verdictPill(f.verdict)}</td>
      <td class="small">${f.globals.filter((g) => g.risk !== "safe").map((g) => `<span class="tag" style="${g.risk === "dangerous" ? "background:var(--color-bad-soft);color:var(--color-bad)" : ""}">${esc(g.module)}.${esc(g.name)}</span>`).join("") || '<span class="muted">only safe imports</span>'}</td></tr>`).join("")}</tbody></table>`;
    if ((r.safe_files || []).length) html += `<p class="muted small">Safe weight files: ${r.safe_files.slice(0, 8).map(esc).join(", ")}</p>`;
  }
  if (r.globals && !r.files) {
    html += `<h3>Imports in the pickle</h3><table><tbody>${r.globals.map((g) => `<tr><td class="mono">${esc(g.module)}.${esc(g.name)}</td><td>${g.risk === "dangerous" ? sevPill("critical") : g.risk === "unknown" ? sevPill("medium") : '<span class="muted">safe</span>'}</td><td class="muted small">${g.count}×</td></tr>`).join("") || '<tr><td class="muted">none</td></tr>'}</tbody></table>
      <p class="muted small">Format ${esc(r.format)}, SHA-256 <span class="mono">${esc(r.sha256 || "—")}</span></p>`;
  }
  const code = r.code || r.custom_code;
  if (code) {
    const shown = code.findings.filter((f) => f.severity !== "low");
    html += `<h3>Code analysis</h3><p class="muted small">${code.files_scanned} files, score ${code.score}${code.install_hooks.length ? ". Install hooks: " + code.install_hooks.map(esc).join("; ") : ""}</p>`;
    if (shown.length) html += `<table><thead><tr><th>Rule</th><th>File</th><th>Evidence</th></tr></thead><tbody>${shown.slice(0, 30).map((f) => `
      <tr><td>${sevPill(f.severity === "high" ? "high" : "medium")} ${label(f.rule)}</td><td class="mono small">${esc(f.file.split("/").slice(-2).join("/"))}:${f.line}</td><td class="mono small trunc">${esc(f.snippet)}</td></tr>`).join("")}</tbody></table>`;
  }
  if (r.model_card) html += `<h3>Model card</h3><p>Prompt injection: ${verdictPill(r.model_card.verdict)} ${r.model_card.hits.map((h) => `<span class="tag">${esc(h.label)}</span>`).join("")}</p>`;
  const iocs = r.iocs || {};
  const all = [...(iocs.urls || []), ...(iocs.ips || []), ...(iocs.hashes || [])];
  if (all.length) html += `<h3>Indicators</h3><div>${all.map((x) => `<span class="tag mono">${esc(x)}</span>`).join("")}</div>`;
  if (r.submitted?.finding_id) html += `<p style="margin-top:12px"><a href="#" data-finding="${esc(r.submitted.finding_id)}">Open the finding</a></p>`;
  else if (r.submitted && r.submitted.reason) html += `<p class="muted small">Not turned into a finding: ${esc(r.submitted.reason)}</p>`;
  return html;
}

async function pageAIThreats(el) {
  el.innerHTML = header("AI Threat Intelligence", "Malicious models and packages, typosquats and prompt injection in your AI supply chain") + `
    <div class="tabs"><button class="on" data-tab="history">Scan results</button><button data-tab="watch">Watchlist</button>
      <span class="muted small" style="align-self:center;margin:0 6px">Manual scans:</span><button data-tab="model">Model repo</button><button data-tab="package">Package</button><button data-tab="file">Model file</button>
      <button data-tab="squat">Typosquats</button><button data-tab="inject">Prompt injection</button></div>
    <div data-pane="model" class="card hidden"><h2>Scan a Hugging Face model</h2>
      <p class="muted small">Checks pickle weights for code execution, custom <code>trust_remote_code</code> Python, the model card for prompt injection, and owners imitating known labs. Large files are read with range requests.</p>
      <form class="row" id="mdf"><input class="grow" name="repo" placeholder="owner/model or https://huggingface.co/…" required>
        <label style="display:flex;gap:6px;align-items:center;margin:0"><input type="checkbox" name="submit" checked> create finding</label><button>Scan</button></form>
      <div class="row small" style="margin-top:8px"><span class="muted">Try:</span>${["openai-community/gpt2", "mcpotato/42-eicar-street"].map((x) => `<button type="button" class="ghost small" data-repo="${x}">${x}</button>`).join("")}</div>
      <div id="mdout" style="margin-top:14px"></div></div>
    <div data-pane="package" class="card hidden"><h2>Scan a PyPI / npm package</h2>
      <p class="muted small">Typosquatting against popular AI packages and your watchlist, publisher metadata, install hooks and static analysis of the package source (code exec, credential and AI-key theft, exfiltration endpoints).</p>
      <form class="row" id="pkf"><select name="ecosystem"><option value="pypi">PyPI</option><option value="npm">npm</option></select><input class="grow" name="name" placeholder="package name" required>
        <input name="version" placeholder="version (latest)" style="width:140px"><label style="display:flex;gap:6px;align-items:center;margin:0"><input type="checkbox" name="submit" checked> create finding</label><button>Scan</button></form>
      <div id="pkout" style="margin-top:14px"></div></div>
    <div data-pane="file" class="card hidden"><h2>Scan a model file</h2>
      <p class="muted small">.pkl, .pt, .bin, .ckpt, .joblib, .npy, .keras, .h5, .gguf, .safetensors… The file is analysed statically and never loaded.</p>
      <form class="row" id="flf"><input type="file" name="file" required class="grow"><label style="display:flex;gap:6px;align-items:center;margin:0"><input type="checkbox" name="submit" checked> create finding</label><button>Scan</button></form>
      <div id="flout" style="margin-top:14px"></div></div>
    <div data-pane="squat" class="card hidden"><h2>Typosquat candidates</h2>
      <form class="row" id="sqf"><select name="ecosystem"><option value="pypi">PyPI</option><option value="npm">npm</option></select><input class="grow" name="name" placeholder="your package, e.g. openai" required>
        <label style="display:flex;gap:6px;align-items:center;margin:0"><input type="checkbox" name="check" checked> check which are registered</label><button>Generate</button></form>
      <div id="sqout" style="margin-top:14px"></div></div>
    <div data-pane="inject" class="card hidden"><h2>Prompt-injection check</h2>
      <p class="muted small">For text an AI assistant or agent will read: web pages, documents, emails, model cards. Finds hidden Unicode, HTML-comment instructions and Urdu / Roman-Urdu overrides too.</p>
      <form id="pif"><textarea name="text" required placeholder="Paste text…" style="min-height:140px"></textarea><div class="row" style="margin-top:8px"><button>Check</button></div></form>
      <div id="piout" style="margin-top:14px"></div></div>
    <div data-pane="watch" class="card hidden"><h2>AI supply-chain watchlist</h2>
      <p class="muted small">Packages and models you use. The <code>ai_threats.package-watch</code> and <code>ai_threats.model-watch</code> collectors look for typosquats of these and rescan them.</p>
      <form class="row" id="wf"><select name="ecosystem"><option value="pypi">PyPI</option><option value="npm">npm</option><option value="huggingface">Hugging Face</option></select>
        <input class="grow" name="name" placeholder="package or owner/model" required><input class="grow" name="notes" placeholder="notes (optional)"><button>Add</button>
        <button type="button" class="ghost" id="wscan" title="Rescan everything on the watchlist now instead of waiting for the next scheduled run">Scan watchlist now</button></form>
      <div id="wlist" style="margin-top:12px"></div></div>
    <div data-pane="history" class="card"><div id="hist">${skel()}</div></div>`;
  $$("[data-tab]", el).forEach((b) => b.onclick = () => {
    $$("[data-tab]", el).forEach((x) => x.classList.toggle("on", x === b));
    $$("[data-pane]", el).forEach((p) => p.classList.toggle("hidden", p.dataset.pane !== b.dataset.tab));
    if (b.dataset.tab === "watch") loadWatch();
    if (b.dataset.tab === "history") loadHistory();
  });
  const run = async (form, out, fn) => {
    const btn = $("button:not([type=button])", form); busy(btn, true);
    $(out).innerHTML = `<div class="loading">Scanning…</div>`;
    try { $(out).innerHTML = await fn(new FormData(form)); bindFindingLinks($(out)); }
    catch (err) { $(out).innerHTML = `<div class="banner">${esc(err.message)}</div>`; }
    finally { busy(btn, false); }
  };
  $$("[data-repo]", el).forEach((b) => b.onclick = () => { $("#mdf [name=repo]").value = b.dataset.repo; });
  $("#mdf").onsubmit = (e) => { e.preventDefault(); run(e.target, "#mdout", async (fd) =>
    aiReport(await api("/v1/ai_threats/scan/model", { method: "POST", body: { repo: fd.get("repo").trim(), submit: fd.get("submit") === "on" } }))); };
  $("#pkf").onsubmit = (e) => { e.preventDefault(); run(e.target, "#pkout", async (fd) =>
    aiReport(await api("/v1/ai_threats/scan/package", { method: "POST", body: { ecosystem: fd.get("ecosystem"), name: fd.get("name").trim(), version: fd.get("version") || null, submit: fd.get("submit") === "on" } }))); };
  $("#flf").onsubmit = (e) => { e.preventDefault(); run(e.target, "#flout", async (fd) => {
    const file = fd.get("file");
    const res = await fetch(`/v1/ai_threats/scan/file?filename=${encodeURIComponent(file.name)}&submit=${fd.get("submit") === "on"}`,
      { method: "POST", headers: { ...authHeaders(), "content-type": "application/octet-stream" }, body: file });
    const j = await res.json();
    if (!res.ok) throw new Error(`${res.status}: ${j.detail || res.statusText}`);
    return aiReport(j);
  }); };
  $("#sqf").onsubmit = (e) => { e.preventDefault(); run(e.target, "#sqout", async (fd) => {
    const r = await api("/v1/ai_threats/typosquats", { method: "POST", body: { ecosystem: fd.get("ecosystem"), name: fd.get("name").trim(), check: fd.get("check") === "on", limit: 150 } });
    const rows = [...r.candidates].sort((a, b) => (b.registered === true) - (a.registered === true));
    return `<p><b>${r.count}</b> candidates${r.registered != null ? ` <b style="color:var(--color-bad)">${r.registered} registered</b>` : ""}</p>
      <div class="tbl-wrap" style="max-height:440px;overflow:auto"><table><thead><tr><th>Name</th><th>Technique</th><th>Registered</th><th></th></tr></thead><tbody>${rows.map((c) => `
        <tr><td class="mono">${esc(c.name)}</td><td>${label(c.kind)}</td><td>${c.registered === true ? `<span class="pill sev-high">yes</span> <span class="muted small">${c.first_release ? ago(c.first_release) : ""}</span>` : c.registered === false ? '<span class="muted">no</span>' : "—"}</td>
        <td>${c.registered ? `<button type="button" class="ghost small" data-scan="${esc(c.name)}">Scan</button>` : ""}</td></tr>`).join("")}</tbody></table></div>`;
  }); };
  // "Scan" buttons in the typosquat table open the package scanner
  new MutationObserver(() => $$("[data-scan]", el).forEach((b) => b.onclick = () => {
    $("[data-tab=package]", el).click(); $("#pkf [name=ecosystem]").value = $("#sqf [name=ecosystem]").value;
    $("#pkf [name=name]").value = b.dataset.scan; $("#pkf").requestSubmit();
  })).observe($("#sqout"), { childList: true });
  $("#pif").onsubmit = (e) => { e.preventDefault(); run(e.target, "#piout", async (fd) => {
    const r = await api("/v1/ai_threats/prompt-injection", { method: "POST", body: { text: fd.get("text") } });
    return `<div class="banner ${r.verdict === "clean" ? "ok" : ""}"><b>${label(r.verdict)}</b>, score ${Math.round(r.score * 100)}%${r.invisible_chars ? `, ${r.invisible_chars} invisible characters` : ""}</div>
      ${r.hits.length ? `<table><thead><tr><th>Technique</th><th>Matched text</th></tr></thead><tbody>${r.hits.map((h) => `<tr><td>${esc(h.label)}${h.hidden ? ' <span class="tag">hidden</span>' : ""}</td><td class="mono small">${esc(h.match)}</td></tr>`).join("")}</tbody></table>` : ""}
      ${r.hidden_text.length ? `<h3>Hidden text found</h3>${r.hidden_text.map((t) => `<pre class="code">${esc(t)}</pre>`).join("")}` : ""}`;
  }); };
  async function loadWatch() {
    const r = await api("/v1/ai_threats/watchlist");
    $("#wlist").innerHTML = r.items.length ? `<table><thead><tr><th>Ecosystem</th><th>Name</th><th>Notes</th><th>Last scan</th><th></th></tr></thead><tbody>${r.items.map((w) => `
      <tr><td><span class="tag">${esc(w.ecosystem)}</span></td><td class="mono">${esc(w.name)}</td><td class="small">${esc(w.notes)}</td><td>${w.last_verdict ? verdictPill(w.last_verdict) + ` <span class="muted small">${ago(w.last_scan_at)}</span>` : '<span class="muted">never</span>'}</td>
      <td><button class="danger small" data-wdel="${esc(w.id)}">Remove</button></td></tr>`).join("")}</tbody></table>` : `<div class="empty">Nothing watched yet. Add the AI packages and models your organisation depends on.</div>`;
    $$("[data-wdel]", el).forEach((b) => b.onclick = async () => { if (!confirm("Remove this from the watchlist? KOOPA will stop scanning it.")) return; try { await api(`/v1/ai_threats/watchlist/${b.dataset.wdel}`, { method: "DELETE" }); loadWatch(); } catch (err) { toast(err.message, true); } });
  }
  // Queue the watch collectors so new or changed watchlist items are scanned right away.
  const AI_WATCH = { pypi: "ai_threats.package-watch", npm: "ai_threats.package-watch", huggingface: "ai_threats.model-watch" };
  const queueWatch = (names) => Promise.all(names.map((n) => api(`/v1/collectors/${encodeURIComponent(n)}/run`, { method: "POST" })));
  $("#wf").onsubmit = async (e) => {
    e.preventDefault();
    const body = Object.fromEntries(new FormData(e.target));
    try {
      await api("/v1/ai_threats/watchlist", { method: "POST", body });
      e.target.reset(); loadWatch();
      const queued = await attempt(() => queueWatch([AI_WATCH[body.ecosystem]]));
      toast(failed(queued) ? "Added to watchlist; it will be scanned on the next scheduled run" : "Added to watchlist; scan queued");
    } catch (err) { toast(err.message, true); }
  };
  $("#wscan").onclick = async (e) => {
    busy(e.target, true);
    try { await queueWatch(["ai_threats.package-watch", "ai_threats.model-watch"]); toast("Watchlist scan queued; results appear under Scan results"); }
    catch (err) { toast(err.message, true); } finally { busy(e.target, false); }
  };
  async function loadHistory() {
    const r = await api("/v1/ai_threats/scans?limit=100");
    $("#hist").innerHTML = r.items.length ? `<table><thead><tr><th>Verdict</th><th>Target</th><th>Type</th><th>Risk</th><th>Origin</th><th>When</th></tr></thead><tbody>${r.items.map((s) => `
      <tr class="click" data-sid="${esc(s.id)}"><td>${verdictPill(s.verdict)}</td><td><span class="mono">${esc(s.target)}</span> <span class="muted small">${esc(s.version || "")}</span><div class="muted small trunc">${s.reasons.map(esc).join("; ")}</div></td>
      <td>${esc(s.ecosystem || s.target_type)}</td><td>${riskBar(s.risk)}</td><td class="small">${esc(s.origin)}</td><td class="muted small">${ago(s.created_at)}</td></tr>`).join("")}</tbody></table>` : emptyHtml("No scans yet. Scan a package or model above.");
    $$("[data-sid]", el).forEach((row) => row.onclick = async () => {
      const s = await api(`/v1/ai_threats/scans/${row.dataset.sid}`);
      const body = openDrawer(esc(s.target), aiReport({ ...s.report, submitted: s.finding_id ? { finding_id: s.finding_id } : null }), `${esc(s.target_type)}, ${fmtDate(s.created_at)}`);
      bindFindingLinks(body);
    });
  }
  loadHistory();
}

// ------------------------------------------------------------------ alerts

const TD_STATUSES = ["draft", "approved", "submitted", "acknowledged", "taken_down", "rejected", "failed", "withdrawn"];
const tdPill = (s, overdue) => {
  const cls = overdue ? "sev-critical" : s === "taken_down" ? "sev-low" : s === "draft" ? "st-closed" : s === "submitted" || s === "acknowledged" ? "sev-medium" : "sev-high";
  return `<span class="pill ${cls}">${esc(s)}${overdue ? ", overdue" : ""}</span>`;
};
const slaLabel = (iso, overdue) => {
  if (!iso) return "—";
  const t = new Date(iso).getTime() - Date.now();
  const abs = Math.abs(t);
  const h = Math.round(abs / 3600000);
  if (overdue) return `overdue ${h}h`;
  return h < 48 ? `${h}h left` : `${Math.round(h / 24)}d left`;
};

async function pageTakedowns(el) {
  el.innerHTML = header("Takedowns", "Abuse reports for lookalikes, phishing and brand abuse. Approve, send and track each one against its SLA") + `
    <div class="toolbar">
      <select id="tdst"><option value="">All statuses</option>${options(TD_STATUSES)}</select>
      <label class="check"><input type="checkbox" id="tdov"> Overdue only</label>
      <button class="ghost" id="tdreload">Refresh</button>
    </div>
    <div class="card" id="tdlist">${skel()}</div>`;
  const load = async () => {
    const st = $("#tdst", el).value;
    const ov = $("#tdov", el).checked;
    const qs = new URLSearchParams({ limit: "50" });
    if (st) qs.set("status", st);
    if (ov) qs.set("overdue", "true");
    try {
      const page = await api(`/v1/takedowns?${qs}`);
      const items = page.items || [];
      $("#tdlist", el).innerHTML = items.length ? `<table><thead><tr>
        <th>Reference</th><th>Target</th><th>Reason</th><th>Status</th><th>SLA</th><th>Provider</th>
      </tr></thead><tbody>${items.map((t) => `<tr data-td="${esc(t.id)}" class="${t.overdue ? "row-warn" : ""}">
        <td class="mono">${esc(t.reference)}</td>
        <td class="mono trunc">${esc(t.target)}</td>
        <td>${label(t.reason)}</td>
        <td>${tdPill(t.status, t.overdue)}</td>
        <td class="small ${t.overdue ? "sev-critical" : "muted"}">${slaLabel(t.sla_due_at, t.overdue)}</td>
        <td class="small trunc">${esc(t.provider_name || "—")}<br><span class="muted">${esc(t.abuse_contact || "")}</span></td>
      </tr>`).join("")}</tbody></table>` : `<div class="empty">No takedowns yet. Open a finding and click Request takedown.</div>`;
      $$("[data-td]", el).forEach((r) => r.onclick = () => showTakedown(r.dataset.td));
    } catch (err) {
      $("#tdlist", el).innerHTML = failHtml(err);
    }
  };
  $("#tdst", el).onchange = load;
  $("#tdov", el).onchange = load;
  $("#tdreload", el).onclick = load;
  await load();
  const qid = new URLSearchParams(location.hash.split("?")[1] || "").get("id");
  if (qid) showTakedown(qid);
}

async function showTakedown(id) {
  const body = openDrawer("Takedown", `${skel()}`);
  try {
    const t = await api(`/v1/takedowns/${id}`);
    const events = t.events || [];
    body.innerHTML = `
      <div class="row" style="margin-bottom:10px">${tdPill(t.status, t.overdue)} <span class="mono muted">${esc(t.reference)}</span></div>
      <h2 class="mono" style="font-size:1.1rem">${esc(t.target)}</h2>
      <dl class="kv">
        <dt>Reason</dt><dd>${label(t.reason)}</dd>
        <dt>Send mode</dt><dd>${esc(t.send_mode)}</dd>
        <dt>Provider</dt><dd>${esc(t.provider_name)} <span class="tag">${esc(t.provider_kind)}</span></dd>
        <dt>Contact</dt><dd class="mono">${esc(t.abuse_contact)}</dd>
        <dt>Source</dt><dd>${esc(t.contact_source)}</dd>
        <dt>SLA due</dt><dd>${t.sla_due_at ? fmtDate(t.sla_due_at) : "—"} ${t.overdue ? tdPill("overdue", true) : ""}</dd>
        <dt>Finding</dt><dd><a href="#/findings?id=${esc(t.finding_id)}">Open finding</a></dd>
      </dl>
      <h3>Report</h3>
      <p><b>${esc(t.report_subject)}</b></p>
      <pre class="codeblock" style="white-space:pre-wrap;max-height:220px;overflow:auto">${esc(t.report_body)}</pre>
      <h3>Candidates</h3>
      ${(t.candidates || []).length ? `<table><tbody>${t.candidates.map((c) => `<tr>
        <td>${esc(c.provider_name)}</td><td class="tag">${esc(c.provider_kind)}</td>
        <td class="mono small">${esc(c.abuse_contact)}</td>
      </tr>`).join("")}</tbody></table>` : `<div class="muted">None</div>`}
      <h3>Timeline</h3>
      ${events.length ? `<ul class="timeline">${events.map((e) => `<li>
        <span class="muted small">${fmtDate(e.created_at)}</span>
        <b>${label(e.event_type)}</b>
        <span class="muted small">${esc(e.actor || "")}</span>
        ${e.details && Object.keys(e.details).length ? `<div class="muted small">${esc(JSON.stringify(e.details))}</div>` : ""}
      </li>`).join("")}</ul>` : `<div class="muted">No events</div>`}
      <h3>Actions</h3>
      <div class="row" id="tdacts">
        ${t.status === "draft" ? `<button id="tdapprove">Approve</button>` : ""}
        ${t.status === "approved" ? `<button id="tdsubmit">Submit report</button>` : ""}
        ${t.status === "submitted" || t.status === "acknowledged" ? `
          <button class="ghost" data-mark="acknowledged">Ack</button>
          <button class="ghost" data-mark="taken_down">Taken down</button>
          <button class="ghost" data-mark="rejected">Rejected</button>` : ""}
        ${!["taken_down","rejected","failed","withdrawn"].includes(t.status) ? `<button class="danger ghost" id="tdwithdraw">Withdraw</button>` : ""}
        <button class="ghost" id="tdnote">Add note</button>
        <button class="ghost" id="tdev">Evidence pack</button>
      </div>`;
    const reload = () => showTakedown(id);
    const act = $("#tdapprove", body); if (act) act.onclick = async (e) => {
      busy(e.target, true);
      try { await api(`/v1/takedowns/${id}/approve`, { method: "POST" }); toast("Approved"); reload(); }
      catch (err) { toast(err.message, true); } finally { busy(e.target, false); }
    };
    const sub = $("#tdsubmit", body); if (sub) sub.onclick = async (e) => {
      busy(e.target, true);
      try { await api(`/v1/takedowns/${id}/submit`, { method: "POST" }); toast("Submitted (dry-run if enabled)"); reload(); }
      catch (err) { toast(err.message, true); } finally { busy(e.target, false); }
    };
    $$("[data-mark]", body).forEach((b) => b.onclick = async () => {
      try { await api(`/v1/takedowns/${id}/mark`, { method: "POST", body: { status: b.dataset.mark } }); toast("Updated"); reload(); }
      catch (err) { toast(err.message, true); }
    });
    const w = $("#tdwithdraw", body); if (w) w.onclick = async () => {
      if (!confirm("Withdraw this takedown?")) return;
      try { await api(`/v1/takedowns/${id}/withdraw`, { method: "POST", body: { note: "withdrawn from dashboard" } }); toast("Withdrawn"); reload(); }
      catch (err) { toast(err.message, true); }
    };
    $("#tdnote", body).onclick = async () => {
      const note = prompt("Note");
      if (!note) return;
      try { await api(`/v1/takedowns/${id}/notes`, { method: "POST", body: { note } }); toast("Note added"); reload(); }
      catch (err) { toast(err.message, true); }
    };
    $("#tdev", body).onclick = async () => {
      try { download(`${t.reference}.json`, await api(`/v1/takedowns/${id}/evidence?format=json`)); }
      catch (err) { toast(err.message, true); }
    };
  } catch (err) {
    body.innerHTML = failHtml(err, false);
  }
}

async function pageAlerts(el) {
  el.innerHTML = header("Alerts", "Notify your team when important findings appear") + `
    <div class="tabs"><button class="on" data-tab="channels">Channels</button><button data-tab="rules">Rules</button><button data-tab="deliveries">Deliveries</button></div>
    <div class="card" id="apanel">${skel()}</div>`;
  const panel = $("#apanel", el);
  let tab = "channels";
  $$(".tabs button", el).forEach((b) => b.onclick = () => {
    $$(".tabs button", el).forEach((x) => x.classList.toggle("on", x === b));
    tab = b.dataset.tab; load();
  });

  async function load() {
    panel.innerHTML = `${skel()}`;
    try {
      if (tab === "channels") await loadChannels();
      else if (tab === "rules") await loadRules();
      else await loadDeliveries();
    } catch (err) { panel.innerHTML = failHtml(err); }
  }

  async function loadChannels() {
    const items = await api("/v1/alerts/channels");
    panel.innerHTML = `
      <div class="row" style="margin-bottom:12px"><button id="newCh">Add channel</button></div>
      ${items.length ? `<table><thead><tr><th>Name</th><th>Type</th><th>Enabled</th><th></th></tr></thead><tbody>
        ${items.map((c) => `<tr>
          <td>${esc(c.name)}</td><td>${label(c.type)}</td>
          <td>${c.enabled ? '<span class="pill sev-low">on</span>' : '<span class="pill st-closed">off</span>'}</td>
          <td class="row-actions">
            <button class="ghost small" data-test="${esc(c.id)}">Send test</button>
            <button class="ghost small" data-edel="${esc(c.id)}">Delete</button>
          </td>
        </tr>`).join("")}</tbody></table>` : emptyHtml("No channels yet. Add a webhook, Slack or email channel with Add channel.")}`;
    $("#newCh", panel).onclick = () => {
      const body = openDrawer("New channel", `
        <form id="chform" class="stack">
          <label>Name</label><input name="name" required>
          <label>Type</label><select name="type">${options(["webhook", "slack", "email"])}</select>
          <label>URL / webhook (secret)</label><input name="url" placeholder="https://…">
          <label>Signing secret (webhook, optional)</label><input name="signing_secret">
          <label>SMTP host (email)</label><input name="smtp_host">
          <label>From (email)</label><input name="from">
          <label>To (email)</label><input name="to">
          <label>SMTP password (email)</label><input name="smtp_password" type="password">
          <label class="check"><input type="checkbox" name="enabled" checked> Enabled</label>
          <button type="submit">Create</button>
        </form>`);
      $("#chform", body).onsubmit = async (e) => {
        e.preventDefault();
        const fd = new FormData(e.target);
        const type = String(fd.get("type"));
        const secrets = {};
        const config = {};
        if (type === "webhook") { secrets.url = String(fd.get("url") || ""); if (fd.get("signing_secret")) secrets.signing_secret = String(fd.get("signing_secret")); }
        if (type === "slack") secrets.webhook_url = String(fd.get("url") || "");
        if (type === "email") {
          config.smtp_host = String(fd.get("smtp_host") || "");
          config.from = String(fd.get("from") || "");
          config.to = String(fd.get("to") || "");
          if (fd.get("smtp_password")) secrets.smtp_password = String(fd.get("smtp_password"));
        }
        try {
          await api("/v1/alerts/channels", { method: "POST", body: { type, name: String(fd.get("name")), enabled: fd.get("enabled") === "on", config, secrets } });
          toast("Channel created"); closeDrawer(); load();
        } catch (err) { toast(err.message, true); }
      };
    };
    $$("[data-test]", panel).forEach((b) => b.onclick = async () => {
      busy(b, true);
      try { const r = await api(`/v1/alerts/channels/${b.dataset.test}/test`, { method: "POST" }); toast(`Test ${r.status}`); }
      catch (err) { toast(err.message, true); } finally { busy(b, false); }
    });
    $$("[data-edel]", panel).forEach((b) => b.onclick = async () => {
      if (!confirm("Delete this channel?")) return;
      try { await api(`/v1/alerts/channels/${b.dataset.edel}`, { method: "DELETE" }); toast("Deleted"); load(); }
      catch (err) { toast(err.message, true); }
    });
  }

  async function loadRules() {
    const [rules, channels] = await Promise.all([api("/v1/alerts/rules"), api("/v1/alerts/channels")]);
    const chMap = Object.fromEntries(channels.map((c) => [c.id, c.name]));
    panel.innerHTML = `
      <div class="row" style="margin-bottom:12px"><button id="newRule">Add rule</button></div>
      ${rules.length ? `<table><thead><tr><th>Name</th><th>Min severity</th><th>Kinds</th><th>Channels</th><th>Enabled</th><th></th></tr></thead><tbody>
        ${rules.map((r) => `<tr>
          <td>${esc(r.name)}</td><td>${esc(r.min_severity)}</td>
          <td class="small">${(r.change_kinds || []).map(label).join(", ") || "all"}</td>
          <td class="small">${(r.channel_ids || []).map((id) => esc(chMap[id] || id)).join(", ") || "—"}</td>
          <td>${r.enabled ? '<span class="pill sev-low">on</span>' : '<span class="pill st-closed">off</span>'}</td>
          <td class="row-actions"><button class="ghost small" data-rdel="${esc(r.id)}">Delete</button></td>
        </tr>`).join("")}</tbody></table>` : `<div class="empty">No rules yet. New tenants start with none.</div>`}`;
    $("#newRule", panel).onclick = () => {
      const body = openDrawer("New rule", `
        <form id="rform" class="stack">
          <label>Name</label><input name="name" required value="High and critical">
          <label>Min severity</label><select name="min_severity">${options(["critical", "high", "medium", "low", "info"], "high")}</select>
          <label>Channels</label>
          ${(channels.length ? channels.map((c) => `<label class="check"><input type="checkbox" name="ch" value="${esc(c.id)}"> ${esc(c.name)}</label>`).join("") : '<div class="muted">Create a channel first</div>')}
          <label class="check"><input type="checkbox" name="enabled" checked> Enabled</label>
          <button type="submit">Create</button>
        </form>`);
      $("#rform", body).onsubmit = async (e) => {
        e.preventDefault();
        const fd = new FormData(e.target);
        const channel_ids = [...e.target.querySelectorAll('input[name="ch"]:checked')].map((x) => x.value);
        try {
          await api("/v1/alerts/rules", { method: "POST", body: {
            name: String(fd.get("name")), min_severity: String(fd.get("min_severity")),
            enabled: fd.get("enabled") === "on", channel_ids,
            change_kinds: ["created", "escalated", "reopened"],
          }});
          toast("Rule created"); closeDrawer(); load();
        } catch (err) { toast(err.message, true); }
      };
    };
    $$("[data-rdel]", panel).forEach((b) => b.onclick = async () => {
      if (!confirm("Delete this rule?")) return;
      try { await api(`/v1/alerts/rules/${b.dataset.rdel}`, { method: "DELETE" }); toast("Deleted"); load(); }
      catch (err) { toast(err.message, true); }
    });
  }

  async function loadDeliveries() {
    const r = await api("/v1/alerts/deliveries?limit=50");
    panel.innerHTML = r.items.length ? `<table><thead><tr><th>When</th><th>Kind</th><th>Status</th><th>Attempts</th><th>Summary</th></tr></thead><tbody>
      ${r.items.map((d) => `<tr>
        <td class="muted small">${ago(d.sent_at || d.created_at)}</td>
        <td>${esc(d.kind)}</td>
        <td><span class="pill ${d.status === "sent" ? "sev-low" : d.status === "failed" ? "sev-high" : "st-closed"}">${esc(d.status)}</span></td>
        <td>${d.attempts}</td>
        <td class="small trunc">${esc(d.payload_summary || d.last_error || "")}</td>
      </tr>`).join("")}</tbody></table>` : emptyHtml("No alerts delivered yet. Deliveries appear once a rule matches a finding.");
  }

  await load();
}

// ------------------------------------------------------------------ collectors

const runStatusPill = (s, err, ready = true) => {
  if (!ready) {
    return `<span class="pill muted" title="${esc(err || "")}">Not configured</span>`;
  }
  if (!s) return '<span class="muted">—</span>';
  if (s === "skipped") {
    return `<span class="pill muted" title="${esc(err || "not configured")}">Not configured</span>`;
  }
  const cls = s === "ok" ? "sev-low" : s === "running" ? "sev-medium" : "sev-high";
  return `<span class="pill ${cls}" title="${esc(err || "")}">${esc(s)}</span>`;
};

const collectorReady = (c) => c.ready !== false;

const collectorRow = (c) => {
  const ready = collectorReady(c);
  const grey = ready ? "" : " muted-row";
  const sched = c.streaming ? "streaming" : esc(c.effective_cron || c.default_schedule || "—");
  const override = c.cron ? ` <span class="muted small">(override)</span>` : "";
  const dur =
    c.last_duration_seconds != null
      ? `<span class="muted small" title="last run duration">${Number(c.last_duration_seconds).toFixed(1)}s</span>`
      : "";
  const needHint = c.need
    ? `<span class="muted small block">${esc(c.need)}</span>`
    : "";
  const queued = c.run_requested && c.last_status !== "running"
    ? '<span class="pill sev-medium">queued</span>'
    : runStatusPill(c.last_status, c.last_error || c.need, ready);
  return `<tr class="${grey.trim()}" data-name="${esc(c.name)}">
    <td class="mono">${esc(c.name)}${needHint ? `<br>${needHint}` : ""}</td>
    <td>${label(c.module)}</td>
    <td class="mono small">${sched}${override}</td>
    <td><label class="check"><input type="checkbox" data-en="${esc(c.name)}" ${c.enabled ? "checked" : ""} ${c.streaming ? "title=\"Streaming: scheduler skips until Run now\"" : ""}></label></td>
    <td class="muted small">${ago(c.last_run_at)} ${dur}</td>
    <td>${queued}</td>
    <td>${c.last_event_count != null ? c.last_event_count : "—"}</td>
    <td class="row-actions">
      <button class="ghost small" data-run="${esc(c.name)}" ${ready ? "" : "disabled title=\"Not configured\""}>Run now</button>
      <button class="ghost small" data-edit="${esc(c.name)}">Edit</button>
    </td>
  </tr>`;
};

async function pageCollectors(el) {
  el.innerHTML = header(
    "Collectors",
    "Enable schedules, set cron overrides and run collectors on demand",
  `<button class="ghost" id="crun-all">Run all</button>`) +
    `<div class="card" id="clist">${skel()}</div>`;

  let refreshTimer = null;

  function bindTable(box, items) {
    $$("[data-en]", box).forEach((inp) => {
      inp.onchange = async () => {
        try {
          await api(`/v1/collectors/${encodeURIComponent(inp.dataset.en)}`, {
            method: "PUT", body: { enabled: inp.checked },
          });
          toast(inp.checked ? "Enabled" : "Disabled");
        } catch (err) { toast(err.message, true); inp.checked = !inp.checked; }
      };
    });
    $$("[data-run]:not([disabled])", box).forEach((btn) => {
      btn.onclick = async () => {
        busy(btn, true);
        try {
          await api(`/v1/collectors/${encodeURIComponent(btn.dataset.run)}/run`, { method: "POST" });
          toast("Run queued");
          load();
        } catch (err) { toast(err.message, true); }
        finally { busy(btn, false); }
      };
    });
    $$("[data-edit]", box).forEach((btn) => {
      btn.onclick = () => {
        const c = items.find((x) => x.name === btn.dataset.edit);
        if (!c) return;
        const body = openDrawer(esc(c.name), `
          <form id="cedit" class="stack">
            <label>Cron override <span class="muted small">(empty = collector default${c.default_schedule ? `: ${esc(c.default_schedule)}` : " / streaming"})</span></label>
            <input name="cron" value="${esc(c.cron || "")}" placeholder="${esc(c.default_schedule || "streaming")}" ${c.streaming && !c.cron ? "" : ""}>
            <label>Config (JSON)</label>
            <textarea name="config" rows="10" class="mono">${esc(JSON.stringify(c.config || {}, null, 2))}</textarea>
            <label class="check"><input type="checkbox" name="enabled" ${c.enabled ? "checked" : ""}> Enabled</label>
            <button type="submit">Save</button>
          </form>
          <div class="muted small" style="margin-top:12px">Recent runs load after save; use Run now to queue immediately.</div>
        `, c.streaming ? "Streaming collector" : `Next: ${fmtDate(c.next_run_at)}`);
        $("#cedit", body).onsubmit = async (e) => {
          e.preventDefault();
          const fd = new FormData(e.target);
          let config;
          try { config = JSON.parse(String(fd.get("config") || "{}")); }
          catch { toast("Config must be valid JSON", true); return; }
          const cron = String(fd.get("cron") || "").trim();
          try {
            await api(`/v1/collectors/${encodeURIComponent(c.name)}`, {
              method: "PUT",
              body: { enabled: fd.get("enabled") === "on", cron, clear_cron: cron === "", config },
            });
            toast("Saved"); closeDrawer(); load();
          } catch (err) { toast(err.message, true); }
        };
      };
    });
  }

  function scheduleRefresh(items) {
    if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
    const active = items.some((c) =>
      c.run_requested || c.last_status === "running");
    if (active) refreshTimer = setInterval(() => load(), 5000);
  }

  async function load() {
    const items = await api("/v1/collectors");
    const box = $("#clist", el);
    if (!items.length) {
      box.innerHTML = `<div class="empty">No collectors registered</div>`;
      return;
    }
    const working = items.filter((c) => collectorReady(c));
    const pending = items.filter((c) => !collectorReady(c));
    const head = `<table><thead><tr>
      <th>Collector</th><th>Module</th><th>Schedule</th><th>Enabled</th>
      <th>Last run</th><th>Status</th><th>Events</th><th></th>
    </tr></thead><tbody>`;
    let html = "";
    if (working.length) {
      working.sort((a, b) => a.module.localeCompare(b.module) || a.name.localeCompare(b.name));
      html += `${head}${working.map(collectorRow).join("")}</tbody></table>`;
    }
    if (pending.length) {
      html += `<h3 class="small muted" style="margin-top:1.5rem">Not configured</h3>${head}${pending.map(collectorRow).join("")}</tbody></table>`;
    }
    box.innerHTML = html;
    bindTable(box, items);
    scheduleRefresh(items);
  }

  $("#crun-all", el)?.addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    busy(btn, true);
    try {
      const res = await api("/v1/collectors/run-all", { method: "POST" });
      const n = Array.isArray(res) ? res.length : (res.queued ?? 0);
      toast(`Queued ${n} collector(s)`);
      load();
    } catch (err) { toast(err.message, true); }
    finally { busy(btn, false); }
  });

  try { await load(); } catch (err) { $("#clist", el).innerHTML = failHtml(err); }
}

// ------------------------------------------------------------------ sharing

async function pageSharing(el) {
  el.innerHTML = header("Sharing", "Export findings as STIX 2.1, MISP JSON or IOC CSV; TAXII 2.1 for TIP/SIEM") +
    `<div class="grid two">
      <div class="card" id="sh-config">${skel()}</div>
      <div class="card" id="sh-export">
        <h3>Download</h3>
        <p class="muted small">TLP:RED findings are never exported. Default marking is tenant TLP.</p>
        <div class="row gap" style="flex-wrap:wrap;margin-top:1rem">
          <label class="small">Collection
            <select id="sh-coll"><option value="all">koopa-all</option><option value="indicators">koopa-indicators</option></select>
          </label>
          <button id="sh-stix">STIX bundle</button>
          <button id="sh-misp">MISP JSON</button>
          <button id="sh-csv">IOC CSV</button>
        </div>
        <pre class="mono small" id="sh-meta" style="margin-top:1rem;max-height:12rem;overflow:auto"></pre>
      </div>
    </div>`;

  const cfgBox = $("#sh-config", el);
  const meta = $("#sh-meta", el);
  if (!cfgBox || !meta) throw new Error("sharing page markup missing");

  async function loadCfg() {
    const c = await api("/v1/sharing/config");
    cfgBox.innerHTML = `
      <h3>TAXII 2.1</h3>
      <p class="muted small">Auth: ${esc(c.taxii_auth)}</p>
      <label class="small">Discovery URL
        <div class="row gap"><input class="mono" id="sh-taxii" readonly value="${esc(c.taxii_discovery_url)}">
        <button type="button" class="ghost" id="sh-copy">Copy</button></div>
      </label>
      <ul class="small muted">${(c.collections || []).map((x) => `<li><span class="mono">${esc(x.id)}</span>: ${esc(x.url)}</li>`).join("")}</ul>
      <h3 style="margin-top:1.25rem">TLP default</h3>
      <form id="sh-form" class="stack">
        <select name="default_tlp">
          ${["clear","green","amber","amber+strict"].map((t) =>
            `<option value="${t}" ${c.default_tlp === t ? "selected" : ""}>TLP:${t.toUpperCase()}</option>`).join("")}
        </select>
        <p class="muted small">TLP:RED cannot be the default and is never exported.</p>
        <h3>MISP target</h3>
        <p class="muted small">Push is off unless the server flag <span class="mono">KOOPA_SHARING_MISP_PUSH_ENABLED</span> is set.</p>
        <label class="check"><input type="checkbox" name="misp_push_enabled" ${c.misp_push_enabled ? "checked" : ""}> Enable push for this tenant</label>
        <input name="misp_url" placeholder="https://misp.example" value="${esc(c.misp_url || "")}">
        <input name="misp_api_key" type="password" placeholder="${c.misp_key_set ? "Key set. Leave blank to keep it" : "MISP API key"}" autocomplete="off">
        <label class="check"><input type="checkbox" name="misp_verify_ssl" ${c.misp_verify_ssl ? "checked" : ""}> Verify TLS</label>
        <div class="row gap">
          <button type="submit">Save</button>
          <button type="button" class="ghost" id="sh-push" ${c.misp_push_enabled ? "" : "disabled"}>Push now</button>
        </div>
      </form>`;
    const copyBtn = $("#sh-copy", cfgBox);
    if (copyBtn) {
      copyBtn.onclick = async () => {
        try { await navigator.clipboard.writeText(c.taxii_discovery_url); toast("Copied"); }
        catch { toast("Copy failed", true); }
      };
    }
    const form = $("#sh-form", cfgBox);
    if (form) {
      form.onsubmit = async (ev) => {
        ev.preventDefault();
        const fd = new FormData(ev.target);
        const body = {
          default_tlp: String(fd.get("default_tlp")),
          misp_push_enabled: fd.get("misp_push_enabled") === "on",
          misp_url: String(fd.get("misp_url") || ""),
          misp_verify_ssl: fd.get("misp_verify_ssl") === "on",
        };
        const key = String(fd.get("misp_api_key") || "");
        if (key) body.misp_api_key = key;
        try { await api("/v1/sharing/config", { method: "PUT", body }); toast("Saved"); loadCfg(); }
        catch (err) { toast(err.message, true); }
      };
    }
    const pushBtn = $("#sh-push", cfgBox);
    if (pushBtn) {
      pushBtn.onclick = async () => {
        try {
          const r = await api("/v1/sharing/misp/push", { method: "POST" });
          toast(`MISP ${r.action}: ${r.uuid}`);
        } catch (err) { toast(err.message, true); }
      };
    }
  }

  const coll = () => ($("#sh-coll", el) || {}).value || "all";
  const stixBtn = $("#sh-stix", el);
  if (stixBtn) {
    stixBtn.onclick = async () => {
      try {
        const b = await api(`/v1/sharing/stix/bundle?collection=${coll()}`);
        download("koopa-stix-bundle.json", b);
        meta.textContent = JSON.stringify(b.x_koopa_meta || objectCounts(b), null, 2);
      } catch (err) { toast(err.message, true); }
    };
  }
  const mispBtn = $("#sh-misp", el);
  if (mispBtn) {
    mispBtn.onclick = async () => {
      try {
        const e = await api(`/v1/sharing/misp/event?collection=${coll()}`);
        download("koopa-misp-event.json", e);
        meta.textContent = JSON.stringify(e.x_koopa_meta || {}, null, 2);
      } catch (err) { toast(err.message, true); }
    };
  }
  const csvBtn = $("#sh-csv", el);
  if (csvBtn) {
    csvBtn.onclick = async () => {
      try {
        const r = await fetch(`/v1/sharing/iocs.csv?collection=${coll()}`, { headers: authHeaders() });
        if (!r.ok) throw new Error(await r.text());
        const text = await r.text();
        const blob = new Blob([text], { type: "text/csv" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "koopa-iocs.csv";
        a.click();
        meta.textContent = `${text.trim().split("\n").length - 1} IOC rows`;
      } catch (err) { toast(err.message, true); }
    };
  }

  function objectCounts(b) {
    const c = {};
    (b.objects || []).forEach((o) => { c[o.type] = (c[o.type] || 0) + 1; });
    return c;
  }

  try { await loadCfg(); } catch (err) { cfgBox.innerHTML = failHtml(err); }
}

// ------------------------------------------------------------------ Workspaces

// Every workspace this browser can open, side by side; platform admins also create/delete.
async function pageWorkspaces(el) {
  const sess = auth.session();
  const admin = !!sess?.user?.is_platform_admin;
  el.innerHTML = header("Workspaces", "Each workspace has its own assets, collectors, findings and team. Pick one to open it.") + `
    <div class="card" style="margin-bottom:16px"><h2>All workspaces</h2><div id="wsList">${skel()}</div></div>
    <div class="grid g2">
      ${admin ? `<div class="card"><h2>New workspace</h2>
        <p class="muted small">You become its admin. Then add the brand, domains and keywords in Brand Setup.</p>
        <form id="wsNew"><label>Name</label><input name="name" required maxlength="200" placeholder="Meezan Bank">
          <label>Slug</label><input name="slug" required pattern="[a-z0-9][a-z0-9-]{1,62}" placeholder="meezan-bank" title="lower-case letters, digits and -">
          <div class="row" style="margin-top:10px"><button>Create workspace</button></div></form></div>` : ""}
      ${sess ? "" : `<div class="card"><h2>Add a workspace key</h2>
        <p class="muted small">Signed in with API keys: paste another workspace's key to add it to the switcher.</p>
        <form id="wsKey" class="row"><input class="grow" name="key" type="password" autocomplete="off" placeholder="kpa_…" required><button>Add</button></form></div>`}
    </div>`;
  const rows = await Promise.all(auth.workspaces.map(async (w) => ({ w, s: await attempt(() => api("/v1/workspace/summary", { ws: w.slug })) })));
  $("#wsList").innerHTML = rows.length ? `<table><thead><tr><th>Workspace</th><th>Your role</th><th>Open</th><th>Critical</th><th>High</th><th>Collector errors</th><th>Last finding</th><th></th></tr></thead><tbody>${rows.map(({ w, s }) => `
    <tr${w.slug === auth.current() ? ' class="sel"' : ""}><td><b>${esc(w.name)}</b><span class="muted small block mono">${esc(w.slug)}</span></td>
      <td>${w.role ? label(w.role) : "API key"}</td>
      ${failed(s) ? `<td colspan="5" class="muted small">${esc(s.message)}</td>` : `<td>${s.open}</td><td>${s.by_severity.critical || 0}</td><td>${s.by_severity.high || 0}</td>
      <td>${s.collector_errors ? `<span class="pill sev-high">${s.collector_errors}</span>` : "0"}</td><td class="muted small">${ago(s.last_finding_at)}</td>`}
      <td class="nowrap"><button class="ghost small" data-open="${esc(w.slug)}">${w.slug === auth.current() ? "Current" : "Open"}</button>
        ${admin ? `<button class="ghost small" data-del="${esc(w.slug)}">Delete</button>` : ""}</td></tr>`).join("")}</tbody></table>`
    : emptyHtml(admin ? "No workspaces yet. Create the first one." : "No workspaces.");
  $$("[data-open]", el).forEach((b) => b.onclick = () => switchWorkspace(b.dataset.open));
  $$("[data-del]", el).forEach((b) => b.onclick = async () => {
    const slug = b.dataset.del;
    if (prompt(`Delete workspace "${slug}" and ALL its assets, findings, cases and settings? This cannot be undone.\n\nType the slug to confirm:`) !== slug) return;
    try {
      await api(`/v1/platform/workspaces/${encodeURIComponent(slug)}?confirm=${encodeURIComponent(slug)}`, { method: "DELETE" });
      toast(`Workspace ${slug} deleted`);
      if (slug === auth.current()) localStorage.removeItem(WS_STORE);
      boot();
    } catch (err) { toast(err.message, true); }
  });
  const nf = $("#wsNew", el);
  if (nf) nf.onsubmit = async (e) => {
    e.preventDefault(); const btn = $("button", nf); busy(btn, true);
    const fd = new FormData(nf);
    try {
      const w = await api("/v1/platform/workspaces", { method: "POST", body: { name: fd.get("name").trim(), slug: fd.get("slug").trim() } });
      toast(`Workspace ${w.name} created`);
      localStorage.setItem(WS_STORE, w.slug);
      location.hash = "#/setup";
      boot();
    } catch (err) { toast(err.message, true); } finally { busy(btn, false); }
  };
  const kf = $("#wsKey", el);
  if (kf) kf.onsubmit = async (e) => {
    e.preventDefault(); const btn = $("button", kf); busy(btn, true);
    try { const w = await addKey(new FormData(kf).get("key").trim()); toast(`Added ${w.name}`); boot(); }
    catch (err) { toast(err.message, true); } finally { busy(btn, false); }
  };
}

// The current workspace: name, daily budgets, team members, and your own password.
async function pageTeam(el) {
  const sess = auth.session();
  el.innerHTML = header("Workspace & Team", "Settings for the workspace you have open") + `<div id="wsBody">${pageSkel()}</div>`;
  const ws = await attempt(() => api("/v1/workspace"));
  if (failed(ws)) { $("#wsBody").innerHTML = failHtml(ws); return; }
  const isAdmin = ws.role === "admin";
  const dis = isAdmin ? "" : "disabled";
  $("#wsBody").innerHTML = `
    <div class="grid g2" style="margin-bottom:16px">
      <div class="card"><h2>Workspace</h2>
        <form id="wsName"><label>Name</label><input name="name" value="${esc(ws.name)}" maxlength="200" ${dis} required>
          <dl class="kv" style="margin-top:10px"><dt>Slug</dt><dd class="mono">${esc(ws.slug)}</dd><dt>Your role</dt><dd>${label(ws.role)}</dd><dt>Signed in with</dt><dd>${ws.auth === "user" ? "Email and password" : "API key"}</dd></dl>
          ${isAdmin ? `<div class="row"><button>Save name</button></div>` : ""}</form></div>
      <div class="card"><h2>Daily limits</h2>
        <p class="muted small">Paid services are shared by all workspaces. Leave a limit empty for no limit. Counters reset at 00:00 UTC.</p>
        <form id="wsLimits"><table><thead><tr><th>Service</th><th>Used today</th><th>Limit per day</th></tr></thead><tbody>
          ${Object.entries(ws.limit_kinds).map(([k, desc]) => `<tr><td>${esc(desc)}</td><td>${ws.usage_today[k] || 0}</td>
            <td><input type="number" min="0" name="${esc(k)}" value="${ws.limits[k] ?? ""}" placeholder="no limit" aria-label="${esc(desc)} limit" style="width:120px" ${dis}></td></tr>`).join("")}
        </tbody></table>${isAdmin ? `<div class="row" style="margin-top:10px"><button>Save limits</button></div>` : ""}</form></div>
    </div>
    ${isAdmin ? `<div class="card" style="margin-bottom:16px"><h2>Team</h2><div id="members">${skel()}</div>
      <h3>Add a member</h3>
      <p class="muted small">Someone new gets a temporary password, shown once below; they choose their own at first sign-in. An existing user is just added to this workspace.</p>
      <form id="memAdd" class="row"><input class="grow" name="email" type="email" placeholder="analyst@example.com" required>
        <input name="name" placeholder="Name (optional)"><select name="role" aria-label="Role">${options(["analyst", "viewer", "admin"], "analyst")}</select><button>Add</button></form>
      <div id="memOut" style="margin-top:10px"></div></div>` : ""}
    ${isAdmin ? `<div class="card" style="margin-bottom:16px"><h2>API keys</h2>
      <p class="muted small">For scripts, SIEM/SOAR and integrations. A key opens only this workspace, with the role you pick. It is shown once, so copy it straight away.</p>
      <div id="keys">${skel(3)}</div>
      <h3>Create a key</h3>
      <form id="keyAdd" class="row"><input class="grow" name="name" maxlength="200" placeholder="What it is for, e.g. Splunk" required>
        <select name="role" aria-label="Key role">${options(["viewer", "analyst", "admin"], "viewer")}</select><button>Create key</button></form>
      <div id="keyOut" style="margin-top:10px"></div></div>` : ""}
    ${sess ? `<div class="card"><h2>Your password</h2>
      <form id="myPw" class="row"><input type="password" name="cur" autocomplete="current-password" placeholder="Current password" required>
        <input type="password" name="next" autocomplete="new-password" minlength="10" placeholder="New password (10+ characters)" required><button>Change password</button></form>
      <p class="muted small">Changing it signs you out everywhere else.</p></div>` : ""}`;

  $("#wsName").onsubmit = async (e) => {
    e.preventDefault();
    try { await api("/v1/workspace", { method: "PATCH", body: { name: new FormData(e.target).get("name").trim() } }); toast("Name saved"); boot(); }
    catch (err) { toast(err.message, true); }
  };
  $("#wsLimits").onsubmit = async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const limits = Object.fromEntries(Object.keys(ws.limit_kinds).map((k) => [k, fd.get(k) === "" ? null : Number(fd.get(k))]));
    try { await api("/v1/workspace", { method: "PATCH", body: { limits } }); toast("Limits saved"); }
    catch (err) { toast(err.message, true); }
  };
  const loadMembers = async () => {
    const m = await attempt(() => api("/v1/workspace/members"));
    if (failed(m)) { $("#members").innerHTML = failHtml(m); return; }
    $("#members").innerHTML = m.length ? `<table><thead><tr><th>Member</th><th>Role</th><th>Last sign-in</th><th></th></tr></thead><tbody>${m.map((u) => `
      <tr><td>${esc(u.name || u.email)}<span class="muted small block">${esc(u.email)}${u.pending ? " (has not set a password yet)" : ""}</span></td>
        <td><select data-role="${esc(u.user_id)}" aria-label="Role for ${esc(u.email)}">${options(["admin", "analyst", "viewer"], u.role)}</select></td>
        <td class="muted small">${u.last_login_at ? ago(u.last_login_at) : "never"}</td>
        <td><button class="ghost small" data-rm="${esc(u.user_id)}" data-email="${esc(u.email)}">Remove</button></td></tr>`).join("")}</tbody></table>`
      : emptyHtml("No members yet. People with an API key can still use this workspace.");
    $$("[data-role]").forEach((sel) => sel.onchange = async () => {
      try { await api(`/v1/workspace/members/${sel.dataset.role}`, { method: "PATCH", body: { role: sel.value } }); toast("Role changed"); }
      catch (err) { toast(err.message, true); loadMembers(); }
    });
    $$("[data-rm]").forEach((b) => b.onclick = async () => {
      if (!confirm(`Remove ${b.dataset.email} from this workspace? Their account stays, with access to their other workspaces.`)) return;
      try { await api(`/v1/workspace/members/${b.dataset.rm}`, { method: "DELETE" }); toast("Removed"); loadMembers(); }
      catch (err) { toast(err.message, true); }
    });
  };
  if (isAdmin) {
    loadMembers();
    $("#memAdd").onsubmit = async (e) => {
      e.preventDefault(); const btn = $("button", e.target); busy(btn, true);
      const fd = new FormData(e.target);
      try {
        const r = await api("/v1/workspace/members", { method: "POST", body: { email: fd.get("email").trim(), name: fd.get("name").trim(), role: fd.get("role") } });
        $("#memOut").innerHTML = r.temp_password
          ? `<div class="banner ok" role="status">${esc(r.email)} added. Temporary password (shown once, send it to them privately): <code class="mono">${esc(r.temp_password)}</code></div>`
          : `<div class="banner ok" role="status">${esc(r.email)} already had an account and now has access to this workspace.</div>`;
        e.target.reset();
        loadMembers();
      } catch (err) { toast(err.message, true); } finally { busy(btn, false); }
    };
  }
  const loadKeys = async () => {
    const k = await attempt(() => api("/v1/workspace/api-keys"));
    if (failed(k)) { $("#keys").innerHTML = failHtml(k); return; }
    $("#keys").innerHTML = k.length ? `<table><thead><tr><th>Name</th><th>Key</th><th>Role</th><th>Created</th><th>Last used</th><th></th></tr></thead><tbody>${k.map((x) => `
      <tr${x.revoked_at ? ' class="muted"' : ""}><td>${esc(x.name)}${x.current ? ' <span class="tag">this browser</span>' : ""}</td>
        <td class="mono small">kpa_${esc(x.prefix)}_…</td><td>${label(x.role)}</td>
        <td class="muted small">${ago(x.created_at)}</td><td class="muted small">${x.last_used_at ? ago(x.last_used_at) : "never"}</td>
        <td>${x.revoked_at ? `Revoked ${ago(x.revoked_at)}` : x.current ? "" : `<button class="ghost small" data-revoke="${esc(x.id)}" data-name="${esc(x.name)}">Revoke</button>`}</td></tr>`).join("")}</tbody></table>`
      : emptyHtml("No API keys yet.");
    $$("[data-revoke]").forEach((b) => b.onclick = async () => {
      if (!confirm(`Revoke the key "${b.dataset.name}"? Anything still using it stops working at once.`)) return;
      try { await api(`/v1/workspace/api-keys/${b.dataset.revoke}`, { method: "DELETE" }); toast("Key revoked"); loadKeys(); }
      catch (err) { toast(err.message, true); }
    });
  };
  if (isAdmin) {
    loadKeys();
    $("#keyAdd").onsubmit = async (e) => {
      e.preventDefault(); const btn = $("button", e.target); busy(btn, true);
      const fd = new FormData(e.target);
      try {
        const r = await api("/v1/workspace/api-keys", { method: "POST", body: { name: fd.get("name").trim(), role: fd.get("role") } });
        $("#keyOut").innerHTML = `<div class="banner ok" role="status"><p><b>${esc(r.name)}</b> (${label(r.role)}) created. Copy it now; KOOPA will not show it again.</p>
          <div class="row" style="margin-top:8px"><input class="grow mono" id="newKey" readonly value="${esc(r.key)}" aria-label="New API key"><button type="button" class="ghost" id="copyKey">Copy</button></div></div>`;
        $("#copyKey").onclick = async () => {
          try { await navigator.clipboard.writeText(r.key); toast("Copied"); }
          catch { $("#newKey").select(); toast("Press Ctrl+C to copy", true); }
        };
        e.target.reset();
        loadKeys();
      } catch (err) { toast(err.message, true); } finally { busy(btn, false); }
    };
  }
  const pf = $("#myPw");
  if (pf) pf.onsubmit = async (e) => {
    e.preventDefault();
    const fd = new FormData(pf);
    try { await changePassword(fd.get("cur"), fd.get("next")); pf.reset(); toast("Password changed"); }
    catch (err) { toast(err.message, true); }
  };
}

// ------------------------------------------------------------------ boot

if (auth.session() || auth.keys().length || localStorage.getItem(KEY_STORE)) boot(); else renderLogin();
