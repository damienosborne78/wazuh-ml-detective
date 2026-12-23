/* Wazuh ML Detective dashboard — talks to the Rust backend API.
   Self-contained, no build step, no CDN. Just open the served page. */

const $ = (s) => document.querySelector(s);

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  let body = null;
  try { body = await res.json(); } catch (_) {}
  return { ok: res.ok, status: res.status, body };
}

/* ---------- toast ---------- */
let toastTimer = null;
function toast(msg, kind = "") {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast show " + kind;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.className = "toast"), 3500);
}

/* ---------- shared button helpers ---------- */
function show(id) { const e = $("#" + id); if (e) e.classList.remove("hide"); }
function hide(id) { const e = $("#" + id); if (e) e.classList.add("hide"); }

let masterWindowOpen = false;
$("#statusPill").textContent = "status: connecting";
$("#statusPill").className = "pill none";

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );
}

function openModal(title, prompt, onOk) {
  $("#pwTitle").textContent = title;
  $("#pwPrompt").textContent = prompt;
  $("#pwInput").value = "";
  $("#pwConfirm").value = "";
  $("#pwConfirm").style.display = title.includes("set a new") ? "block" : "none";
  $("#pwModal").classList.add("open");
  setTimeout(() => $("#pwInput").focus(), 50);
  $("#pwOk").onclick = () => {
    const pw = $("#pwInput").value;
    const cf = $("#pwConfirm").value;
    if (title.includes("set a new") && pw !== cf) { toast("Passwords don't match", "err"); return; }
    $("#pwModal").classList.remove("open");
    onOk(pw, cf);
  };
}
$("#pwCancel").onclick = () => $("#pwModal").classList.remove("open");

function showDetail(html) {
  $("#detailBody").innerHTML = html;
  $("#detailModal").classList.add("open");
}
document.querySelectorAll("[data-close]").forEach((b) =>
  b.onclick = () => $("#" + b.getAttribute("data-close")).classList.remove("open")
);

/* ---------- provisioning / AR ---------- */
async function refreshAR() {
  const r = await api("/api/wazuh/activeresponse");
  if (!r.ok || !r.body) return;
  const a = r.body;
  const pill = $("#arPill");
  if (a.configured) {
    pill.textContent = a.armed ? "active-response: ARMED" : "active-response: off";
    pill.className = "pill " + (a.armed ? "armed" : "ok");
  } else {
    pill.textContent = "active-response: no password set";
    pill.className = "pill none";
    show("provisionBtn");
  }
  if (a.armed) { hide("armBtn"); show("unarmBtn"); }
  else { hide("unarmBtn"); show("armBtn"); }
  if (!a.configured) { hide("armBtn"); hide("unarmBtn"); show("provisionBtn"); }

  if (a.armed) {
    $("#statusPill").textContent = "status: protecting";
    $("#statusPill").className = "pill armed";
  } else if (a.configured) {
    $("#statusPill").textContent = "status: monitoring";
    $("#statusPill").className = "pill ok";
  } else {
    $("#statusPill").textContent = "status: unconfigured";
    $("#statusPill").className = "pill none";
  }
}

$("#provisionBtn").onclick = () => {
  openModal("Set a new master password", "Choose a strong one (at least 12 chars: letters + digits + a symbol). It's stored hashed on the server. This only sets it once.", async (pw) => {
    const r = await api("/api/wazuh/activeresponse", {
      method: "POST",
      body: JSON.stringify({ provision: true, armed: false, password: pw, confirm: pw }),
    });
    if (r.ok) { toast("Master password set 👍", "ok"); hide("provisionBtn"); }
    else toast(r.body?.error || "Failed", "err");
    refreshAR();
  });
};

async function setArmed(armed, pw) {
  const r = await api("/api/wazuh/activeresponse", {
    method: "POST",
    body: JSON.stringify({ armed, password: pw }),
  });
  if (r.ok) { toast(armed ? "Active-response ARMED" : "Active-response disarmed", armed ? "warn" : "ok"); }
  else if (r.status === 401) { toast("Wrong master password", "err"); }
  else toast(r.body?.error || "Failed", "err");
  refreshAR();
}
$("#armBtn").onclick = () => openModal("Arm active-response", "Enter the master password to ARM. This means RED anomalies can trigger blocking.", (pw) => setArmed(true, pw));
$("#unarmBtn").onclick = () => openModal("Disarm active-response", "Enter the master password to DISARM (safe default).", (pw) => setArmed(false, pw));

/* ---------- data fetch ---------- */
let lastKey = "";
async function tick() {
  const snap = await api("/api/wazuh");
  const ar = await api("/api/wazuh/activeresponse");
  const sil = await api("/api/wazuh/silences");
  refreshAR();
  if (snap.ok && snap.body) render(snap.body, ar.body || {}, sil.body || {});
}

/* ---------- rendering ---------- */
function render(s, ar, sil) {
  const d = s.data || {};
  const src = $("#source");
  src.textContent = d.source || "live threat-intel";
  if (d.ts) src.textContent += " · updated " + ago(d.ts * 1000);

  // ---- stat cards ----
  const sev = severityVolume(d.recent_alerts);
  const cards = [
    { k: "Events seen", v: fmtBig(d.events_seen) },
    { k: "Corpus rows", v: fmtBig(d.corpus_rows) },
    { k: "RED / AMBER / GREEN", v: `${sev.RED} / ${sev.AMBER} / ${sev.GREEN}` },
    { k: "Blocked (AR)", v: fmtBig(d.ar_blocks) },
    { k: "Triage calls", v: fmtBig(d.triage_calls) },
  ];
  $("#statCards").innerHTML = cards.map((c) =>
    `<div class="card"><div class="k">${c.k}</div><div class="v">${c.v}</div></div>`
  ).join("");

  // ---- severity bars ----
  const sevTotal = sev.RED + sev.AMBER + sev.GREEN || 1;
  const sv = [
    { l: "RED", n: sev.RED, c: "var(--red)" },
    { l: "AMBER", n: sev.AMBER, c: "var(--amber)" },
    { l: "GREEN", n: sev.GREEN, c: "var(--ok)" },
  ];
  $("#sevBars").innerHTML = sv.map((x) => barRow(x.l, x.n, sevTotal, x.c)).join("") ||
    `<div class="empty">No recent alerts yet — feed the sidecar, then check back.</div>`;

  // ---- signal health ----
  const sh = (d.signal_health?.signals || []);
  const noiseTotal = d.signal_health?.recent_count || sh.reduce((a, b) => a + (b.count || 0), 0) || 1;
  $("#signalBars").innerHTML = sh.length
    ? sh.map((sg) => barRow(
        esc(sg.signal || "?"), sg.count || 0, noiseTotal,
        (sg.signal || "").startsWith("1") ? "var(--red)" : (sg.signal || "").startsWith("2") ? "var(--amber)" : "var(--accent)",
        sg.hosts ? " · " + esc(sg.hosts.map(h => h.agent).join(", ")) : ""
      )).join("")
    : `<div class="empty">No detector volume yet.</div>`;

  // ---- recent alerts ----
  const recents = (d.recent_alerts || []).map((a) => ({
    ...a, key: stableKey(a),
  }));
  $("#recentCount").textContent = `(${recents.length})`;
  $("#recentTable").innerHTML = recents.length
    ? table(["#", "grade", "signal", "agent", "score", "detail", "actions"],
        recents.map((a, i) => [
          `<span class="idx">${i + 1}</span>`,
          `<span class="grade ${esc(a.grade)}">${esc(a.grade ?? esc(a.tier))}</span>`,
          `<span class="tag ${esc(a.grade)}">${esc(a.kind || "?")}</span>`,
          esc(a.agent_name || "?"),
          scoreCell(a.score),
          esc((a.detail || "").slice(0, 60)),
          `<button class="btn danger" data-del='${jsonAttr(a.key)}'>del</button>`,
        ]))
    : `<div class="empty">No alerts yet.</div>`;

  document.querySelectorAll("[data-del]").forEach((b) =>
    b.onclick = () => deleteOne(b.getAttribute("data-del")));

  // ---- security signals ----
  const secs = (d.security_alerts || []);
  $("#secTable").innerHTML = secs.length
    ? table(["rule", "agent", "level", "actions"],
        secs.map((a) => [
          esc(a.rule ?? "?"),
          esc(a.agent ?? a.agent_name ?? "?"),
          esc(a.level ?? ""),
          `<button class="btn danger" data-secdel='${jsonAttr(stableKey(a))}'>del</button>
           <button class="btn" data-sil='${jsonAttr(JSON.stringify({ rule: a.rule, agent: a.agent || "", ts: a.ts || "", location: a.location || "" }))}'>silence</button>
           <button class="btn" data-det='${jsonAttr(JSON.stringify({ rule: a.rule, agent: a.agent || "", ts: a.ts || "", location: a.location || "" }))}'>detail</button>`
        ]))
    : `<div class="empty">No security signals yet.</div>`;

  document.querySelectorAll("[data-det]").forEach((b) =>
    b.onclick = async () => {
      const r = await api("/api/wazuh/alert-detail", { method: "POST", body: JSON.stringify(JSON.parse(b.getAttribute("data-det"))) });
      const x = r.body;
      if (x?.found) showDetail(pretty(x.alert || x));
      else showDetail(`<span class="muted">${esc(x?.reason || x?.error || "not found")}</span>`);
    });
  document.querySelectorAll("[data-sil]").forEach((b) =>
    b.onclick = () => silenceOne(JSON.parse(b.getAttribute("data-sil"))));
  document.querySelectorAll("[data-secdel]").forEach((b) =>
    b.onclick = () => deleteOne(b.getAttribute("data-secdel")));

  // ---- top talkers ----
  const talk = (d.top_talkers || []);
  $("#talkers").innerHTML = talk.length
    ? table(["agent", "count"], talk.map((t) => [esc(t.agent || "?"), esc(t.count ?? "")] ))
    : `<div class="empty">No corpus talkers yet.</div>`;

  // ---- agents ----
  const ag = d.agent_status?.by_name || {};
  const agentArr = Object.entries(ag);
  $("#agents").innerHTML = agentArr.length
    ? table(["agent", "state"], agentArr.map(([name, st]) => [
        `<span class="dot ${st.connected ? "on" : "off"}"></span>${esc(name)}`, st.connected ? "connected" : "stale"
      ]))
    : `<div class="empty">No agents connected yet.</div>`;

  // ---- MITRE ----
  const mitre = (d.mitre_coverage || []);
  $("#mitre").innerHTML = mitre.length
    ? table(["tactic", "events"], mitre.map((m) => [esc(m.tactic || m.name || "?"), esc(m.count ?? "")]))
    : `<div class="empty">No MITRE coverage yet.</div>`;

  // ---- silences ----
  const items = sil.items || [];
  $("#silences").innerHTML = items.length
    ? table(["scope", "target", "scope of effect"], items.map((s) => [
        esc(s.scope === "ml" ? "ML" : "native"),
        esc(s.ml_kind || s.rule || "?"),
        esc(s.agent || (s.scope === "ml" ? "all agents" : s.scope === "rule_all" ? "all agents" : "one agent")),
      ]))
    : `<div class="empty">No silences active.</div>`;
}

/* ---------- actions: delete / silence ---------- */
async function withAuth(fn) {
  if (masterWindowOpen) return fn("", true);
  openModal("Unlock to change", "Enter the master password to confirm this change. Thanks the delete/silence window.",
    async (pw) => { await fn(pw, false); });
}

async function deleteOne(key) {
  await withAuth(async (pw, windowOpen) => {
    let r;
    if (!windowOpen && pw) {
      const v = await api("/api/wazuh/verify-password", { method: "POST", body: JSON.stringify({ password: pw }) });
      if (v.ok) { masterWindowOpen = true; setTimeout(() => (masterWindowOpen = false), 58000); windowOpen = true; }
      else { toast("Wrong master password", "err"); return; }
    }
    r = await api("/api/wazuh/delete", {
      method: "POST",
      body: JSON.stringify({ keys: [key], password: windowOpen ? "" : pw }),
    });
    if (r.ok) { toast("Alert removed", "ok"); tick(); }
    else toast(r.body?.error || "Delete failed", "err");
  });
}

async function silenceOne(args) {
  await withAuth(async (pw, windowOpen) => {
    let r;
    if (!windowOpen && pw) {
      const v = await api("/api/wazuh/verify-password", { method: "POST", body: JSON.stringify({ password: pw }) });
      if (v.ok) { masterWindowOpen = true; setTimeout(() => (masterWindowOpen = false), 58000); windowOpen = true; }
      else { toast("Wrong master password", "err"); return; }
    }
    r = await api("/api/wazuh/silence", {
      method: "POST",
      body: JSON.stringify({ password: windowOpen ? "" : pw, scope_kind: "rule_agent", ...args }),
    });
    if (r.ok) { toast(r.body?.already ? "Already silenced" : "Silence applied", "ok"); }
    else toast(r.body?.error || "Silence failed", "err");
    tick();
  });
}

/* ---------- helpers ---------- */
function stableKey(a) {
  if (a.key) return "alert|" + (a.tier || "?") + "|" + (a.kind || "?") + "|" + a.key;
  if (a.rule) return "wz|" + a.rule + "|" + (a.agent || a.agent_name || "");
  return "x|" + (a.ts || "") + "|" + String(a.detail || "").slice(0, 40);
}
function severityVolume(recents = []) {
  const out = { RED: 0, AMBER: 0, GREEN: 0 };
  for (const a of recents) {
    const g = String(a.grade || a.tier || "").toUpperCase();
    if (g.includes("RED")) out.RED++;
    else if (g.includes("AMBER")) out.AMBER++;
    else if (g.includes("GREEN")) out.GREEN++;
  }
  return out;
}
function barRow(label, n, total, color, extra = "") {
  const pct = Math.round((n / total) * 100);
  return `<div class="bar-row"><span>${esc(label)}${extra}</span>
    <div class="bar"><span style="width:${pct}%;background:${color}"></span></div>
    <span class="muted">${n}</span></div>`;
}
function scoreCell(sc) {
  let pct = 0, color = "#38bdf8";
  if (typeof sc === "number") { pct = Math.max(0, Math.min(100, sc * 100)); color = pct >= 80 ? "var(--red)" : pct >= 50 ? "var(--amber)" : "var(--accent)"; }
  return `<span>${sc ?? "—"}</span><span class="scorebar"><span style="width:${pct}%;background:${color}"></span></span>`;
}
function table(headers, rows) {
  return `<table><thead><tr>${headers.map((h) => `<th>${h}</th>`).join("")}</tr></thead>
    <tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
}
const fmtBig = (n) => n == null ? "—" : Intl.NumberFormat().format(n);
function ago(ms) {
  if (!ms) return "—";
  const s = Math.floor((Date.now() - ms) / 1000);
  if (s < 5) return "just now";
  if (s < 60) return s + "s ago";
  if (s < 3600) return Math.floor(s / 60) + "m ago";
  return Math.floor(s / 3600) + "h ago";
}
function jsonAttr(s) { return esc(s).replace(/"/g, "&quot;"); }
function pretty(o) { return esc(JSON.stringify(o, null, 2)); }

// poll
tick();
setInterval(tick, 5000);