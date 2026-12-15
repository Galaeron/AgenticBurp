// AgenticVibe harness web UI. No build step, no dependencies.
// Every value from the server is set as text (textContent), never parsed as HTML:
// findings and events carry target-controlled strings.
"use strict";
(() => {
  const TOKEN_KEY = "harness_ui_token";
  const POLL_MS = 2000;
  const S = {
    token: sessionStorage.getItem(TOKEN_KEY) || "",
    tab: "runs", overview: null, runs: [], runId: null, runTab: "summary", run: null,
    runEvents: {}, findings: null, catalog: null, openapi: null,
    agents: null, agentSource: "live", agentFilter: "", activity: [], activitySeq: 0,
    roles: [], timer: null, busy: false, evFam: "", evQ: "", findQ: "", findState: "",
    records: [], recordsDir: "", recordLimit: 0, runQ: "", runStatus: "", showRecords: true, reports: null,
  };

  // --- helpers -------------------------------------------------------------
  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "text") el.textContent = String(v);
      else if (k === "style") el.style.cssText = v;  // CSSOM: allowed under the page's CSP
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else if (k === "value") el.value = v;
      else if (k === "checked") el.checked = !!v;
      else if (k === "disabled") el.disabled = !!v;
      else el.setAttribute(k, v === true ? "" : String(v));
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid instanceof Node ? kid : String(kid));
    }
    return el;
  }
  const $ = (id) => document.getElementById(id);
  // DOM append/replaceChildren turn null into the text "null": drop empty slots first.
  const kids = (...xs) => xs.flat(Infinity).filter((x) => x !== null && x !== undefined && x !== false);
  const fmtTime = (s) => (s ? new Date(s * 1000).toLocaleString() : "—");
  const fmtClock = (s) => (s ? new Date(s * 1000).toLocaleTimeString() : "—");
  function fmtDur(s) {
    if (s === null || s === undefined) return "—";
    s = Math.round(s);
    const hh = Math.floor(s / 3600), mm = Math.floor((s % 3600) / 60), ss = s % 60;
    return (hh ? hh + "h " : "") + (hh || mm ? mm + "m " : "") + ss + "s";
  }
  const json = (v) => JSON.stringify(v, null, 2);
  const pre = (v) => h("pre", { text: typeof v === "string" ? v : json(v) });
  function badge(text, kind) { return h("span", { class: "badge " + (kind || ""), text }); }
  function statusBadge(st) {
    const kind = { running: "", cancelling: "warn", done: "ok", error: "bad", interrupted: "bad", cancelled: "muted",
      unfinished: "warn" }[st];
    return badge(st || "?", kind === undefined ? "muted" : kind);
  }
  function kv(pairs) {
    return h("table", {}, h("tbody", {}, pairs.filter((p) => p).map(([k, v]) =>
      h("tr", {}, h("th", { text: k }), h("td", {}, v instanceof Node ? v : String(v ?? "—"))))));
  }
  function setStatus(msg, bad) {
    const el = $("status");
    el.textContent = msg || "";
    el.className = "status" + (bad ? " bad" : "");
  }
  // An in-page yes/no question (native dialogs are suppressed in some embedded browsers).
  function ask(message) {
    return new Promise((resolve) => {
      const done = (answer) => { box.remove(); resolve(answer); };
      const yes = h("button", { class: "btn primary", type: "button", text: "Confirm", onclick: () => done(true) });
      const box = h("div", { class: "modal-backdrop", role: "dialog", "aria-modal": "true" },
        h("div", { class: "modal" }, h("p", { text: message }),
          h("div", { class: "row" }, yes, h("button", { class: "btn", type: "button", text: "Cancel", onclick: () => done(false) }))));
      box.addEventListener("keydown", (e) => { if (e.key === "Escape") done(false); });
      document.body.append(box);
      yes.focus();
    });
  }
  function field(labelText, input, note) {
    return h("label", {}, labelText, input, note ? h("div", { class: "note", text: note }) : null);
  }
  const isRunning = (st) => st === "running" || st === "cancelling";

  class ApiError extends Error {
    constructor(status, detail) { super(status + ": " + detail); this.status = status; this.detail = detail; }
  }
  async function api(method, path, body) {
    const headers = { Accept: "application/json" };
    if (S.token) headers.Authorization = "Bearer " + S.token;
    const init = { method, headers, credentials: "omit", cache: "no-store" };
    if (body !== undefined) { headers["Content-Type"] = "application/json"; init.body = JSON.stringify(body); }
    const res = await fetch(path, init);
    const text = await res.text();
    let data = text;
    try { data = text ? JSON.parse(text) : null; } catch (e) { /* plain text */ }
    if (!res.ok) {
      const d = data && typeof data === "object" && "detail" in data ? data.detail : data;
      if (res.status === 401) setStatus("Not authorized: set the bearer token on the Connection tab", true);
      throw new ApiError(res.status, typeof d === "string" ? d : JSON.stringify(d));
    }
    return data;
  }
  // A report as the server sends it (Markdown, JSON or text), for viewing or saving.
  async function fetchRaw(path) {
    const headers = {};
    if (S.token) headers.Authorization = "Bearer " + S.token;
    const res = await fetch(path, { headers, credentials: "omit", cache: "no-store" });
    const text = await res.text();
    if (!res.ok) {
      let d = text;
      try { const j = JSON.parse(text); d = j && j.detail !== undefined ? j.detail : text; } catch (e) { /* text */ }
      if (res.status === 401) setStatus("Not authorized: set the bearer token on the Connection tab", true);
      throw new ApiError(res.status, typeof d === "string" ? d : JSON.stringify(d));
    }
    return text;
  }
  async function act(label, fn) {
    try { setStatus(label + "…"); const out = await fn(); setStatus(label + ": done"); return out; }
    catch (e) { setStatus(label + " failed: " + e.message, true); throw e; }
  }

  // --- tabs ----------------------------------------------------------------
  const RENDER = {};
  function show(tab) {
    S.tab = tab;
    for (const b of document.querySelectorAll("#tabs .tab")) b.classList.toggle("on", b.dataset.tab === tab);
    for (const v of document.querySelectorAll(".view")) v.hidden = v.id !== "view-" + tab;
    RENDER[tab]();
  }
  function schedule() {
    clearInterval(S.timer);
    S.timer = setInterval(async () => {
      if (!S.token || S.busy || document.hidden || S.pointerDown) return;
      S.busy = true;
      try {
        if (S.tab === "runs") await refreshRuns(false);
        else if (S.tab === "agents") await refreshAgents(false);
      } catch (e) { /* status already set */ } finally { S.busy = false; }
    }, POLL_MS);
  }

  // --- connection ----------------------------------------------------------
  RENDER.connection = () => {
    const view = $("view-connection");
    const input = h("input", { type: "password", value: S.token, autocomplete: "off", spellcheck: "false" });
    const out = h("div");
    view.replaceChildren(h("div", { class: "card" },
      h("h2", { text: "Connection" }),
      h("p", { class: "note", text: "Every read and every change needs the server's bearer token: the operator token "
        + "(server.auth_token or HARNESS_BEARER_TOKEN) or, without one, the ephemeral token the server writes "
        + "to harness/.harness_token.lock at start. The token is kept in this browser tab only (sessionStorage)." }),
      field("Bearer token", input),
      h("div", { class: "row" },
        h("button", { class: "btn primary", type: "button", text: "Save and check", onclick: async () => {
          S.token = input.value.trim();
          if (S.token) sessionStorage.setItem(TOKEN_KEY, S.token); else sessionStorage.removeItem(TOKEN_KEY);
          try {
            const r = await act("Checking token", () => api("GET", "/pairing/check"));
            S.overview = null;
            out.replaceChildren(badge(r.status || "ok", "ok"));
          } catch (e) { out.replaceChildren(badge("refused: " + e.detail, "bad")); }
        } }),
        h("button", { class: "btn", type: "button", text: "Forget token", onclick: () => {
          S.token = ""; sessionStorage.removeItem(TOKEN_KEY); input.value = ""; out.replaceChildren();
          setStatus("Token forgotten");
        } })),
      out));
  };

  async function overview(force) {
    if (!S.overview || force) S.overview = await api("GET", "/ui/api/overview");
    return S.overview;
  }

  // --- runs ----------------------------------------------------------------
  RENDER.runs = () => {
    const view = $("view-runs");
    const q = h("input", { type: "text", value: S.runQ, placeholder: "Filter: run id, target, profile" });
    const st = h("select", {}, ["", "running", "cancelling", "done", "cancelled", "error", "interrupted", "unfinished"]
      .map((v) => h("option", { value: v, text: v || "Any status" })));
    st.value = S.runStatus;
    const past = h("input", { type: "checkbox", checked: S.showRecords });
    const redraw = () => { S.runQ = q.value; S.runStatus = st.value; S.showRecords = past.checked; drawRuns(); };
    q.addEventListener("input", redraw); st.addEventListener("change", redraw); past.addEventListener("change", redraw);
    view.replaceChildren(
      h("div", { class: "card" },
        h("div", { class: "row" }, h("h2", { text: "Run manager" }),
          h("button", { class: "btn", type: "button", text: "Refresh", onclick: () => refreshRuns(true) }),
          h("span", { class: "note", text: "Every run, running and past. Refreshes every 2 s while this tab is open; open a run for its results and reports." })),
        h("div", { class: "filters" }, q, st, h("label", { class: "inline" }, past, "Include past runs (from their run manifests)")),
        h("div", { id: "runs-summary", class: "note" }),
        h("div", { id: "runs-table" })),
      h("div", { id: "run-detail" }));
    refreshRuns(true).catch(() => {});
  };

  function currentPhase(progress) {
    const ph = progress && progress.phases;
    if (!ph) return "—";
    if (ph.run_completed) return "completed";
    const open = ph.interrupted || [];
    return open.length ? open[open.length - 1] : (ph.begun || []).slice(-1)[0] || "—";
  }
  function requestBar(req) {
    if (!req) return "—";
    if (req.final) return h("span", { class: "note", text: req.used + " sent" });
    const max = req.max_requests;
    const pct = max ? Math.min(100, Math.round((100 * req.used) / max)) : 0;
    return h("div", {}, h("div", { class: "bar", title: pct + "%" }, h("span", { style: "width:" + pct + "%" })),
      h("span", { class: "note", text: req.used + (max ? " / " + max : " (no ceiling)") + (req.exhausted ? " · exhausted" : "") }));
  }
  function eventTotal(progress) {
    return Object.values((progress && progress.events) || {}).reduce((a, b) => a + b, 0);
  }

  async function refreshRuns(full) {
    if (!S.token) { $("runs-table") && $("runs-table").replaceChildren(h("p", { class: "note", text: "Set the bearer token on the Connection tab." })); return; }
    const data = await api("GET", "/ui/api/runs");
    S.runs = data.jobs || [];
    S.records = data.records || [];
    S.recordsDir = data.records_dir || "";
    S.recordLimit = data.record_limit || 0;
    drawRuns();
    if (S.runId) await refreshRun(full);
  }

  function runMatches(j) {
    if (S.runStatus && j.status !== S.runStatus) return false;
    const q = S.runQ.trim().toLowerCase();
    return !q || [j.job_id, j.host, j.base_url, j.profile].some((v) => String(v || "").toLowerCase().includes(q));
  }

  const canStop = (j) => j.status === "running" && j.source !== "record";

  function drawRuns() {
    const box = $("runs-table");
    if (!box) return;
    const all = S.runs.concat(S.showRecords ? S.records : []);
    const rows = all.filter(runMatches);
    const tally = {};
    for (const j of all) tally[j.status] = (tally[j.status] || 0) + 1;
    const sum = $("runs-summary");
    if (sum) {
      sum.textContent = S.runs.length + " job(s) of this server; " + S.records.length + " past run(s) from the run manifests in "
        + (S.recordsDir || "runs.output_dir") + " (newest " + S.recordLimit + " files)."
        + (all.length ? " By status: " + Object.entries(tally).map(([k, n]) => k + " " + n).join(", ") + "." : "");
    }
    if (!all.length) { box.replaceChildren(h("p", { class: "note", text: "No runs yet. Start one on the New run tab." })); return; }
    if (!rows.length) { box.replaceChildren(h("p", { class: "note", text: "No run matches the filter." })); return; }
    const num = (v) => (v === null || v === undefined ? "—" : String(v));
    box.replaceChildren(h("table", {},
      h("thead", {}, h("tr", {}, ["Run", "Target", "Profile", "Status", "Started", "Ended", "Duration", "Requests",
        "Findings", "Confirmed issues", "Phase", "Events", ""].map((t) => h("th", { text: t })))),
      h("tbody", {}, rows.map((j) => {
        const c = j.counts || {};
        return h("tr", { class: "click" + (j.job_id === S.runId ? " sel" : ""), onclick: () => openRun(j.job_id) },
          h("td", {}, h("span", { class: "mono", text: j.job_id }), " ", j.source === "record" ? badge("past run", "muted") : null),
          h("td", { text: j.base_url || j.host }),
          h("td", { text: j.profile }),
          h("td", {}, statusBadge(j.status), j.recovered ? badge("recovered", "muted") : null),
          h("td", { text: fmtTime(j.started_at) }),
          h("td", { text: fmtTime(j.finished_at) }),
          h("td", { text: fmtDur(j.progress && j.progress.elapsed_seconds) }),
          h("td", {}, requestBar(j.progress && j.progress.requests)),
          h("td", { text: num(c.findings) + (c.unproven !== null && c.unproven !== undefined ? " (" + c.unproven + " unproven)" : "") }),
          h("td", { text: num(c.confirmed_issues) }),
          h("td", { text: currentPhase(j.progress) }),
          h("td", { text: eventTotal(j.progress) }),
          h("td", {}, canStop(j) ? h("button", { class: "btn danger", type: "button", text: "Stop",
            onclick: (ev) => { ev.stopPropagation(); stopRun(j); } }) : null));
      }))));
  }

  async function stopRun(job) {
    if (!await ask("Stop run " + job.job_id + " on " + job.host + "?")) return;
    await act("Stopping " + job.job_id, () =>
      api("POST", "/engagement/" + encodeURIComponent(job.host) + "/investigate/" + encodeURIComponent(job.job_id) + "/cancel"));
    await refreshRuns(true);
  }

  function openRun(jobId) {
    if (S.runId !== jobId) { S.runId = jobId; S.runTab = "summary"; S.findings = null; S.reports = null; }
    refreshRuns(true).catch(() => {});
  }

  async function refreshRun(full) {
    const id = S.runId;
    const run = await api("GET", "/ui/api/runs/" + encodeURIComponent(id));
    S.run = run;
    await pollRunEvents(id);
    const box = $("run-detail");
    if (!box || S.runId !== id) return;
    // Never rebuild under the operator's cursor (a filter being typed, a select open).
    if (!full && box.contains(document.activeElement) && document.activeElement.matches("input, select, textarea")) return;
    // Do not rebuild tabs the operator is reading unless something new arrived.
    if (!full && (S.runTab === "result" || S.runTab === "findings" || S.runTab === "coverage") && !isRunning(run.status)) return;
    if (!full && S.runTab === "reports") return;   // keep an open report in view
    const tabs = ["summary", "findings", "coverage", "reports", "events", "agents", "result"];
    // The header and sub-tabs stay put between refreshes (only the body is redrawn),
    // so a click never lands on a button that was just replaced.
    const key = id + "|" + S.runTab + "|" + run.status;
    if (full || box.dataset.key !== key || !$("run-body")) {
      box.dataset.key = key;
      box.replaceChildren(h("div", { class: "card" },
      h("div", { class: "row" },
        h("h2", { text: "Run " + run.job_id }), statusBadge(run.status), badge("profile: " + run.profile, "muted"),
        run.source === "record" ? badge("past run: from its manifest", "muted") : null,
        canStop(run) ? h("button", { class: "btn danger", type: "button", text: "Stop run", onclick: () => stopRun(run) }) : null,
        h("button", { class: "btn", type: "button", text: "Close", onclick: () => { S.runId = null; box.replaceChildren(); } })),
      h("div", { class: "row" }, tabs.map((t) => h("button", { type: "button", class: "subtab" + (S.runTab === t ? " on" : ""), text: t[0].toUpperCase() + t.slice(1),
        onclick: () => { S.runTab = t; refreshRun(true).catch(() => {}); } }))),
      h("div", { id: "run-body" })));
    }
    const body = $("run-body");
    if (S.runTab === "summary") body.replaceChildren(runSummary(run));
    else if (S.runTab === "findings") await renderFindings(body, run, full);
    else if (S.runTab === "coverage") body.replaceChildren(runCoverage(run));
    else if (S.runTab === "events") body.replaceChildren(runEventsView(id));
    else if (S.runTab === "agents") body.replaceChildren(agentPanel(activityOf(S.runEvents[id]), null));
    else if (S.runTab === "reports") await renderReports(body, run);
    else if (run.source === "record") body.replaceChildren(h("p", { class: "note", text: "A past run has no job record in this server: its manifest, handoff and change log are on the Reports tab." }));
    else body.replaceChildren(run.result ? pre(run.result) : h("p", { class: "note", text: "The result appears when the run is terminal." }));
  }

  function runSummary(run) {
    const p = run.progress || {};
    const c = run.counts || {};
    const ph = p.phases;
    return h("div", { class: "split" },
      h("div", {},
        kv([["Target", run.base_url], ["Host", run.host], ["Status", statusBadge(run.status)],
          ["Operating profile", run.profile],
          ["Source", run.source === "record" ? "past run, from its run manifest" : "job of this server"],
          ["Started", fmtTime(run.started_at)], ["Ended", fmtTime(run.finished_at)],
          ["Elapsed", fmtDur(p.elapsed_seconds)], ["Requests", requestBar(p.requests)],
          ["Cancel requested", p.cancel_requested ? "yes" : "no"], ["Current phase", currentPhase(p)],
          run.error ? ["Error", run.error] : null, run.delivery_error ? ["Delivery", run.delivery_error] : null,
          run.persistence_error ? ["Persistence", run.persistence_error] : null,
          run.stop_reason ? ["Stop reason", run.stop_reason] : null,
          run.source === "record" ? null : ["Manifest", run.manifest_path],
          run.source === "record" ? null : ["Result", run.result_available ? "available" : "not yet"]]),
        h("h3", { text: "Counts" }),
        kv([["Finding records", c.findings], ["Unproven records", c.unproven],
          ["Confirmed issues (proof-bound cases)", c.confirmed_issues], ["Requests sent", c.requests]]),
        h("p", { class: "note", text: "As the run's own result and manifest recorded them; a running run fills them in when it ends. The Findings tab counts the stored records by state now." })),
      h("div", {},
        h("h3", { text: "Phases" }),
        ph ? kv([["Begun", (ph.begun || []).join(", ")], ["Completed", (ph.completed || []).join(", ")],
          ["Open / interrupted", (ph.interrupted || []).join(", ")],
          ["Not run yet", (ph.not_run || []).map((x) => x.phase).join(", ")],
          ["Skipped", (ph.skipped || []).map((x) => x.phase + (x.reason ? " (" + x.reason + ")" : "")).join(", ")]])
          : h("p", { class: "note", text: "No phase record for this run (a live run, or one whose handoff file is in runs.output_dir, has one)." }),
        h("h3", { text: "Events by family" }), kv(Object.entries(p.events || {}))));
  }

  const STATE_KIND = { CONFIRMED: "ok", SUSPECTED: "warn", LEAD: "muted" };
  const stateOf = (f) => f.lifecycle_state || "unstated";
  async function renderFindings(body, run, full) {
    if (full || !S.findings || S.findings.job_id !== run.job_id || isRunning(run.status)) {
      S.findings = await api("GET", "/ui/api/runs/" + encodeURIComponent(run.job_id) + "/findings");
    }
    const rows = S.findings.findings || [];
    const counts = S.findings.counts || {};
    const byState = counts.by_state || {};
    const filter = h("input", { type: "text", value: S.findQ, placeholder: "Filter findings (class, severity, URL, text)" });
    const state = h("select", {}, h("option", { value: "", text: "Every state" }),
      Object.keys(byState).sort().map((k) => h("option", { value: k, text: k + " (" + byState[k] + ")" })));
    state.value = byState[S.findState] ? S.findState : "";
    const detail = h("div");
    const table = h("div");
    const draw = () => {
      S.findQ = filter.value; S.findState = state.value;
      const q = filter.value.toLowerCase();
      const shown = rows.filter((f) => (!state.value || stateOf(f) === state.value)
        && (!q || JSON.stringify(f).toLowerCase().includes(q)));
      table.replaceChildren(h("table", {},
        h("thead", {}, h("tr", {}, ["State", "Severity", "Class", "Summary", "URL", "Proof", "Source"].map((t) => h("th", { text: t })))),
        h("tbody", {}, shown.map((f) => h("tr", { class: "click", onclick: () => detail.replaceChildren(h("h3", { text: "Finding" }), pre(f)) },
          h("td", {}, badge(stateOf(f), STATE_KIND[stateOf(f)] ?? "muted"),
            f.lead_reason ? h("div", { class: "note", text: f.lead_reason }) : null),
          h("td", {}, badge(f.severity || "?", { critical: "bad", high: "bad", medium: "warn", low: "", info: "muted" }[f.severity] ?? "muted")),
          h("td", { text: f.vulnerability_class || f.vuln_class || "" }),
          h("td", { text: f.summary || "" }),
          h("td", { class: "mono", text: f.url || f.endpoint || "" }),
          h("td", { text: f.proof_status || "" }),
          h("td", { text: f.agent || f.source || f.validator || "" }))))));
    };
    filter.addEventListener("input", draw);
    state.addEventListener("change", draw);
    draw();
    const leads = Object.entries(counts.lead_reasons || {}).map(([k, n]) => k + " " + n).join(", ");
    const proofs = Object.entries(counts.by_proof_status || {}).map(([k, n]) => k + " " + n).join(", ");
    body.replaceChildren(
      h("div", { class: "row" }, Object.keys(byState).length
        ? Object.entries(byState).map(([k, n]) => badge(k + " " + n, STATE_KIND[k] ?? "muted"))
        : h("span", { class: "note", text: "No stored finding records yet." })),
      h("p", { class: "note", text: rows.length + " stored finding record(s) for attempts " + (S.findings.attempt_run_ids || []).join(", ")
        + ". State and proof status are the findings API's own (CONFIRMED / SUSPECTED / LEAD), never re-derived here."
        + (leads ? " LEAD reasons: " + leads + "." : "") + (proofs ? " Proof status: " + proofs + "." : "") }),
      h("div", { class: "filters" }, filter, state), table, detail);
  }

  // --- reports -------------------------------------------------------------
  const VIEW_CAP = 2000000;
  const MIME = { markdown: "text/markdown", json: "application/json" };
  function prettyReport(text, format) {
    if (format !== "json") return text;
    try { return json(JSON.parse(text)); } catch (e) { return text; }
  }
  async function downloadReport(r) {
    const text = await act("Downloading " + r.filename, () => fetchRaw(r.path));
    const url = URL.createObjectURL(new Blob([prettyReport(text, r.format)], { type: (MIME[r.format] || "text/plain") + ";charset=utf-8" }));
    const a = h("a", { href: url, download: r.filename });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  }
  async function renderReports(body, run) {
    if (!S.reports || S.reports.job_id !== run.job_id) {
      S.reports = await api("GET", "/ui/api/runs/" + encodeURIComponent(run.job_id) + "/reports");
    }
    const viewer = h("div");
    const view = async (r) => {
      const text = prettyReport(await act("Loading " + r.title, () => fetchRaw(r.path)), r.format);
      viewer.replaceChildren(...kids(
        h("div", { class: "row" }, h("h3", { text: r.title }), badge(r.format, "muted"),
          h("button", { class: "btn", type: "button", text: "Download", onclick: () => downloadReport(r).catch(() => {}) }),
          h("button", { class: "btn", type: "button", text: "Close", onclick: () => viewer.replaceChildren() })),
        text.length > VIEW_CAP ? h("p", { class: "note", text: "Showing the first " + VIEW_CAP + " characters; Download saves all of it." }) : null,
        h("pre", { class: "report", text: text.slice(0, VIEW_CAP) })));
      viewer.scrollIntoView({ block: "nearest" });
    };
    const rows = S.reports.reports || [];
    body.replaceChildren(
      h("p", { class: "note", text: "Each report is served by the harness's existing route and fetched with your token. "
        + "The harness has no HTML report: the assessment report is Markdown and is shown here as text. "
        + "Reports marked 'all runs on host' cover every stored finding on " + (S.reports.host || run.host) + ", not only this run." }),
      h("table", {},
        h("thead", {}, h("tr", {}, ["Report", "Covers", "Format", "Route", ""].map((t) => h("th", { text: t })))),
        h("tbody", {}, rows.map((r) => h("tr", {},
          h("td", {}, h("div", { text: r.title }), r.note ? h("div", { class: "note", text: r.note }) : null),
          h("td", {}, badge(r.scope === "run" ? "this run" : "all runs on host", r.scope === "run" ? "ok" : "muted")),
          h("td", { text: r.format }),
          h("td", { class: "mono", text: "GET " + r.path }),
          h("td", {}, h("div", { class: "row" },
            h("button", { class: "btn", type: "button", text: "View", onclick: () => view(r).catch(() => {}) }),
            h("button", { class: "btn", type: "button", text: "Download", onclick: () => downloadReport(r).catch(() => {}) }))))))),
      viewer);
  }

  function runCoverage(run) {
    const out = h("div");
    const cov = run.result && run.result.coverage;
    if (cov) {
      const summary = Object.entries(cov).filter(([, v]) => typeof v !== "object" || v === null);
      out.append(...kids(h("h3", { text: "Coverage (from the run's result)" }), summary.length ? kv(summary) : null, pre(cov)));
    } else {
      out.append(h("p", { class: "note", text: "The coverage block arrives with the run's result. While it runs, the handoff counts what is still untested:" }),
        kv(Object.entries((run.progress && run.progress.untested) || {})));
    }
    const handoff = h("div");
    out.append(h("button", { class: "btn", type: "button", text: "Load the engagement handoff (" + run.host + ")", onclick: async () => {
      const r = await act("Loading handoff", () => api("GET", "/engagement/" + encodeURIComponent(run.host) + "/handoff"));
      handoff.replaceChildren(pre(r));
    } }), handoff);
    return out;
  }

  async function pollRunEvents(id) {
    const log = S.runEvents[id] || (S.runEvents[id] = { seq: 0, events: [] });
    const data = await api("GET", "/ui/api/runs/" + encodeURIComponent(id) + "/events?since=" + log.seq);
    if (data.events && data.events.length) {
      log.events.push(...data.events);
      if (log.events.length > 3000) log.events.splice(0, log.events.length - 3000);
      log.seq = data.events[data.events.length - 1].seq;
    }
    return log;
  }

  function runEventsView(id) {
    const log = S.runEvents[id] || { events: [] };
    const families = [...new Set(log.events.map((e) => String(e.kind).split(".")[0]))].sort();
    const fam = h("select", {}, h("option", { value: "", text: "All kinds" }), families.map((f) => h("option", { value: f, text: f })));
    const q = h("input", { type: "text", value: S.evQ, placeholder: "Filter text" });
    fam.value = families.includes(S.evFam) ? S.evFam : "";
    const table = h("div");
    const detail = h("div");
    const draw = () => {
      S.evFam = fam.value; S.evQ = q.value;
      const rows = log.events.filter((e) => (!fam.value || String(e.kind).startsWith(fam.value + "."))
        && (!q.value || JSON.stringify(e).toLowerCase().includes(q.value.toLowerCase()))).slice(-500).reverse();
      table.replaceChildren(h("table", {},
        h("thead", {}, h("tr", {}, ["Time", "Kind", "Source", "Message"].map((t) => h("th", { text: t })))),
        h("tbody", {}, rows.map((e) => h("tr", { class: "click", onclick: () => detail.replaceChildren(pre(e)) },
          h("td", { text: fmtClock(e.time) }), h("td", { class: "mono", text: e.kind }), h("td", { text: e.source }),
          h("td", { text: (e.payload && (e.payload.message || e.payload.summary)) || "" }))))));
    };
    fam.addEventListener("change", draw); q.addEventListener("input", draw); draw();
    return h("div", {}, h("p", { class: "note", text: log.events.length + " event(s) recorded by this server process for the run (audit, activity, telemetry and every other harness event; redacted)." }),
      h("div", { class: "row" }, fam, q), table, detail);
  }

  // --- new run -------------------------------------------------------------
  RENDER.start = async () => {
    const view = $("view-start");
    if (!S.token) { view.replaceChildren(h("p", { class: "note", text: "Set the bearer token on the Connection tab." })); return; }
    let ov;
    try { ov = await overview(true); } catch (e) { view.replaceChildren(h("p", { class: "alert bad", text: e.message })); return; }
    const hosts = ov.allowed_hosts || [];
    const d = ov.run_defaults || {};
    const bounds = ov.run_bounds || {};
    const hostSel = h("select", {}, hosts.map((x) => h("option", { value: x, text: x })));
    const baseUrl = h("input", { type: "text", value: hosts[0] ? "https://" + hosts[0] + "/" : "", spellcheck: "false" });
    hostSel.addEventListener("change", () => { baseUrl.value = "https://" + hostSel.value + "/"; refreshResume(); });
    const num = (name, extra) => h("input", { type: "number", value: d[name] ?? "", min: (bounds[name] || [])[0], max: (bounds[name] || [])[1], step: 1, ...(extra || {}) });
    const maxNodes = num("max_nodes"), stepBudget = num("step_budget"), chainRounds = num("max_chain_rounds"),
      maxProbes = num("discovery_max_probes"), maxEndpoints = h("input", { type: "number", min: 0, max: 100000, placeholder: "config default" });
    const activeDiscovery = h("input", { type: "checkbox" });
    const protectedPaths = h("textarea", { placeholder: "/admin/*\n/api/users/{id}" });
    const owners = h("textarea", { placeholder: '[{"path": "/api/orders/{id}", "owner": "alice"}]' });
    const useSaved = h("input", { type: "checkbox" });
    const seeds = h("textarea", { placeholder: "[]" });
    const resumeSel = h("select");
    const profiles = (ov.operating_profiles || {}).profiles || {};
    const serverProfile = (ov.operating_profiles || {}).server_profile || "none";
    const profileSel = h("select", {}, h("option", { value: "", text: "Server profile (" + serverProfile + ")" }),
      Object.keys(profiles).map((p) => h("option", { value: p, text: p })));
    const profileInfo = h("div");
    const profileAck = h("input", { type: "checkbox" });
    const drawProfile = () => {
      profileAck.checked = false;
      const p = profiles[profileSel.value];
      if (!p) { profileInfo.replaceChildren(h("p", { class: "note", text: "The run uses the orchestrator the server started with, including the live Settings toggles." })); return; }
      profileInfo.replaceChildren(...kids(
        h("table", {}, h("tbody", {}, Object.entries(p.knobs).map(([k, v]) => h("tr", {}, h("td", { class: "mono", text: k }), h("td", { text: String(v) }),
          h("td", {}, p.operator_overrides.includes(k) ? badge("config.local.yaml wins", "muted") : null))))),
        h("p", { class: "note", text: "A per-run profile starts from config.yaml + config.local.yaml; Settings-tab toggles and model choices apply only to the server profile. The server's active master switch must still be on." }),
        p.turns_on.length ? h("label", { class: "inline alert" }, profileAck, "I choose to turn on for this run: " + p.turns_on.join(", ")) : null));
    };
    profileSel.addEventListener("change", drawProfile);
    drawProfile();
    const rolesBox = h("div");
    const drawRoles = () => rolesBox.replaceChildren(S.roles.map((r, i) => h("div", { class: "role" },
      h("div", { class: "grid" },
        field("Role", h("input", { type: "text", value: r.role, oninput: (e) => { r.role = e.target.value; } })),
        field("Principal name", h("input", { type: "text", value: r.name, oninput: (e) => { r.name = e.target.value; } })),
        field("Tenant", h("input", { type: "text", value: r.tenant, oninput: (e) => { r.tenant = e.target.value; } })),
        field("Expected permissions (comma separated)", h("input", { type: "text", value: r.perms, oninput: (e) => { r.perms = e.target.value; } }))),
      field("Credential headers, one 'Name: value' per line (sent with this request only, never stored)",
        h("textarea", { value: r.headers, spellcheck: "false", oninput: (e) => { r.headers = e.target.value; } })),
      h("button", { class: "btn danger", type: "button", text: "Remove role", onclick: () => { S.roles.splice(i, 1); drawRoles(); } }))));
    drawRoles();
    const refreshResume = () => {
      const terminal = S.runs.filter((j) => j.host === hostSel.value && !isRunning(j.status));
      resumeSel.replaceChildren(h("option", { value: "", text: "New run (no resume)" }),
        terminal.map((j) => h("option", { value: j.job_id, text: j.job_id + " · " + j.status + " · " + fmtTime(j.started_at) })));
    };
    refreshResume();
    const result = h("div");
    const parseJson = (el, label, fallback) => {
      const t = el.value.trim();
      if (!t) return fallback;
      try { return JSON.parse(t); } catch (e) { throw new Error(label + " is not valid JSON: " + e.message); }
    };
    const submit = async () => {
      result.replaceChildren();
      let url;
      try { url = new URL(baseUrl.value.trim()); } catch (e) { setStatus("Base URL is not a URL", true); return; }
      const host = url.hostname.toLowerCase();
      if (!hosts.includes(host)) { setStatus("Host " + host + " is not in server.allowed_hosts; the server refuses it.", true); return; }
      const profile = profileSel.value;
      if (profile && profiles[profile].turns_on.length && !profileAck.checked) { setStatus("Tick the profile confirmation first", true); return; }
      let body;
      try {
        body = {
          base_url: url.href,
          roles: S.roles.map((r) => {
            const headers = {};
            for (const line of r.headers.split("\n")) {
              const i = line.indexOf(":");
              if (i > 0) headers[line.slice(0, i).trim()] = line.slice(i + 1).trim();
            }
            const out = { role: r.role || "user", headers };
            if (r.name) out.name = r.name;
            if (r.tenant) out.tenant = r.tenant;
            const perms = r.perms.split(",").map((s) => s.trim()).filter(Boolean);
            if (perms.length) out.expected_permissions = perms;
            return out;
          }),
          max_nodes: Number(maxNodes.value), step_budget: Number(stepBudget.value),
          max_chain_rounds: Number(chainRounds.value), discovery_max_probes: Number(maxProbes.value),
          active_discovery: activeDiscovery.checked,
          protected_paths: protectedPaths.value.split("\n").map((s) => s.trim()).filter(Boolean),
          owners: parseJson(owners, "Owners", []),
          use_saved_declarations: useSaved.checked,
          seed_exchanges: parseJson(seeds, "Seed exchanges", []),
        };
      } catch (e) { setStatus(e.message, true); return; }
      if (maxEndpoints.value !== "") body.discovery_max_endpoints = Number(maxEndpoints.value);
      if (resumeSel.value) body.resume_job_id = resumeSel.value;
      const path = profile ? "/ui/api/engagement/" + encodeURIComponent(host) + "/investigate"
        : "/engagement/" + encodeURIComponent(host) + "/investigate";
      if (profile) body.operating_profile = profile;
      try {
        const job = await act("Starting run on " + host, () => api("POST", path, body));
        S.runId = job.job_id; S.runTab = "summary";
        show("runs");
      } catch (e) { result.replaceChildren(h("div", { class: "alert bad", text: e.message })); }
    };
    view.replaceChildren(
      h("div", { class: "card" }, h("h2", { text: "New run" }),
        hosts.length ? null : h("div", { class: "alert bad", text: "No server.allowed_hosts configured: every run is refused. Set the scope in harness/config.local.yaml and restart the server." }),
        ov.active_enabled ? null : h("div", { class: "alert", text: "Active mode is off (validators.active_enabled). A run sends live traffic, so the server refuses it (403) until the master switch is turned on in Settings." }),
        h("div", { class: "grid" }, field("In-scope host", hostSel, "server.allowed_hosts"), field("Base URL", baseUrl, "Its host must be the selected in-scope host."))),
      h("div", { class: "card" }, h("h3", { text: "Operating profile" }), field("Profile", profileSel), profileInfo),
      h("div", { class: "card" }, h("h3", { text: "Budget" }),
        h("div", { class: "grid" },
          field("Max worklist nodes", maxNodes, "1–100"), field("Step budget per node", stepBudget, "1–64"),
          field("Max chain rounds", chainRounds, "0–10"), field("Discovery probe cap", maxProbes, "1–20000"),
          field("Discovery endpoint cap", maxEndpoints, "blank: engagement.discovery_max_endpoints")),
        h("p", { class: "note", text: "Request ceiling per run (runs.max_requests, config): " + (ov.max_requests ?? "none") + ". At most " + ov.max_running_jobs + " runs at once." })),
      h("div", { class: "card" }, h("h3", { text: "Discovery" }),
        h("label", { class: "inline" }, activeDiscovery, "Active discovery: probe the target's surface with every role (off here; the API's own default is on)")),
      h("div", { class: "card" }, h("h3", { text: "Roles" }),
        h("p", { class: "note", text: "No role: the run is anonymous." }), rolesBox,
        h("button", { class: "btn", type: "button", text: "Add role", onclick: () => { S.roles.push({ role: "user", name: "", tenant: "", perms: "", headers: "" }); drawRoles(); } })),
      h("div", { class: "card" }, h("h3", { text: "Declarations" }),
        field("Protected paths, one per line (docs/PROTECTED_ROUTES.md syntax)", protectedPaths),
        field("Owners (JSON list of {path, owner | public | authenticated, shared_with})", owners),
        h("label", { class: "inline" }, useSaved, "Use the declarations saved for this target (PUT /engagement/{host}/declarations)")),
      h("div", { class: "card" }, h("h3", { text: "Resume and seeds" }),
        field("Resume a terminal run", resumeSel, "Continues its coverage when the source and configuration are unchanged."),
        field("Seed exchanges (JSON list of captured exchanges)", seeds)),
      h("div", { class: "card" }, h("button", { class: "btn primary", type: "button", text: "Start run", onclick: submit }), result));
  };

  // --- agents --------------------------------------------------------------
  // One shape for /activity events and for activity.* events of a run's event log.
  function normActivity(e) {
    if (e.payload) {
      const p = e.payload;
      return { seq: e.seq, ts: e.time, kind: String(e.kind).replace(/^activity\./, ""), agent: p.agent || "",
        level: p.level || "info", message: p.message || "", detail: p.detail || {} };
    }
    return { ...e, detail: (e.detail && e.detail.detail) || e.detail || {} };
  }
  // The agents an event is about: its own agent, else the agents a dispatch or an
  // analysis names (detail.agents), else an iterative step's specialty, else the harness.
  function agentsOf(e) {
    const d = e.detail || {};
    if (e.agent) return [e.agent];
    if (Array.isArray(d.agents) && d.agents.length) return d.agents.map(String);
    if (d.specialty) return [String(d.specialty)];
    return ["(harness)"];
  }
  const VERB = { dispatch: "dispatched · ", analysis_done: "reported · ", iterative_step: "step · " };
  const activityOf = (log) => ((log && log.events) || []).filter((e) => String(e.kind).startsWith("activity.")).map(normActivity);

  function agentPanel(events, roster) {
    const byAgent = new Map();
    for (const a of (roster && roster.agents) || []) byAgent.set(a.name, { info: a, events: [] });
    for (const e of events) {
      for (const name of agentsOf(e)) {
        if (!byAgent.has(name)) byAgent.set(name, { info: { name }, events: [] });
        byAgent.get(name).events.push(e);
      }
    }
    const now = Date.now() / 1000;
    const cards = [...byAgent.entries()].sort((a, b) => {
      const la = a[1].events.length ? a[1].events[a[1].events.length - 1].ts : 0;
      const lb = b[1].events.length ? b[1].events[b[1].events.length - 1].ts : 0;
      return lb - la || a[0].localeCompare(b[0]);
    });
    const log = h("div");
    const drawLog = () => {
      const rows = events.filter((e) => !S.agentFilter || agentsOf(e).includes(S.agentFilter)).slice(-500).reverse();
      log.replaceChildren(h("h3", { text: S.agentFilter ? "Activity of " + S.agentFilter : "All activity" }),
        h("table", {}, h("thead", {}, h("tr", {}, ["Time", "Agent", "Kind", "Level", "Message"].map((t) => h("th", { text: t })))),
          h("tbody", {}, rows.map((e) => h("tr", {}, h("td", { text: fmtClock(e.ts) }), h("td", { text: agentsOf(e).join(", ") }),
            h("td", { class: "mono", text: e.kind }), h("td", {}, badge(e.level, { warn: "warn", error: "bad" }[e.level] || "muted")),
            h("td", { text: e.message }))))));
    };
    drawLog();
    return h("div", {},
      h("div", { class: "agents" }, cards.map(([name, a]) => {
        const last = a.events[a.events.length - 1];
        const busy = last && now - last.ts < 20;
        return h("div", { class: "agent" + (busy ? " busy" : "") + (S.agentFilter === name ? " sel" : ""), title: a.info.description || "",
          onclick: () => { S.agentFilter = S.agentFilter === name ? "" : name; drawLog();
            for (const c of document.querySelectorAll(".agent")) c.classList.toggle("sel", c.dataset.name === S.agentFilter); }, "data-name": name },
          h("div", { class: "row" }, h("span", { class: "name", text: name }), busy ? badge("active", "ok") : badge("idle", "muted"),
            a.info.specialty ? badge(a.info.specialty, "") : null),
          a.info.model ? h("div", { class: "note mono", text: a.info.model }) : null,
          h("div", { class: "msg", text: last ? (VERB[last.kind] || "") + (last.message || last.kind) : "No activity yet" }),
          h("div", { class: "note", text: last ? last.kind + " · " + fmtClock(last.ts) + " · " + a.events.length + " event(s)" : "" }));
      })),
      log);
  }

  RENDER.agents = () => {
    $("view-agents").replaceChildren(h("div", { class: "card" }, h("div", { class: "row" }, h("h2", { text: "Agents" }), h("span", { id: "agent-src" })),
      h("p", { class: "note", text: "What each agent is doing: its latest activity (dispatch, iterative step, completion, validation). An agent with activity in the last 20 s is marked active. Click an agent to filter the log." }),
      h("div", { id: "agents-body" })));
    refreshAgents(true).catch(() => {});
  };

  async function refreshAgents(full) {
    if (!S.token) { $("agents-body").replaceChildren(h("p", { class: "note", text: "Set the bearer token on the Connection tab." })); return; }
    if (full || !S.agents) S.agents = await api("GET", "/ui/api/agents");
    const src = $("agent-src");
    if (src && (full || !src.firstChild)) {
      const sel = h("select", {}, h("option", { value: "live", text: "Live feed (whole server)" }),
        S.runs.map((j) => h("option", { value: j.job_id, text: "Run " + j.job_id + " · " + j.host + " · " + j.status })));
      sel.value = S.agentSource;
      sel.addEventListener("change", () => { S.agentSource = sel.value; refreshAgents(false).catch(() => {}); });
      src.replaceChildren(h("label", { class: "inline" }, "Source", sel), badge("coordinator: " + (S.agents.coordinator_model || "?"), "muted"));
    }
    let events;
    if (S.agentSource === "live") {
      const data = await api("GET", "/activity?" + (S.activitySeq ? "since=" + S.activitySeq : "limit=500"));
      if (data.events && data.events.length) {
        S.activity.push(...data.events);
        if (S.activity.length > 2000) S.activity.splice(0, S.activity.length - 2000);
      }
      S.activitySeq = data.latest_seq || S.activitySeq;
      events = S.activity.map(normActivity);
    } else {
      events = activityOf(await pollRunEvents(S.agentSource));
    }
    const body = $("agents-body");
    if (body) body.replaceChildren(agentPanel(events, S.agents));
  }

  // --- settings ------------------------------------------------------------
  function section(title, note, ...kids) {
    return h("div", { class: "card" }, h("h3", { text: title }), note ? h("p", { class: "note", text: note }) : null, ...kids);
  }
  function jsonLoader(label, path) {
    const out = h("div");
    return h("div", {}, h("button", { class: "btn", type: "button", text: label, onclick: async () => out.replaceChildren(pre(await act(label, () => api("GET", path)))) }), out);
  }

  RENDER.settings = async () => {
    const view = $("view-settings");
    if (!S.token) { view.replaceChildren(h("p", { class: "note", text: "Set the bearer token on the Connection tab." })); return; }
    let st, ov, models, cache, effort;
    try {
      [st, ov, models, cache, effort] = await Promise.all([api("GET", "/settings"), overview(true),
        api("GET", "/models").catch((e) => ({ error: e.message })), api("GET", "/cache/stats").catch((e) => ({ error: e.message })),
        api("GET", "/effort").catch((e) => ({ error: e.message }))]);
    } catch (e) { view.replaceChildren(h("p", { class: "alert bad", text: e.message })); return; }
    const reload = () => RENDER.settings();
    const post = async (label, body) => { await act(label, () => api("POST", "/settings", body)); S.overview = null; reload(); };

    const v = st.validators || {};
    const active = h("input", { type: "checkbox", checked: v.active_enabled });
    const xid = h("input", { type: "checkbox", checked: v.cross_identity_enabled });
    const applyValidators = async () => {
      const body = {};
      if (active.checked !== !!v.active_enabled) body.active_enabled = active.checked;
      if (xid.checked !== !!v.cross_identity_enabled) body.cross_identity = xid.checked;
      if (!Object.keys(body).length) { setStatus("Nothing changed"); return; }
      if ((body.active_enabled || body.cross_identity) && !await ask("Turn on " + Object.keys(body).filter((k) => body[k]).join(" and ")
        + "? Runs and active tools may then send live requests to in-scope targets. In memory only; a restart resets it.")) return;
      await post("Applying validator toggles", { validators: body });
    };

    const co = st.coordinator || {};
    const cloud = h("input", { type: "checkbox", checked: co.cloud_reasoning });
    const applyCloud = async () => {
      if (cloud.checked === !!co.cloud_reasoning) { setStatus("Nothing changed"); return; }
      if (cloud.checked && !await ask("Turn on cloud reasoning? The iterative agent then sends real exchange content to " + (co.cloud_model || "the cloud model") + ".")) return;
      await post("Applying cloud reasoning", { coordinator: { cloud_reasoning: cloud.checked } });
    };

    const thr = st.throttle || {};
    const rps = h("input", { type: "number", min: 0, step: "any", value: thr.rate_per_second ?? "" });
    const unlimited = h("input", { type: "checkbox" });

    const rb = st.retry_budget || {};
    const rbIn = {
      max_retries: h("input", { type: "number", min: 0, max: 10, value: rb.max_retries ?? "" }),
      max_agents: h("input", { type: "number", min: 1, max: 10, value: rb.max_agents ?? "" }),
      max_tokens_per_vuln: h("input", { type: "number", min: 0, max: 2000000, value: rb.max_tokens_per_vuln ?? 0 }),
      min_actionable_confidence: h("input", { type: "number", min: 0, max: 1, step: "0.05", value: rb.min_actionable_confidence ?? "" }),
    };
    const stopOnFound = h("select", {}, ["true", "false"].map((x) => h("option", { value: x, text: x })));
    stopOnFound.value = String(!!rb.stop_on_found);
    const applyRetry = async () => {
      const body = {};
      for (const k of ["max_retries", "max_agents", "max_tokens_per_vuln"]) {
        const val = rbIn[k].value === "" ? null : parseInt(rbIn[k].value, 10);
        if (val !== null && val !== (rb[k] ?? (k === "max_tokens_per_vuln" ? 0 : null))) body[k] = val;
      }
      const conf = rbIn.min_actionable_confidence.value === "" ? null : Number(rbIn.min_actionable_confidence.value);
      if (conf !== null && conf !== rb.min_actionable_confidence) body.min_actionable_confidence = conf;
      if ((stopOnFound.value === "true") !== !!rb.stop_on_found) body.stop_on_found = stopOnFound.value === "true";
      if (!Object.keys(body).length) { setStatus("Nothing changed"); return; }
      await post("Applying retry budget", { retry_budget: body });
    };

    const allModels = (models && models.all) || [];
    const coordSel = h("select", {}, allModels.map((m) => h("option", { value: m, text: m })));
    coordSel.value = (models && models.coordinator_model) || "";
    const agentModelSel = h("select", {}, h("option", { value: "", text: "(unchanged)" }), allModels.map((m) => h("option", { value: m, text: m })));
    const agentModels = (models && models.agent_models) || {};
    const agentSel = h("select", {}, h("option", { value: "", text: "Every agent" }), Object.keys(agentModels).sort().map((a) => h("option", { value: a, text: a + " (" + agentModels[a] + ")" })));

    const profiles = (ov.operating_profiles || {}).profiles || {};
    view.replaceChildren(
      h("h2", { text: "Settings" }),
      h("p", { class: "note", text: "Runtime settings live in server memory: a restart returns to config.yaml + config.local.yaml. Changes take effect for work started after them." }),
      h("div", { class: "split" },
        h("div", {},
          section("Active mode and validators", "The master switch every live-traffic route and run needs. Off by default.",
            h("label", { class: "inline" }, active, "Active validators (validators.active_enabled)"),
            h("label", { class: "inline" }, xid, "Cross-identity validator armed"),
            h("p", { class: "note", text: "Validators: " + (v.enabled ? "enabled" : "disabled") + " · registered: " + (v.registered || []).join(", ") }),
            h("button", { class: "btn primary", type: "button", text: "Apply", onclick: applyValidators })),
          section("Cloud reasoning", "Off by default. On, the iterative agent sends real exchange content off-host.",
            h("label", { class: "inline" }, cloud, "Cloud reasoning (coordinator.cloud_reasoning)"),
            h("p", { class: "note", text: "Cloud model: " + (co.cloud_model || "—") + " · reasoning model: " + (co.reasoning_model || "—") }),
            h("button", { class: "btn primary", type: "button", text: "Apply", onclick: applyCloud })),
          section("Outbound throttle", "Global requests per second to targets. 0 removes the throttle and needs the confirmation tick.",
            pre(thr), field("Requests per second", rps),
            h("label", { class: "inline" }, unlimited, "Confirm removing the throttle (0 = unlimited)"),
            h("button", { class: "btn primary", type: "button", text: "Apply", onclick: () => post("Applying throttle", { throttle_rps: Number(rps.value), confirm_unlimited: unlimited.checked }) })),
          section("Retry budget", "Default per-vulnerability retry policy. Only changed fields are sent.",
            h("div", { class: "grid" }, field("Max retries (0–10)", rbIn.max_retries), field("Max agents (1–10)", rbIn.max_agents),
              field("Max tokens per vulnerability (0 = no cap)", rbIn.max_tokens_per_vuln),
              field("Min actionable confidence (0–1)", rbIn.min_actionable_confidence), field("Stop on found", stopOnFound)),
            h("button", { class: "btn primary", type: "button", text: "Apply", onclick: applyRetry })),
          section("Models", models.error ? "Model list unavailable: " + models.error : "Coordinator and agent models; take effect on the next call.",
            h("div", { class: "grid" }, field("Coordinator model", coordSel), field("Agent model", agentModelSel), field("Agent", agentSel)),
            h("button", { class: "btn primary", type: "button", text: "Apply", onclick: async () => {
              const body = {};
              if (coordSel.value && coordSel.value !== models.coordinator_model) body.coordinator = coordSel.value;
              if (agentModelSel.value) { body.agent_model = agentModelSel.value; if (agentSel.value) body.agent = agentSel.value; }
              if (!Object.keys(body).length) { setStatus("Nothing changed"); return; }
              await act("Selecting models", () => api("POST", "/models/select", body)); reload();
            } }))),
        h("div", {},
          section("Scope and server", "Scope is set in config.local.yaml (server.allowed_hosts); the UI cannot widen it.",
            kv([["In-scope hosts", (ov.allowed_hosts || []).join(", ") || "none (every run refused)"],
              ["Master switch", ov.active_enabled ? "on" : "off"], ["Server operating profile", (ov.operating_profiles || {}).server_profile],
              ["Concurrent runs", ov.max_running_jobs], ["Run request ceiling", ov.max_requests ?? "none"],
              ["Finished runs kept", Math.round(ov.job_retention_seconds / 60) + " min"]]),
            h("h3", { text: "Target request policy" }), pre(st.target_policy || {}),
            h("h3", { text: "Providers" }), pre(st.llm_providers || {})),
          section("Operating profiles", "Chosen at server start (operating_profile in config.local.yaml) or per run on the New run tab. Keys config.local.yaml sets win over an enabling profile.",
            h("table", {}, h("thead", {}, h("tr", {}, h("th", { text: "Profile" }), h("th", { text: "Knobs" }), h("th", { text: "Turns on" }))),
              h("tbody", {}, Object.entries(profiles).map(([name, p]) => h("tr", {}, h("td", { text: name }),
                h("td", { class: "mono", text: Object.entries(p.knobs).map(([k, x]) => k + "=" + x).join("\n") }),
                h("td", { text: p.turns_on.join(", ") || "nothing" })))))),
          section("Response cache", null, pre(cache),
            h("div", { class: "row" },
              h("button", { class: "btn", type: "button", text: "Enable", onclick: async () => { await act("Enabling cache", () => api("POST", "/cache/enable")); reload(); } }),
              h("button", { class: "btn", type: "button", text: "Disable", onclick: async () => { await act("Disabling cache", () => api("POST", "/cache/disable")); reload(); } }),
              h("button", { class: "btn danger", type: "button", text: "Clear", onclick: async () => { if (await ask("Clear the response cache?")) { await act("Clearing cache", () => api("POST", "/cache/clear")); reload(); } } }))),
          section("Effort budget", "Cumulative spend against config.yaml's effort_budget.", pre(effort),
            h("button", { class: "btn danger", type: "button", text: "Confirm overspend", onclick: async () => {
              if (await ask("Allow work to continue past the effort budget?")) { await act("Confirming overspend", () => api("POST", "/effort/confirm-overspend")); reload(); }
            } })),
          section("Diagnostics", null, jsonLoader("Health details", "/health/details"), jsonLoader("Telemetry", "/telemetry"),
            jsonLoader("Run provenance", "/run-provenance"), jsonLoader("Validator settings (raw)", "/settings")))));
  };

  // --- tools (every API route) ----------------------------------------------
  function resolveRef(schema) {
    let s = schema || {};
    for (let i = 0; i < 20 && s.$ref; i++) {
      s = s.$ref.replace(/^#\//, "").split("/").reduce((o, k) => (o ? o[k] : undefined), S.openapi) || {};
    }
    if (s.anyOf) {
      const nonNull = s.anyOf.filter((x) => x.type !== "null");
      if (nonNull.length === 1) return { ...resolveRef(nonNull[0]), default: s.default, title: s.title, description: s.description };
    }
    return s;
  }

  function opForm(route) {
    const op = ((S.openapi.paths || {})[route.path] || {})[route.method.toLowerCase()] || {};
    const params = (op.parameters || []).filter((p) => p.in === "path" || p.in === "query");
    const inputs = [];
    const fields = [];
    for (const p of params) {
      const s = resolveRef(p.schema);
      const el = h("input", { type: s.type === "integer" || s.type === "number" ? "number" : "text", value: s.default ?? "" });
      inputs.push({ kind: p.in, name: p.name, el, schema: s });
      fields.push(field(p.name + (p.required ? " *" : "") + " (" + p.in + ")", el, s.description));
    }
    const bodySchema = op.requestBody ? resolveRef(((op.requestBody.content || {})["application/json"] || {}).schema) : null;
    const bodyInputs = [];
    let rawBody = null;
    if (bodySchema && bodySchema.type === "object" && bodySchema.properties) {
      const required = new Set(bodySchema.required || []);
      for (const [name, raw] of Object.entries(bodySchema.properties)) {
        const s = resolveRef(raw);
        const label = name + (required.has(name) ? " *" : "");
        let el, kind;
        if (s.type === "boolean") {
          // Passive default: on a route that sends live traffic a flag that defaults on starts off.
          const start = (route.active || route.active_when) ? false : !!s.default;
          el = h("input", { type: "checkbox", checked: start }); kind = "bool";
          fields.push(h("label", { class: "inline" }, el, label + " (API default: " + String(!!s.default) + ")"));
        } else if (s.enum) {
          el = h("select", {}, required.has(name) ? null : h("option", { value: "", text: "(default)" }), s.enum.map((x) => h("option", { value: x, text: x })));
          kind = "str"; fields.push(field(label, el, s.description));
        } else if (s.type === "integer" || s.type === "number") {
          el = h("input", { type: "number", step: "any", value: s.default ?? "" }); kind = "num"; fields.push(field(label, el, s.description));
        } else if (s.type === "string") {
          el = h("input", { type: "text", value: s.default ?? "" }); kind = "str"; fields.push(field(label, el, s.description));
        } else {
          el = h("textarea", { value: s.default !== undefined ? json(s.default) : "", spellcheck: "false" }); kind = "json";
          fields.push(field(label + " (JSON)", el, s.description));
        }
        bodyInputs.push({ name, el, kind });
      }
    } else if (bodySchema) {
      rawBody = h("textarea", { spellcheck: "false", value: bodySchema.type === "array" ? "[]" : "{}" });
      fields.push(field("Body (JSON)", rawBody));
    }
    const ack = h("input", { type: "checkbox" });
    const out = h("div");
    const send = async () => {
      if (route.active && !ack.checked) { setStatus("Tick the live-traffic confirmation first", true); return; }
      if (route.method === "DELETE" && !await ask(route.method + " " + route.path + "?")) return;
      let path = route.path;
      const query = new URLSearchParams();
      for (const i of inputs) {
        if (i.kind === "path") {
          if (!i.el.value) { setStatus("Fill in " + i.name, true); return; }
          path = path.replace("{" + i.name + "}", encodeURIComponent(i.el.value));
        } else if (i.el.value !== "") query.set(i.name, i.el.value);
      }
      let body;
      try {
        if (rawBody) body = JSON.parse(rawBody.value || "null");
        else if (bodyInputs.length) {
          body = {};
          for (const b of bodyInputs) {
            if (b.kind === "bool") body[b.name] = b.el.checked;
            else if (b.kind === "num") { if (b.el.value !== "") body[b.name] = Number(b.el.value); }
            else if (b.kind === "str") { if (b.el.value !== "") body[b.name] = b.el.value; }
            else if (b.el.value.trim()) body[b.name] = JSON.parse(b.el.value);
          }
        } else if (op.requestBody) body = {};
      } catch (e) { setStatus("Invalid JSON: " + e.message, true); return; }
      const qs = query.toString();
      try {
        const r = await act(route.method + " " + route.path, () => api(route.method, path + (qs ? "?" + qs : ""), body));
        out.replaceChildren(pre(r));
      } catch (e) { out.replaceChildren(h("div", { class: "alert bad", text: e.message })); }
    };
    return h("div", { class: "body" },
      route.summary ? h("p", { class: "note", text: route.summary }) : null,
      route.active_when ? h("div", { class: "alert", text: "Sends live traffic to the target when '" + route.active_when + "' is set (and needs the active master switch)." }) : null,
      h("div", { class: "grid" }, fields),
      route.active ? h("label", { class: "inline alert bad" }, ack, "I choose to send live requests to the target (needs the active master switch and an in-scope target)") : null,
      h("button", { class: route.mutating ? "btn primary" : "btn", type: "button", text: route.mutating ? "Send" : "Fetch", onclick: send }),
      out);
  }

  RENDER.tools = async () => {
    const view = $("view-tools");
    if (!S.token) { view.replaceChildren(h("p", { class: "note", text: "Set the bearer token on the Connection tab." })); return; }
    try {
      if (!S.catalog) S.catalog = (await api("GET", "/ui/api/catalog")).routes || [];
      if (!S.openapi) S.openapi = await api("GET", "/openapi.json");
    } catch (e) { view.replaceChildren(h("p", { class: "alert bad", text: e.message })); return; }
    const q = h("input", { type: "text", placeholder: "Search routes (path, name, description)" });
    const kindSel = h("select", {}, [["", "All routes"], ["active", "Sends live traffic"], ["mutating", "Changes state"], ["read", "Read only"]].map(([v, t]) => h("option", { value: v, text: t })));
    const list = h("div");
    const draw = () => {
      const needle = q.value.toLowerCase();
      const rows = S.catalog.filter((r) => (!needle || (r.path + " " + r.name + " " + r.summary).toLowerCase().includes(needle))
        && (!kindSel.value || (kindSel.value === "active" ? r.active || r.active_when : kindSel.value === "mutating" ? r.mutating : !r.mutating)));
      const groups = new Map();
      for (const r of rows) {
        const g = r.path.split("/")[1] || "/";
        if (!groups.has(g)) groups.set(g, []);
        groups.get(g).push(r);
      }
      list.replaceChildren(...[...groups.entries()].map(([g, rs]) => h("div", {}, h("h3", { text: "/" + g }),
        rs.map((r) => {
          const det = h("details", { class: "op" },
            h("summary", {}, h("span", { class: "method", text: r.method }), h("span", { class: "mono", text: r.path }),
              r.active ? badge("live traffic", "bad") : null, r.active_when ? badge("live traffic when " + r.active_when, "warn") : null,
              r.mutating && !r.active ? badge("changes state", "warn") : null, r.passive_run ? badge("passive run", "muted") : null,
              h("span", { class: "note", text: (r.summary || "").slice(0, 110) })));
          det.addEventListener("toggle", () => { if (det.open && det.children.length === 1) det.append(opForm(r)); });
          return det;
        }))));
    };
    q.addEventListener("input", draw); kindSel.addEventListener("change", draw);
    view.replaceChildren(h("div", { class: "card" }, h("h2", { text: "Tools" }),
      h("p", { class: "note", text: "Every route of the harness API, with a form built from its schema. Routes that send live traffic need the confirmation tick and the active master switch; flags that default on start off there." }),
      h("div", { class: "row" }, q, kindSel)), list);
    draw();
  };

  // --- boot ----------------------------------------------------------------
  document.addEventListener("DOMContentLoaded", () => {
    for (const b of document.querySelectorAll("#tabs .tab")) b.addEventListener("click", () => show(b.dataset.tab));
    // No refresh redraws the page while a button is being pressed.
    document.addEventListener("pointerdown", () => { S.pointerDown = true; }, true);
    for (const t of ["pointerup", "pointercancel"]) document.addEventListener(t, () => { S.pointerDown = false; }, true);
    show(S.token ? "runs" : "connection");
    schedule();
  });
})();
