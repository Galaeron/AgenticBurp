// AgenticVibe harness web UI: the run manager and a run's detail. Every server value is set as text.
"use strict";
(() => {
  const UI = window.HarnessUI;
  const { S, RENDER, h, $, kids, fmtTime, fmtClock, fmtDur, json, pre, badge, statusBadge, kv, ask, isRunning, api,
    fetchRaw, act, unsafeBadge, unsafeBanner, ackTable } = UI;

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
    unsafeBanner(S.runs.concat(S.records));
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
          h("td", {}, h("span", { class: "mono", text: j.job_id }), " ", j.source === "record" ? badge("past run", "muted") : null,
            " ", unsafeBadge(j)),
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
        h("h2", { text: "Run " + run.job_id }), statusBadge(run.status), unsafeBadge(run), badge("profile: " + run.profile, "muted"),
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
    else if (S.runTab === "agents") body.replaceChildren(UI.agentPanel(UI.activityOf(S.runEvents[id]), null));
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
          run.source === "record" ? null : ["Result", run.result_available ? "available" : "not yet"],
          ["Unsafe mode", run.unsafe_mode === true ? "yes: started under the acknowledgement below" : "no"]]),
        run.unsafe_mode === true ? h("div", {}, h("h3", { text: "Unsafe-mode acknowledgement" }),
          ackTable(run.unsafe_acknowledgement)) : null,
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

  // Each lifecycle state (tier) the findings API names: its badge label and colour.
  // A state with no entry is shown as the API names it, muted.
  const TIER = { CONFIRMED: { label: "CONFIRMED", kind: "ok" }, SUSPECTED: { label: "SUSPECTED", kind: "warn" },
    LEAD: { label: "LEAD", kind: "muted" } };
  const tierBadge = (state, suffix) => badge(((TIER[state] || {}).label || state) + (suffix || ""), (TIER[state] || {}).kind || "muted");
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
          h("td", {}, tierBadge(stateOf(f)),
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
        ? Object.entries(byState).map(([k, n]) => tierBadge(k, " " + n))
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
    body.replaceChildren(...kids(
      h("p", { class: "note", text: "Each report is served by the harness's existing route and fetched with your token. "
        + "The harness has no HTML report: the assessment report is Markdown and is shown here as text. "
        + "Reports marked 'all runs on host' cover every stored finding on " + (S.reports.host || run.host) + ", not only this run." }),
      run.unsafe_mode === true ? h("div", { class: "alert unsafe", text: "This run ran in UNSAFE MODE: the assessment report "
        + "for its host opens with the UNSAFE MODE banner naming its target, dates and operator." }) : null,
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
      viewer));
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
  Object.assign(UI, { refreshRuns, pollRunEvents });
})();
