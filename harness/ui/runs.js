// AgenticVibe harness web UI: the run manager and a run's detail. Every server value is set as text.
"use strict";
(() => {
  const UI = window.HarnessUI;
  const { S, RENDER, h, $, kids, fmtTime, fmtDur, pre, badge, kv, ask, isRunning, api, act, unsafeBadge, unsafeBanner,
    ackTable, tierKey, tierBadge, proofBasis, update, runBadge, reviewLine, reviewAlert } = UI;

  // --- runs ----------------------------------------------------------------
  RENDER.runs = () => {
    const view = $("view-runs");
    const q = h("input", { type: "text", value: S.runQ, placeholder: "Filter: run id, target, profile" });
    const st = h("select", {}, ["", "running", "cancelling", "done", "incomplete", "cancelled", "error", "interrupted", "unfinished"]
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
    const data = await api("GET", "/ui/api/runs", undefined, UI.POLL_TIMEOUT_MS);
    S.runs = data.jobs || [];
    S.records = data.records || [];
    S.recordsDir = data.records_dir || "";
    S.recordLimit = data.record_limit || 0;
    S.storeError = data.store_error || "";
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
        + (S.storeError ? " Warning: " + S.storeError + "." : "")
        + (all.length ? " By status: " + Object.entries(tally).map(([k, n]) => k + " " + n).join(", ") + "." : "");
    }
    if (!all.length) { update(box, h("p", { class: "note", text: "No runs yet. Start one on the New run tab." })); return; }
    if (!rows.length) { update(box, h("p", { class: "note", text: "No run matches the filter." })); return; }
    const num = (v) => (v === null || v === undefined ? "—" : String(v));
    // A count next to a review that did not take place says so: 0 is then not a clean result.
    const found = (c, j) => num(c.findings) + (c.unproven !== null && c.unproven !== undefined ? " (" + c.unproven + " unproven)" : "")
      + (j.model_review && j.model_review.status !== "complete" ? (j.model_review.status === "failed" ? " · not reviewed" : " · partly reviewed") : "");
    update(box, h("table", {},
      h("thead", {}, h("tr", {}, ["Run", "Target", "Profile", "Status", "Started", "Ended", "Duration", "Requests",
        "Findings", "Confirmed issues", "Phase", "Events", ""].map((t) => h("th", { text: t })))),
      h("tbody", {}, rows.map((j) => {
        const c = j.counts || {};
        return h("tr", { "data-key": j.job_id, class: "click" + (j.job_id === S.runId ? " sel" : ""), onclick: () => openRun(j.job_id) },
          h("td", {}, h("span", { class: "mono", text: j.job_id }), " ", j.source === "record" ? badge("past run", "muted") : null,
            " ", unsafeBadge(j)),
          h("td", { text: j.base_url || j.host }),
          h("td", { text: j.profile }),
          h("td", {}, runBadge(j), j.resume && j.resume.possible ? badge("resumable", "") : null),
          h("td", { text: fmtTime(j.started_at) }),
          h("td", { text: fmtTime(j.finished_at) }),
          h("td", { text: fmtDur(j.progress && j.progress.elapsed_seconds) }),
          h("td", {}, requestBar(j.progress && j.progress.requests)),
          h("td", { text: found(c, j) }),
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
    if (S.runId !== jobId) { S.runId = jobId; S.runTab = "summary"; S.findings = null; S.reports = null; S.report = null; S.findOpen = ""; S.evOpen = null; }
    refreshRuns(true).catch(() => {});
  }

  const NEEDS_RESULT = ["result", "coverage"];
  // Reads what the open run's tab shows, then draws it. A run that has ended, and was read
  // since, is not read again on every refresh.
  async function refreshRun(full) {
    const id = S.runId;
    const listed = S.runs.concat(S.records).find((j) => j.job_id === id);
    const current = S.run && S.run.job_id === id && listed && S.run.status === listed.status && !isRunning(listed.status);
    if (!full && current) return;
    const path = "/ui/api/runs/" + encodeURIComponent(id);
    const run = await api("GET", path + "?result=false");
    await UI.pollRunEvents(id);
    const ended = !isRunning(run.status);
    if (S.runTab === "findings") S.findings = await api("GET", path + "/findings");
    if (S.runTab === "reports" && (full || !S.reports || S.reports.job_id !== id)) S.reports = await api("GET", path + "/reports");
    if (NEEDS_RESULT.includes(S.runTab) && ended && run.source !== "record"
      && !(S.result && S.result.id === id && S.result.ended === run.finished_at)) {
      S.result = { id, ended: run.finished_at, value: (await api("GET", path)).result };
    }
    if (S.runId !== id) return;
    S.run = run;
    drawRun();
  }

  function setRunTab(t) { S.runTab = t; drawRun(); refreshRun(true).catch(() => {}); }

  // Draws the open run from what was last read.
  function drawRun() {
    const box = $("run-detail"), run = S.run, id = S.runId;
    if (!box) return;
    if (!id || !run || run.job_id !== id) { box.replaceChildren(); return; }
    run.result = S.result && S.result.id === id && S.result.ended === run.finished_at ? S.result.value : null;
    const tabs = ["summary", "findings", "coverage", "reports", "events", "agents", "result"];
    const body = { summary: () => runSummary(run), findings: () => findingsView(run), coverage: () => UI.runCoverage(run),
      reports: () => UI.reportsView(run), events: () => UI.runEventsView(id),
      agents: () => UI.agentPanel(UI.activityOf(S.runEvents[id]), null), result: () => resultView(run) }[S.runTab]();
    update(box, h("div", { class: "card", "data-key": "run|" + id },
      h("div", { class: "row" },
        h("h2", { text: "Run " + run.job_id }), runBadge(run), unsafeBadge(run), badge("profile: " + run.profile, "muted"),
        run.source === "record" ? badge("past run: from its manifest", "muted") : null,
        canStop(run) ? h("button", { class: "btn danger", type: "button", text: "Stop run", "data-key": "stop", onclick: () => stopRun(run) }) : null,
        h("button", { class: "btn", type: "button", text: "Close", "data-key": "close", onclick: () => { S.runId = null; drawRun(); drawRuns(); } })),
      h("div", { class: "row" }, tabs.map((t) => h("button", { type: "button", class: "subtab" + (S.runTab === t ? " on" : ""), "data-key": t,
        text: t[0].toUpperCase() + t.slice(1), onclick: () => setRunTab(t) }))),
      h("div", { "data-key": "alert" }, reviewAlert(run)),
      h("div", { id: "run-body", "data-key": "body|" + S.runTab }, body)));
  }

  function resultView(run) {
    if (run.source === "record") return h("p", { class: "note", text: "A past run has no job record in this server: its manifest, handoff and change log are on the Reports tab." });
    if (run.result) return pre(run.result);
    return h("p", { class: "note", text: isRunning(run.status) ? "The result appears when the run has ended."
      : run.result_available ? "Loading the result…" : "This run left no result." });
  }

  function runSummary(run) {
    const p = run.progress || {};
    const c = run.counts || {};
    const ph = p.phases;
    return h("div", { class: "split" },
      h("div", {},
        kv([["Target", run.base_url], ["Host", run.host], ["Status", runBadge(run)],
          ["Model review", reviewLine(run)],
          run.resume ? ["Resume", (run.resume.possible ? "possible " : "not possible: ") + run.resume.note] : null,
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

  // The run's explored leads, grouped by proof tier in report order (an unknown tier last, verbatim).
  const LEAD_GROUPS = { CONFIRMED: "Confirmed by a coded validator", "UNSAFE-REPRODUCED":
    "Unsafe-reproduced (below confirmed: replayed in unsafe mode; not a confirmation)", LEAD: "Still leads" };
  function exploredLeads(leads) {
    if (!leads || !leads.length) return null;
    const groups = {};
    for (const l of leads) (groups[tierKey(l.state || "lead")] ||= []).push(l);
    const order = Object.keys(LEAD_GROUPS).filter((k) => groups[k]).concat(Object.keys(groups).filter((k) => !LEAD_GROUPS[k]));
    return h("div", {}, h("h3", { text: "Explored leads (" + leads.length + ")" }),
      h("p", { class: "note", text: "Only a harness proof changes a lead's tier. Unsafe-reproduced is never counted as confirmed." }),
      order.map((k) => h("div", {}, h("h4", {}, tierBadge(groups[k][0].state || "lead"), " ", LEAD_GROUPS[k] || "", " (" + groups[k].length + ")"),
        h("table", {}, h("thead", {}, h("tr", {}, ["Class", "Target", "Parameter", "Proof basis"].map((t) => h("th", { text: t })))),
          h("tbody", {}, groups[k].map((l) => h("tr", {}, h("td", { text: l.vulnerability_class || "?" }),
            h("td", { class: "mono", text: (l.method || "GET") + " " + (l.url || "") }),
            h("td", { text: (l.parameter && l.parameter.name) || "" }),
            h("td", {}, proofBasis({ ...(l.proof || {}), counterevidence: [...new Set((l.counterevidence || []).concat((l.proof || {}).counterevidence || []))] })))))))));
  }
  function testedClean(entries) {
    if (!entries || !entries.length) return null;
    return h("div", {}, h("h3", { text: "Tested clean (" + entries.length + ")" }),
      h("p", { class: "note", text: "Precise negatives, as the host's report lists them: a controlled-negative proof, or an input whose validation run did not confirm and whose control held." }),
      h("table", {}, h("thead", {}, h("tr", {}, ["Class", "Target", "Tested with", "Basis", "Detail"].map((t) => h("th", { text: t })))),
        h("tbody", {}, entries.map((e) => h("tr", {}, h("td", { text: e.vulnerability_class || "unclassified" }),
          h("td", { class: "mono", text: e.target }), h("td", { text: e.tested_with }),
          h("td", { text: e.basis + (e.proven_by ? "; proven " + e.proven_by : "") }), h("td", { text: e.detail || "" }))))));
  }
  function partlyTested(entries) {
    if (!entries || !entries.length) return null;
    return h("div", {}, h("h3", { text: "Not fully tested (" + entries.length + ")" }),
      h("p", { class: "note", text: "Checks on this host that were planned or attempted and do not show the input is clean." }),
      h("table", {}, h("thead", {}, h("tr", {}, ["Class", "Target", "Why", "Detail"].map((t) => h("th", { text: t })))),
        h("tbody", {}, entries.map((e) => h("tr", {}, h("td", { text: e.vulnerability_class || "unclassified" }),
          h("td", { class: "mono", text: e.target }), h("td", { text: e.why }), h("td", { text: e.detail || "" }))))));
  }
  const stateOf = (f) => f.lifecycle_state || "unstated";
  const findingKey = (f, i) => String(f.finding_id || f.id || f.fingerprint || i);
  const findingRecord = (f) => [h("h3", { text: "Finding" }), h("h4", { text: "Proof basis" }), proofBasis(f.proof),
    h("h4", { text: "Record" }), pre(f)];
  // Drawn from S (the filters, the opened record), so a refresh shows the same view again.
  function findingsView(run) {
    if (!S.findings || S.findings.job_id !== run.job_id) return h("p", { class: "note", text: "Loading the findings…" });
    const rows = S.findings.findings || [];
    const counts = S.findings.counts || {};
    const byState = counts.by_state || {};
    const wanted = byState[S.findState] ? S.findState : "";
    const filter = h("input", { type: "text", value: S.findQ, placeholder: "Filter findings (class, severity, URL, text)",
      oninput: (e) => { S.findQ = e.currentTarget.value; drawRun(); } });
    const state = h("select", { onchange: (e) => { S.findState = e.currentTarget.value; drawRun(); } }, h("option", { value: "", text: "Every state" }),
      Object.keys(byState).sort().map((k) => h("option", { value: k, text: k + " (" + byState[k] + ")" })));
    state.value = wanted;
    const q = S.findQ.toLowerCase();
    const shown = rows.map((f, i) => [findingKey(f, i), f]).filter(([, f]) => (!wanted || stateOf(f) === wanted)
      && (!q || JSON.stringify(f).toLowerCase().includes(q)));
    const table = h("table", {},
      h("thead", {}, h("tr", {}, ["State", "Severity", "Class", "Summary", "URL", "Proof", "Source"].map((t) => h("th", { text: t })))),
      h("tbody", {}, shown.map(([key, f]) => h("tr", { "data-key": key, class: "click" + (key === S.findOpen ? " sel" : ""),
        onclick: () => { S.findOpen = key; drawRun(); } },
        h("td", {}, tierBadge(stateOf(f)),
          f.lead_reason ? h("div", { class: "note", text: f.lead_reason }) : null),
        h("td", {}, badge(f.severity || "?", { critical: "bad", high: "bad", medium: "warn", low: "", info: "muted" }[f.severity] ?? "muted")),
        h("td", { text: f.vulnerability_class || f.vuln_class || "" }),
        h("td", { text: f.summary || "" }),
        h("td", { class: "mono", text: f.url || f.endpoint || "" }),
        h("td", { text: f.proof_status || "" }),
        h("td", { text: f.agent || f.source || f.validator || "" })))));
    const open = rows.find((f, i) => findingKey(f, i) === S.findOpen);
    const detail = h("div", { "data-key": "open|" + S.findOpen }, open ? findingRecord(open) : null);
    const reviewed = run.model_review && run.model_review.status === "complete";
    const none = isRunning(run.status) ? "No stored finding records yet."
      : reviewed ? "No findings: the model review of this run was complete." : "No stored finding records. Model review: " + reviewLine(run) + ".";
    const leads = Object.entries(counts.lead_reasons || {}).map(([k, n]) => k + " " + n).join(", ");
    const proofs = Object.entries(counts.by_proof_status || {}).map(([k, n]) => k + " " + n).join(", ");
    return h("div", {},
      h("div", { class: "row" }, Object.keys(byState).length
        ? Object.entries(byState).map(([k, n]) => tierBadge(k, " " + n))
        : h("span", { class: "note", text: none })),
      h("p", { class: "note", text: rows.length + " stored finding record(s) for attempts " + (S.findings.attempt_run_ids || []).join(", ")
        + ". State, proof status and proof basis are the findings API's own, never re-derived here; open a record for its proof basis."
        + (leads ? " LEAD reasons: " + leads + "." : "") + (proofs ? " Proof status: " + proofs + "." : "") }),
      h("div", { class: "filters" }, filter, state), table, detail,
      ...kids(exploredLeads(S.findings.explored_leads), testedClean(S.findings.tested_clean),
        partlyTested(S.findings.partly_tested)));
  }

  Object.assign(UI, { refreshRuns, drawRun, redrawRuns: () => { if (S.tab === "runs") { drawRuns(); drawRun(); } } });
})();
