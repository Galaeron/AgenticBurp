// AgenticVibe harness web UI: a run's Reports and Coverage tabs. Every server value is set as text.
"use strict";
(() => {
  const UI = window.HarnessUI;
  const { S, h, $, kids, json, pre, badge, kv, api, fetchRaw, act } = UI;

  // --- reports -------------------------------------------------------------
  const VIEW_CAP = 2000000;
  const MIME = { markdown: "text/markdown", json: "application/json" };
  function prettyReport(text, format) {
    if (format !== "json") return text;
    try { return json(JSON.parse(text)); } catch (e) { return text; }
  }
  // A PDF is bytes, which fetchRaw would read as text.
  async function fetchPdf(path) {
    const res = await fetch(path, { headers: S.token ? { Authorization: "Bearer " + S.token } : {}, credentials: "omit", cache: "no-store" });
    if (res.ok) return res.blob();
    let why = "HTTP " + res.status;
    try { why = (await res.json()).detail || why; } catch (e) { /* no JSON */ }
    throw new Error(String(why));
  }
  async function downloadReport(r) {
    const data = await act("Downloading " + r.filename, async () => r.format === "pdf" ? fetchPdf(r.path)
      : new Blob([prettyReport(await fetchRaw(r.path), r.format)], { type: (MIME[r.format] || "text/plain") + ";charset=utf-8" }));
    const url = URL.createObjectURL(data);
    const a = h("a", { href: url, download: r.filename });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  }
  // The report being read is kept in S.report, so a refresh leaves it open.
  async function viewReport(run, r) {
    const text = prettyReport(await act("Loading " + r.title, () => fetchRaw(r.path)), r.format);
    if (S.runId !== run.job_id) return;
    S.report = { job_id: run.job_id, r, text };
    UI.drawRun();
    const viewer = $("report-viewer");
    if (viewer) viewer.scrollIntoView({ block: "nearest" });
  }
  function reportViewer(run) {
    const open = S.report && S.report.job_id === run.job_id ? S.report : null;
    if (!open) return null;
    const { r, text } = open;
    return h("div", { id: "report-viewer", "data-key": "report|" + r.key },
      h("div", { class: "row" }, h("h3", { text: r.title }), badge(r.format, "muted"),
        h("button", { class: "btn", type: "button", text: "Download", onclick: () => downloadReport(r).catch(() => {}) }),
        h("button", { class: "btn", type: "button", text: "Close", onclick: () => { S.report = null; UI.drawRun(); } })),
      text.length > VIEW_CAP ? h("p", { class: "note", text: "Showing the first " + VIEW_CAP + " characters; Download saves all of it." }) : null,
      h("pre", { class: "report", text: text.slice(0, VIEW_CAP) }));
  }
  function reportsView(run) {
    if (!S.reports || S.reports.job_id !== run.job_id) return h("p", { class: "note", text: "Loading the reports…" });
    const rows = S.reports.reports || [];
    return h("div", {}, kids(
      h("p", { class: "note", text: "Each report is served by the harness's existing route and fetched with your token. "
        + "The harness has no HTML report: the assessment report is Markdown, shown here as text, or a PDF to download. "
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
            r.format === "pdf" ? null : h("button", { class: "btn", type: "button", text: "View", onclick: () => viewReport(run, r).catch(() => {}) }),
            h("button", { class: "btn", type: "button", text: "Download", onclick: () => downloadReport(r).catch(() => {}) }))))))),
      reportViewer(run)));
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
    out.append(h("button", { class: "btn", type: "button", text: "Load the engagement handoff (" + run.host + ")", onclick: async () => {
      S.handoffs[run.job_id] = await act("Loading handoff", () => api("GET", "/engagement/" + encodeURIComponent(run.host) + "/handoff"));
      UI.drawRun();
    } }), h("div", {}, S.handoffs[run.job_id] ? pre(S.handoffs[run.job_id]) : null));
    return out;
  }

  Object.assign(UI, { reportsView, runCoverage });
})();
