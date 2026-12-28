// AgenticVibe harness web UI: the Agents tab and a run's event log. Every server value is set as text.
"use strict";
(() => {
  const UI = window.HarnessUI;
  const { S, RENDER, h, $, fmtClock, pre, badge, api, update } = UI;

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
    const rows = events.filter((e) => !S.agentFilter || agentsOf(e).includes(S.agentFilter)).slice(-500).reverse();
    const log = h("div", {}, h("h3", { text: S.agentFilter ? "Activity of " + S.agentFilter : "All activity" }),
      h("table", {}, h("thead", {}, h("tr", {}, ["Time", "Agent", "Kind", "Level", "Message"].map((t) => h("th", { text: t })))),
        h("tbody", {}, rows.map((e) => h("tr", { "data-key": e.seq }, h("td", { text: fmtClock(e.ts) }), h("td", { text: agentsOf(e).join(", ") }),
          h("td", { class: "mono", text: e.kind }), h("td", {}, badge(e.level, { warn: "warn", error: "bad" }[e.level] || "muted")),
          h("td", { text: e.message }))))));
    const pick = (name) => (ev) => {
      const panel = ev.currentTarget.closest("[data-key=agent-panel]");
      S.agentFilter = S.agentFilter === name ? "" : name;
      update(panel.parentNode, agentPanel(events, roster));
    };
    return h("div", { "data-key": "agent-panel" },
      h("div", { class: "agents" }, cards.map(([name, a]) => {
        const last = a.events[a.events.length - 1];
        const busy = last && now - last.ts < 20;
        return h("div", { class: "agent" + (busy ? " busy" : "") + (S.agentFilter === name ? " sel" : ""), title: a.info.description || "",
          onclick: pick(name), "data-key": name },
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
      events = activityOf(await UI.pollRunEvents(S.agentSource));
    }
    const body = $("agents-body");
    if (body) update(body, agentPanel(events, S.agents));
  }
  // --- a run's event log (the run detail's Events tab) -------------------------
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
    const family = families.includes(S.evFam) ? S.evFam : "";
    const fam = h("select", { onchange: (e) => { S.evFam = e.currentTarget.value; UI.drawRun(); } },
      h("option", { value: "", text: "All kinds" }), families.map((f) => h("option", { value: f, text: f })));
    fam.value = family;
    const q = h("input", { type: "text", value: S.evQ, placeholder: "Filter text", oninput: (e) => { S.evQ = e.currentTarget.value; UI.drawRun(); } });
    const rows = log.events.filter((e) => (!family || String(e.kind).startsWith(family + "."))
      && (!S.evQ || JSON.stringify(e).toLowerCase().includes(S.evQ.toLowerCase()))).slice(-500).reverse();
    // The opened event itself, not its place in the log: it stays when the log drops it.
    const open = S.evOpen;
    return h("div", {}, h("p", { class: "note", text: log.events.length + " event(s) recorded by this server process for the run (audit, activity, telemetry and every other harness event; redacted)." }),
      h("div", { class: "row" }, fam, q),
      h("table", {},
        h("thead", {}, h("tr", {}, ["Time", "Kind", "Source", "Message"].map((t) => h("th", { text: t })))),
        h("tbody", {}, rows.map((e) => h("tr", { "data-key": e.seq, class: "click" + (open && open.seq === e.seq ? " sel" : ""),
          onclick: () => { S.evOpen = e; UI.drawRun(); } },
          h("td", { text: fmtClock(e.time) }), h("td", { class: "mono", text: e.kind }), h("td", { text: e.source }),
          h("td", { text: (e.payload && (e.payload.message || e.payload.summary)) || "" }))))),
      h("div", { "data-key": "event|" + (open ? open.seq : "") }, open ? pre(open) : null));
  }
  Object.assign(UI, { agentPanel, activityOf, refreshAgents, pollRunEvents, runEventsView });
})();
