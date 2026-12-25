// AgenticVibe harness web UI: the Unsafe agent page, on the server's /unsafe-agent routes.
// Every server value is set as text. Nothing here turns unsafe mode on or edits the
// acknowledgement (config.local.yaml only), and no request body names an actor: the server
// takes the answering actor from the bearer token.
"use strict";
(() => {
  const UI = window.HarnessUI;
  const { S, RENDER, h, $, kids, fmtTime, badge, statusBadge, kv, setStatus, ask, field, api, overview,
    ackTable, refusal, TIER, tierKey, tierBadge } = UI;
  const UL = UI.unsafeLimits;
  const BASE = "/unsafe-agent/runs";
  const CRAWL = "crawl";   // the capture source "none"; run ids are hex, so it is never one
  const LIVE = new Set(["running", "cancelling"]);
  const U = S.unsafeAgent = { runId: "", run: null, pending: [], pendingKey: "", error: "", box: null };

  // The start URL from the acknowledged target: a URL as given, a bare host behind the chosen scheme.
  const hasScheme = (t) => /^https?:\/\//i.test(String(t || ""));
  const targetUrl = (target, scheme) => (hasScheme(target) ? String(target) : scheme + "://" + String(target || "") + "/");
  const fields = (o) => Object.entries(o).map(([k, v]) => [k, v !== null && typeof v === "object" ? JSON.stringify(v) : v]);
  const path = (...parts) => BASE + parts.map((p) => "/" + encodeURIComponent(String(p))).join("");

  // --- refused: why, and nothing to start ------------------------------------
  function refusedCard(st) {
    return h("div", { class: "card" }, h("h2", { text: "Unsafe agent" }),
      h("div", { class: "alert bad" }, h("div", { text: "Unavailable: " + (st.reason || "unsafe mode status unknown") }),
        (st.problems || []).map((p) => h("div", { text: "· " + p }))),
      st.acknowledgement ? ackTable(st.acknowledgement) : null,
      h("p", { class: "note", text: "Unsafe mode is turned on, and its acknowledgement (target, operator, start, end) "
        + "set, only in config.local.yaml on the server. This page cannot change either." }));
  }

  // --- start form ------------------------------------------------------------
  function exchangesOf(text) {
    let data;
    try { data = JSON.parse(text); } catch (e) { throw new Error("pasted exchanges are not JSON: " + e.message); }
    if (data && !Array.isArray(data) && Array.isArray(data.exchanges)) data = data.exchanges;
    if (!Array.isArray(data) || !data.length) throw new Error("paste a JSON list of captured exchanges");
    return data;
  }
  // The run's limits start as the server's (`limits`, load()'s result); a value changed here
  // overrides the server's for this run only, blank keeps the server's. No upper bound.
  function startCard(st, agent, limits) {
    const ack = st.acknowledgement || {};
    const scheme = h("select", {}, h("option", { value: "https", text: "https" }), h("option", { value: "http", text: "http" }));
    const target = h("input", { type: "text", value: targetUrl(ack.target, "https"), readonly: true, spellcheck: "false" });
    scheme.addEventListener("change", () => { target.value = targetUrl(ack.target, scheme.value); });
    const runs = agent.runs || [];
    const source = h("select", {}, h("option", { value: "", text: "Pasted exchanges (below)" }),
      h("option", { value: CRAWL, text: "None: the agent crawls the target itself" }),
      runs.map((r) => h("option", { value: r.run_id, text: "Run " + r.run_id + " · " + r.status + " · " + fmtTime(r.started_at) })));
    const pasted = h("textarea", { placeholder: '[{"method": "GET", "url": "https://target/path", ...}]', spellcheck: "false" });
    const mode = h("select", {}, (agent.modes || ["single"]).map((m) => h("option", { value: m, text: m })));
    const model = h("input", { type: "text", placeholder: "server default (local models only)", spellcheck: "false" });
    let base = limits.block ? limits.block.limits : null;
    const inputs = UL.inputsFor(base);
    // New server limits (after Apply or Reload): the fields show them, or nothing without them.
    const setLimits = (next) => {
      base = next.block ? next.block.limits : null;
      const fresh = UL.inputsFor(base);
      for (const n of UL.NAMES) { inputs[n].value = fresh[n].value; inputs[n].setAttribute("placeholder", fresh[n].getAttribute("placeholder") || ""); }
    };
    const msg = h("div");
    const start = h("button", { class: "btn primary", type: "button", text: "Start unsafe agent run", onclick: async () => {
      msg.replaceChildren();
      const body = { target_url: target.value, mode: mode.value };
      try {
        const own = UL.changedOf(inputs, base);
        if (Object.keys(own).length) body.limits = own;
        if (!source.value) body.exchanges = exchangesOf(pasted.value);
        else if (source.value !== CRAWL) body.capture_run_id = source.value;
      } catch (e) { msg.replaceChildren(h("div", { class: "alert bad", text: e.message })); return; }
      if (model.value.trim()) body.model = model.value.trim();
      const ok = await ask("Start an UNSAFE agent run against " + body.target_url + " under this acknowledgement?", ackTable(ack));
      if (!ok) return;
      try {
        const run = await api("POST", BASE, body);
        setStatus("Unsafe agent run " + run.run_id + " started");
        U.runId = run.run_id; U.run = run; U.pendingKey = "";
        await RENDER.unsafe();
      } catch (e) { msg.replaceChildren(h("div", { class: "alert bad", text: refusal(e) })); }
    } });
    const el = h("div", { class: "card" }, h("h2", { text: "Start an unsafe agent run" }),
      h("div", { class: "alert unsafe", text: "UNSAFE MODE: the agent sends traffic it chooses to the acknowledged target." }),
      ackTable(ack),
      h("div", { class: "grid" },
        field("Target (the acknowledged target, read-only)", target),
        hasScheme(ack.target) ? null : field("Scheme", scheme),
        field("Capture source", source, "Exchanges you paste, an earlier unsafe agent run of this server, or none."),
        field("Mode", mode, "auto: the agent starts sub-agents for parts of the target; all share this run's limits."), field("Model", model)),
      field("Pasted exchanges (JSON list)", pasted),
      h("h3", { text: "Limits for this run (the server's; a changed value overrides it for this run only, blank keeps the server's)" }),
      h("div", { class: "grid" }, Object.entries(inputs).map(([name, input]) => field(name, input))),
      h("div", { class: "row" }, start), msg);
    return { el, setLimits };
  }

  // --- the run: status, approvals, controls ------------------------------------
  function leadsTable(tiers) {
    const entries = Object.entries(tiers || {});
    if (!entries.length) return h("p", { class: "note", text: "No leads yet." });
    const order = Object.keys(TIER);
    const rank = (s) => { const i = order.indexOf(tierKey(s)); return i < 0 ? order.length : i; };
    entries.sort((a, b) => rank(a[0]) - rank(b[0]));
    return h("div", {}, h("table", {}, h("tbody", {}, entries.map(([state, n]) =>
      h("tr", {}, h("td", {}, tierBadge(state)), h("td", { text: String(n) }))))),
      h("p", { class: "note", text: "Confirmed counts only CONFIRMED leads; UNSAFE-REPRODUCED sits below it and is not a confirmation." }));
  }
  function budgetsTable(b) {
    if (!b || typeof b !== "object") return "—";
    return h("table", {}, h("tbody", {}, Object.entries(b).map(([k, v]) =>
      h("tr", {}, h("th", { text: k }), h("td", { text: Array.isArray(v) ? v[0] + " / " + v[1] : String(v) })))));
  }
  function statusCard(r) {
    const pause = r.pause || null;
    return h("div", { class: "card" }, h("h2", {}, "Run " + r.run_id + " ", statusBadge(r.status), " ", badge("unsafe", "unsafe")),
      kv([["Target", r.target], ["Mode", r.mode], ["Model", r.model], ["Phase", r.phase ?? "—"],
        ["Agent run ids", (r.agent_run_ids || []).join(", ") || "—"], ["Budgets (used / limit)", budgetsTable(r.budgets)],
        ["Pause cause", pause ? pause.cause + (pause.detail ? ": " + pause.detail : "") : "—"],
        r.pause_file ? ["Pause state file", r.pause_file] : null,
        (r.limit_changes || []).length ? ["Server limit changes while running (this run keeps its own)", UL.changesTable(r.limit_changes)] : null,
        ["Pending approvals", r.pending_approvals ?? 0], ["Stop reason", r.stop_reason ?? "—"],
        r.error ? ["Error", r.error] : null, ["Started", fmtTime(r.started_at)], ["Finished", fmtTime(r.finished_at)]]),
      agentsTable(r.agents), supervisorTable(r.supervisor), h("h3", { text: "Leads by tier" }), leadsTable(r.leads_by_tier));
  }
  // Mode auto: the sub-agents, their task and what they reported (their own words, not findings).
  function agentsTable(agents) {
    if (!(agents || []).length) return null;
    return h("div", {}, h("h3", { text: "Sub-agents (" + agents.length + ")" }), h("table", {},
      h("thead", {}, h("tr", {}, ["Agent", "Started by", "Status", "Task", "Report"].map((t) => h("th", { text: t })))),
      h("tbody", {}, agents.map((a) => h("tr", {},
        [a.agent, a.started_by, a.status, a.task, a.report].map((v) => h("td", { text: String(v ?? "") })))))));
  }
  // The supervisor's reviews of agents the harness measured as stuck, and what each agent did next.
  function supervisorTable(s) {
    if (!s || !Array.isArray(s.reviews)) return null;
    const advice = (v) => [v.why, v.error].concat((v.suggestions || []).map((x, i) =>
      (i + 1) + ". " + x.approach + " Probe: " + x.probe + " What would tell: " + x.tells)).filter(Boolean).join("\n");
    const next = (n) => !n ? "—" : n.ended !== undefined ? "none: " + n.ended
      : n.tool + " " + n.args + (n.refused ? " → " + n.refused : "");
    return h("div", {}, h("h3", { text: "Supervisor reviews (" + s.reviews.length + " of at most " + s.max_reviews + ")" }),
      h("p", { class: "note", text: "Model " + s.model + "; " + s.turns + " turns and " + s.tokens
        + " tokens of this run's budgets. Advice only: it proves nothing and changes no rule or budget." }),
      s.reviews.length ? h("table", {},
        h("thead", {}, h("tr", {}, ["Agent", "At turn", "Reason", "Answer", "Advice", "Next step"].map((t) => h("th", { text: t })))),
        h("tbody", {}, s.reviews.map((v) => h("tr", {},
          [v.agent, v.turn, v.reason, v.decision, advice(v), next(v.next_step)].map((x) => h("td", { text: String(x ?? "") })))))) : null);
  }
  // A lead proof's replay asks once before it sends writes (agent PROOF_AGENT, with the lead,
  // the first write's method and URL, and how many writing sends it may make); every other
  // request is the agent's own tool call.
  const PROOF_AGENT = "harness:proof";
  const isProof = (p) => p.agent === PROOF_AGENT;
  const PROOF_KEYS = new Set(["lead_id", "method", "url", "sends"]);
  // `detail` is the server's own text of everything a yes lets out (methods, addresses with
  // query, headers, bodies or the whole command; credentials masked, and named). The fields it
  // repeats are not shown twice.
  const IN_DETAIL = new Set(["detail", "requests", "requests_total", "headers", "body", "body_length", "body_omitted",
    "command", "masked", "sent_as", "identity", "method", "url"]);
  const rest = (p) => fields(p).filter(([k]) => !(p.detail && IN_DETAIL.has(k)));
  const cutShort = (p) => (p.requests || []).some((r) => r.body_omitted) || p.requests_total > (p.requests || []).length;
  function detailView(p) {
    if (!p.detail) return null;
    const text = h("pre", { class: "report", text: p.detail }), note = h("div");
    const whole = cutShort(p) ? h("button", { class: "btn", type: "button", text: "Show it whole", onclick: async () => {
      try { text.textContent = (await api("GET", path(U.runId, "approvals", p.request_id))).detail; whole.remove(); }
      catch (e) { note.replaceChildren(h("div", { class: "alert bad", text: refusal(e) })); }
    } }) : null;
    return h("div", {}, h("p", { class: "note", text: "What Approve lets out:" }), text, whole, note);
  }
  function requestView(p) {
    if (!isProof(p)) return h("div", {}, h("div", { class: "row" }, badge("Agent tool call", "")), kv(rest(p)), detailView(p));
    return h("div", {}, h("div", { class: "row" }, badge("Harness proof replay", "unsafe")),
      kv([["Lead", p.lead_id], ["Method", p.method], ["URL", p.url], ["Writing sends (at most)", p.sends],
        ...rest(p).filter(([k]) => !PROOF_KEYS.has(k))]), detailView(p),
      h("p", { class: "note", text: "The harness replays this lead to prove it; approving lets the replay send these "
        + "writes to the target. Denied or unanswered, nothing is replayed and the lead stays a lead." }));
  }
  // Each pending request in full (every field the server sends), with its own Approve and Deny.
  function approvalsCard(pending) {
    const items = pending.map((p) => {
      const out = h("div");
      const answer = async (approved) => {
        const question = isProof(p) ? "Approve this harness proof replay (up to " + p.sends + " writing sends)?" : "Approve this request?";
        if (approved && !(await ask(question, requestView(p)))) return;
        try {
          const r = await api("POST", path(U.runId, "approvals", p.request_id), { approved });
          // Outside the approvals list, which is redrawn without this request.
          if (U.box) U.box.answered.replaceChildren(h("div", { class: "note", text: (approved ? "Approved" : "Denied") + " request "
            + r.request_id + " as " + r.actor }));
          await refresh();
        } catch (e) { out.replaceChildren(h("div", { class: "alert bad", text: refusal(e) })); }
      };
      return h("div", { class: "role" }, requestView(p),
        h("div", { class: "row" },
          h("button", { class: "btn primary", type: "button", text: "Approve", onclick: () => answer(true) }),
          h("button", { class: "btn danger", type: "button", text: "Deny", onclick: () => answer(false) })), out);
    });
    return h("div", { class: "card" }, h("h2", { text: "Pending approvals (" + pending.length + ")" }),
      pending.length ? items : h("p", { class: "note", text: "Nothing waits on you." }),
      h("p", { class: "note", text: "Each request is answered on its own; an unanswered request times out as refused." }));
  }
  function controlsCard() {
    const note = h("textarea", { placeholder: "A note for the agent's next turn (prompt text only)", maxlength: 2000 });
    const agent = h("input", { type: "text", placeholder: "all agents", spellcheck: "false" });
    const msg = h("div");
    const call = async (label, route, body) => {
      msg.replaceChildren();
      try {
        const r = await api("POST", path(U.runId, route), body);
        msg.replaceChildren(h("div", { class: "note", text: label + ": done" }));
        if (r && r.run_id && r.status) U.run = r;
        await refresh();
        return true;
      } catch (e) { msg.replaceChildren(h("div", { class: "alert bad", text: refusal(e) })); return false; }
    };
    const steer = h("button", { class: "btn", type: "button", text: "Send note", onclick: async () => {
      const text = note.value.trim();
      if (!text) return;
      const body = { note: text };
      if (agent.value.trim()) body.agent = agent.value.trim();
      if (await call("Note queued", "steer", body)) note.value = "";
    } });
    const pause = h("button", { class: "btn", type: "button", text: "Pause", onclick: () => call("Pause requested", "pause") });
    const resume = h("button", { class: "btn", type: "button", text: "Resume", onclick: () => call("Resumed", "resume") });
    const cancel = h("button", { class: "btn danger", type: "button", text: "Cancel run", onclick: async () => {
      if (await ask("Cancel unsafe agent run " + U.runId + "? It cannot be resumed afterwards.")) await call("Cancel", "cancel");
    } });
    const sync = (st) => {
      steer.disabled = pause.disabled = st !== "running";
      resume.disabled = st !== "paused";
      cancel.disabled = !(st === "running" || st === "paused");
    };
    const el = h("div", { class: "card" }, h("h2", { text: "Steer and control" }),
      field("Steer note", note), field("For agent (optional)", agent),
      h("div", { class: "row" }, steer, pause, resume, cancel), msg);
    return { el, sync };
  }

  // Re-read the run and its approvals; redraw the status, and the approvals only when they changed.
  async function refresh() {
    const box = U.box;
    if (!U.runId || !box) return;
    try {
      const [run, ap] = await Promise.all([api("GET", path(U.runId)), api("GET", path(U.runId, "approvals"))]);
      U.run = run; U.pending = ap.pending || []; U.error = "";
    } catch (e) {
      U.error = refusal(e);
      box.status.replaceChildren(h("div", { class: "alert bad", text: U.error }));
      box.controls.sync("");
      return;
    }
    box.status.replaceChildren(statusCard(U.run));
    const key = JSON.stringify(U.pending);
    if (key !== U.pendingKey) { U.pendingKey = key; box.approvals.replaceChildren(approvalsCard(U.pending)); }
    box.controls.sync(U.run.status);
  }
  UI.refreshUnsafe = refresh;

  // The bash and browser tools (overview unsafe_agent.shell_tools): on, or the first condition
  // a run would find unmet. Read-only: they are turned on in config.local.yaml only.
  function shellCard(st) {
    if (!st || typeof st !== "object") return null;
    return h("div", { class: "card" }, h("h2", {}, "Sandbox bash and browser tools ", badge(st.on ? "on" : "off", st.on ? "unsafe" : "")),
      st.on ? h("p", { class: "note", text: "A run against " + st.target + " gets the bash and browser tools; a write in bash asks you first." })
        : h("div", { class: "alert bad", text: "Off: " + (st.reason || "unknown") }),
      h("p", { class: "note", text: "Checked for " + st.target + " now; each run checks again at its start and before every command. "
        + "This page cannot turn them on." }));
  }

  function runPicker(runs) {
    if (!runs.length) return null;
    const sel = h("select", {}, h("option", { value: "", text: "Choose a run" }),
      runs.map((r) => h("option", { value: r.run_id, text: r.run_id + " · " + r.status + " · " + fmtTime(r.started_at), selected: r.run_id === U.runId })));
    sel.addEventListener("change", async () => { U.runId = sel.value; U.pendingKey = ""; await RENDER.unsafe(); });
    return h("div", { class: "card" }, h("h2", { text: "Unsafe agent runs of this server" }), field("Show run", sel));
  }

  RENDER.unsafe = async () => {
    const view = $("view-unsafe");
    if (!S.token) { view.replaceChildren(h("p", { class: "note", text: "Set the bearer token on the Connection tab." })); return; }
    let ov;
    try { ov = await overview(true); } catch (e) { view.replaceChildren(h("p", { class: "alert bad", text: refusal(e) })); return; }
    const st = ov.unsafe_mode || {};
    const agent = ov.unsafe_agent || {};
    if (st.available !== true) { U.box = null; view.replaceChildren(refusedCard(st)); return; }
    const runs = agent.runs || [];
    if (!U.runId && runs.length && LIVE.has(runs[0].status)) U.runId = runs[0].run_id;
    let liveBox = null;
    U.pendingKey = "";
    if (U.runId) {
      const controls = controlsCard();
      U.box = { status: h("div"), approvals: h("div"), answered: h("div"), controls };
      liveBox = [U.box.status, U.box.approvals, U.box.answered, controls.el];
    } else U.box = null;
    const limits = await UL.load();
    const form = startCard(st, agent, limits);
    view.replaceChildren(...kids(shellCard(agent.shell_tools), runPicker(runs), liveBox, UL.card(limits, form.setLimits), form.el));
    await refresh();
  };
})();
