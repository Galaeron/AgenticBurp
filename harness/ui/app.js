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
    findOpen: "", evOpen: null, handoffs: {}, report: null, result: null, stale: null, answeredAt: 0,
  };

  // --- helpers -------------------------------------------------------------
  // One listener per event that calls the element's current handler: a refresh that keeps
  // the element (refresh.js) gives it the handler of the new drawing.
  function listen(el, type, fn) {
    if (!el._on) el._on = {};
    if (!(type in el._on)) el.addEventListener(type, (e) => { if (el._on[type]) return el._on[type](e); });
    el._on[type] = fn;
  }
  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "text") el.textContent = String(v);
      else if (k === "style") el.style.cssText = v;  // CSSOM: allowed under the page's CSP
      else if (k.startsWith("on")) listen(el, k.slice(2), v);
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
    const kind = { running: "", cancelling: "warn", done: "ok", incomplete: "warn", error: "bad", interrupted: "bad",
      cancelled: "muted", unfinished: "warn" }[st];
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
  // `extra`, when given, is a node shown under the question (built with h, so text only).
  function ask(message, extra) {
    return new Promise((resolve) => {
      const done = (answer) => { box.remove(); resolve(answer); };
      const yes = h("button", { class: "btn primary", type: "button", text: "Confirm", onclick: () => done(true) });
      const box = h("div", { class: "modal-backdrop", role: "dialog", "aria-modal": "true" },
        h("div", { class: "modal" }, h("p", { text: message }), extra || null,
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
  // Every request to the harness: `stale` tells the page's banner (refresh.js) when the
  // harness stopped answering and when it last did. `timeoutMs` gives up on a silent server.
  async function send(path, init, timeoutMs) {
    if (timeoutMs) init.signal = AbortSignal.timeout(timeoutMs);
    let res, text;
    try {
      res = await fetch(path, init);
      text = await res.text();
    } catch (e) {
      const why = e && e.name === "TimeoutError" ? "no answer within " + Math.round(timeoutMs / 1000) + " s" : "connection lost";
      if (UI.noAnswer) UI.noAnswer(why);
      throw e;
    }
    if (UI.answered) UI.answered(res.status, path);
    return { res, text };
  }
  async function api(method, path, body, timeoutMs) {
    const headers = { Accept: "application/json" };
    if (S.token) headers.Authorization = "Bearer " + S.token;
    const init = { method, headers, credentials: "omit", cache: "no-store" };
    if (body !== undefined) { headers["Content-Type"] = "application/json"; init.body = JSON.stringify(body); }
    const { res, text } = await send(path, init, timeoutMs);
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
    const { res, text } = await send(path, { headers, credentials: "omit", cache: "no-store" });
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
      if (S.busy || document.hidden || S.pointerDown || (!S.token && !S.stale)) return;
      S.busy = true;
      try {
        if (S.tab === "runs") await UI.refreshRuns(false);
        else if (S.tab === "agents") await UI.refreshAgents(false);
        else if (S.tab === "unsafe") await UI.refreshUnsafe();
        else if (S.stale) await api("GET", "/health", undefined, UI.POLL_TIMEOUT_MS);
      } catch (e) { if (!S.stale) setStatus("Refresh failed: " + e.message, true); } finally { S.busy = false; }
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
            await overview(true).catch(() => {});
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
    const role = (S.overview.team || {}).role;   // an account below owner: not the tabs it has nothing in
    const without = role === "reader" ? ["settings", "unsafe", "start"] : role === "tester" ? ["settings", "unsafe"] : role ? [] : ["team"];
    for (const b of document.querySelectorAll("#tabs .tab")) b.hidden = without.includes(b.dataset.tab);
    return S.overview;
  }

  // --- unsafe mode (read-only: only config.local.yaml turns it on) ------------
  // The run manager's mark on a run that ran in unsafe mode; safe runs show none.
  const unsafeBadge = (row) => (row && row.unsafe_mode === true ? badge("unsafe", "unsafe") : null);
  // The acknowledgement config.local.yaml holds, shown, never edited.
  function ackTable(ack) {
    const a = ack || {};
    return kv([["Target", a.target], ["Operator", a.operator], ["Start", a.start], ["End", a.end]]);
  }
  // The red page banner: shown while any listed run ran in unsafe mode, hidden otherwise.
  function unsafeBanner(rows) {
    const el = $("unsafe-banner");
    if (!el) return;
    const n = (rows || []).filter((r) => r && r.unsafe_mode === true).length;
    el.hidden = !n;
    el.textContent = n ? "UNSAFE MODE: " + n + " listed run(s) ran in unsafe mode (marked 'unsafe')." : "";
  }
  // The "Unsafe mode" toggle of a run-start form, from the overview's unsafe_mode status.
  // Enabled only when the switch is on and the acknowledgement is valid now; otherwise
  // disabled with the server's reason. Turning it on shows the acknowledgement and asks
  // once; isOn() is true only after that confirm. Nothing here changes the switch.
  function unsafeToggle(status) {
    const st = status || {};
    const available = st.available === true;
    const box = h("input", { type: "checkbox", disabled: !available });
    const detail = h("div");
    let confirmed = false;
    const why = available ? null : h("div", { class: "note" },
      h("div", { text: "Unavailable: " + (st.reason || "unsafe mode status unknown") }),
      (st.problems || []).map((p) => h("div", { text: "· " + p })));
    box.addEventListener("change", async () => {
      confirmed = false;
      detail.replaceChildren();
      if (!box.checked) return;
      const ok = await ask("Start this run in UNSAFE MODE under this acknowledgement (from config.local.yaml)?",
        ackTable(st.acknowledgement));
      if (!ok) { box.checked = false; return; }
      confirmed = true;
      detail.replaceChildren(h("div", { class: "alert unsafe", text: "UNSAFE MODE armed: the request carries unsafe_mode: true; "
        + "the run is marked unsafe in its manifest, the run manager and its reports." }), ackTable(st.acknowledgement));
    });
    const el = h("div", {}, h("label", { class: "inline" }, box, "Unsafe mode"), why,
      h("p", { class: "note", text: "Read-only here: unsafe mode is turned on, and its acknowledgement (target, dates, operator) "
        + "set, only in config.local.yaml. The run start checks it again." }), detail);
    return { el, isOn: () => box.checked && confirmed };
  }
  // --- proof tiers and proof basis (as the server gives them, never re-derived) ---
  // Each tier a finding's lifecycle_state or a lead's state names, in report order: its
  // badge label and colour. UNSAFE-REPRODUCED sits below CONFIRMED in the unsafe red and is
  // never counted as confirmed. A tier with no entry is shown verbatim, muted.
  const TIER = { CONFIRMED: { label: "CONFIRMED", kind: "ok" },
    "UNSAFE-REPRODUCED": { label: "UNSAFE-REPRODUCED (below confirmed)", kind: "unsafe" },
    SUSPECTED: { label: "SUSPECTED", kind: "warn" }, LEAD: { label: "LEAD", kind: "muted" } };
  const tierKey = (state) => String(state ?? "").trim().toUpperCase().replace(/_/g, "-");
  const tierOf = (state) => (Object.hasOwn(TIER, tierKey(state)) ? TIER[tierKey(state)] : null);
  function tierBadge(state, suffix) {
    const t = tierOf(state);
    return badge((t ? t.label : String(state)) + (suffix || ""), t ? t.kind : "muted");
  }
  // "3 of 20 payloads returned rows" when trials > 0; null when nothing was measured.
  function measuredImpact(hits, trials, unit) {
    if (!Number.isInteger(trials) || trials <= 0 || !Number.isInteger(hits) || hits < 0) return null;
    const u = String(unit || "").trim();
    return hits + " of " + trials + (u ? " " + u : "");
  }
  const PROVEN_BY = { live: "live: executed against the target", lab: "lab: executed against a lab target",
    static: "static: nothing executed by the harness" };
  // A proof's basis: validator and verdict, proven_by, the measured impact the proof
  // recorded, and the counterevidence and confidence rationale when it has them.
  function proofBasis(p) {
    if (!p || !Object.keys(p).length) return h("p", { class: "note", text: "No stored proof is bound to this record." });
    const measured = measuredImpact(p.impact_hits, p.impact_trials, p.impact_unit);
    const counter = Array.isArray(p.counterevidence) ? p.counterevidence : [];
    return kv([["Proof", p.validator || p.verdict ? (p.validator || "validator not recorded") + " · "
      + (p.verdict || "verdict not recorded") : "no harness proof recorded"],
      ["Proven by", p.proven_by ? PROVEN_BY[p.proven_by] || String(p.proven_by) : "not recorded"],
      measured ? ["Measured impact", measured] : null,
      counter.length ? ["Counterevidence", h("ul", {}, counter.map((c) => h("li", { text: String(c) })))] : null,
      p.confidence_rationale ? ["Confidence rationale", p.confidence_rationale] : null]);
  }

  // A refused request's message: a 403 names the server's reason.
  const refusal = (e) => (e && e.status === 403 ? "Refused (403): " + e.detail : (e && e.message) || String(e));

  const UI = window.HarnessUI = { S, RENDER, h, listen, $, kids, fmtTime, fmtClock, fmtDur, json, pre, badge, statusBadge, kv,
    setStatus, ask, field, isRunning, ApiError, api, fetchRaw, act, show, schedule, overview,
    unsafeBadge, ackTable, unsafeBanner, unsafeToggle, refusal, TIER, tierKey, tierBadge, measuredImpact, proofBasis };
})();
