// AgenticVibe harness web UI: the unsafe agent's limits, read and changed on the server's
// /settings route (GET /settings .unsafe_agent; POST /settings {"unsafe_agent": {"limits": ...}}).
// Any value above 0 is taken, whole numbers for counts; there is no upper bound. The server
// checks again and its refusal is shown as it sent it. Without the server's block no number
// is shown. Every server value is set as text.
"use strict";
(() => {
  const UI = window.HarnessUI;
  const { h, kv, field, api, setStatus, fmtTime, ask } = UI;
  const NAMES = ["max_turns", "max_tokens", "max_sends", "wall_clock_seconds", "recon_steps"];
  const WHOLE = new Set(["max_turns", "max_tokens", "max_sends", "recon_steps"]);
  const LABEL = { max_turns: "Turns", max_tokens: "Tokens", max_sends: "Sends",
    wall_clock_seconds: "Wall clock (seconds)", recon_steps: "Recon steps" };
  const failure = (e) => (e && e.status ? "Refused (" + e.status + "): " + e.detail : (e && e.message) || String(e));
  const json = (o) => JSON.stringify(o || {});

  // The server's limits block, or {error} when it is offline, refuses, or sends none.
  async function load() {
    let st;
    try { st = await api("GET", "/settings"); } catch (e) { return { error: failure(e) }; }
    const b = st && st.unsafe_agent;
    if (!b || !b.limits || NAMES.some((n) => typeof b.limits[n] !== "number")) {
      return { error: "the server sent no unsafe agent limits" };
    }
    return { block: b };
  }

  // One field's value: null when blank, else a number above 0 (whole for counts).
  function valueOf(name, raw) {
    const text = String(raw ?? "").trim();
    if (!text) return null;
    const v = Number(text);
    if (!Number.isFinite(v) || v <= 0) throw new Error("limit " + name + " must be a number above 0");
    if (WHOLE.has(name) && !Number.isInteger(v)) throw new Error("limit " + name + " must be a whole number");
    return v;
  }
  // The fields' values that differ from `base` (blank fields are left out).
  function changedOf(inputs, base) {
    const out = {};
    for (const [name, input] of Object.entries(inputs)) {
      const v = valueOf(name, input.value);
      if (v !== null && v !== (base || {})[name]) out[name] = v;
    }
    return out;
  }
  // Number inputs, one per limit, holding `values` (blank without them).
  function inputsFor(values) {
    const inputs = {};
    for (const n of NAMES) {
      inputs[n] = h("input", { type: "number", min: 0, step: WHOLE.has(n) ? 1 : "any",
        placeholder: values ? "" : "server's value" });
      inputs[n].value = values && values[n] !== undefined ? String(values[n]) : "";
    }
    return inputs;
  }

  function changesTable(changes) {
    if (!changes || !changes.length) return h("p", { class: "note", text: "No changes since the server started." });
    return h("table", {}, h("thead", {}, h("tr", {}, ["When", "Source", "Changed to", "Was"].map((t) => h("th", { text: t })))),
      h("tbody", {}, changes.slice().reverse().map((c) => h("tr", {},
        h("td", { text: fmtTime(c.at) }), h("td", { text: String(c.source ?? "") }),
        h("td", { text: json(c.limits) }), h("td", { text: json(c.previous) })))));
  }

  // The "Server limits" card. `state` is load()'s result; after a change it reloads itself
  // and hands the new block to `onChange` (the start form refills its fields from it).
  function card(state, onChange) {
    const box = h("div", { class: "card" });
    const draw = (st) => {
      const reload = h("button", { class: "btn", type: "button", text: "Reload limits", onclick: async () => {
        const next = await load(); draw(next); if (onChange) onChange(next);
      } });
      if (st.error) {
        box.replaceChildren(h("h2", { text: "Server limits" }),
          h("div", { class: "alert bad", text: "Server limits unavailable: " + st.error + "; no values shown." }),
          h("div", { class: "row" }, reload));
        return;
      }
      const b = st.block;
      const configured = b.configured || {};
      const inputs = inputsFor(b.limits);
      const msg = h("div");
      const apply = h("button", { class: "btn primary", type: "button", text: "Apply server limits", onclick: async () => {
        msg.replaceChildren();
        let limits;
        try { limits = changedOf(inputs, b.limits); } catch (e) { msg.replaceChildren(h("div", { class: "alert bad", text: e.message })); return; }
        if (!Object.keys(limits).length) { msg.replaceChildren(h("div", { class: "note", text: "Nothing changed" })); return; }
        // Asks first, listing each change (old -> new); declined, nothing is sent.
        const ok = await ask("Change the server's unsafe agent limits? The next run starts with them.",
          kv(Object.entries(limits).map(([n, v]) => [LABEL[n] + " (" + n + ")", String(b.limits[n]) + " -> " + String(v)])));
        if (!ok) { msg.replaceChildren(h("div", { class: "note", text: "Not applied" })); return; }
        try { await api("POST", "/settings", { unsafe_agent: { limits } }); } catch (e) {
          msg.replaceChildren(h("div", { class: "alert bad", text: failure(e) })); return;
        }
        setStatus("Unsafe agent limits changed: " + json(limits));
        const next = await load(); draw(next); if (onChange) onChange(next);
      } });
      box.replaceChildren(h("h2", { text: "Server limits (the next run starts with these)" }),
        kv(NAMES.map((n) => [LABEL[n], String(b.limits[n]) + (configured[n] !== undefined && configured[n] !== b.limits[n]
          ? " (config: " + configured[n] + ")" : "")])),
        h("p", { class: "note", text: "Any value above 0, no upper bound; counts are whole numbers. A change applies to the "
          + "next run, is logged, and is noted on a live run, which keeps its own limits." }),
        h("div", { class: "grid" }, NAMES.map((n) => field(LABEL[n] + " (" + n + ")", inputs[n]))),
        h("div", { class: "row" }, apply, reload), msg,
        h("h3", { text: "Change log" }), changesTable(b.changes));
    };
    draw(state);
    return box;
  }

  UI.unsafeLimits = { NAMES, LABEL, load, valueOf, changedOf, inputsFor, changesTable, card };
})();
