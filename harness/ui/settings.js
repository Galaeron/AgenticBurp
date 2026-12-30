// AgenticVibe harness web UI: the Settings tab. Every server value is set as text.
"use strict";
(() => {
  const UI = window.HarnessUI;
  const { S, RENDER, h, $, pre, kv, setStatus, ask, field, api, act, overview } = UI;

  // --- settings ------------------------------------------------------------
  function section(title, note, ...kids) {
    return h("div", { class: "card" }, h("h3", { text: title }), note ? h("p", { class: "note", text: note }) : null, ...kids);
  }
  function jsonLoader(label, path) {
    const out = h("div");
    return h("div", {}, h("button", { class: "btn", type: "button", text: label, onclick: async () => out.replaceChildren(pre(await act(label, () => api("GET", path)))) }), out);
  }

  // The state of each channel: a failed alert is seen here, never in a run.
  function alertLines(a) {
    if (!a.enabled) return [h("p", { class: "note", text: "Off." })];
    const line = (c) => c.name + ": " + c.sent + " sent, " + c.failed + " failed" + (c.last_error ? "; last error: " + c.last_error : "");
    return [...(a.problems || []).map((p) => h("p", { class: "alert bad", text: p })),
      ...(a.channels || []).map((c) => h("p", { class: c.failed ? "alert bad" : "note", text: line(c) })),
      h("p", { class: "note", text: a.held_back + " held back by the limit of " + a.max_per_hour + " an hour, " + a.lost + " lost." })];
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
              ...(ov.scope_problems || []).map(p => ["Scope problem", p]),
              ["Master switch", ov.active_enabled ? "on" : "off"], ["Server operating profile", (ov.operating_profiles || {}).server_profile],
              ["Concurrent runs", ov.max_running_jobs], ["Run request ceiling", ov.max_requests ?? "none"],
              ["Finished runs kept", (ov.job_retention_seconds / 86400).toFixed(0) + " days, newest " + ov.max_retained_jobs]]),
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
          section("Alerts", "Slack, Discord or mail when a run ends or proves something new. Set up in config.local.yaml (alerts); test with python -m harness.alerts.",
            ...alertLines(ov.alerts || {})),
          section("Effort budget", "Cumulative spend against config.yaml's effort_budget.", pre(effort),
            h("button", { class: "btn danger", type: "button", text: "Confirm overspend", onclick: async () => {
              if (await ask("Allow work to continue past the effort budget?")) { await act("Confirming overspend", () => api("POST", "/effort/confirm-overspend")); reload(); }
            } })),
          section("Diagnostics", null, jsonLoader("Health details", "/health/details"), jsonLoader("Telemetry", "/telemetry"),
            jsonLoader("Run provenance", "/run-provenance"), jsonLoader("Validator settings (raw)", "/settings")))));
  };
})();
