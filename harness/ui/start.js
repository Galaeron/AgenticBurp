// AgenticVibe harness web UI: the New run form. Every server value is set as text.
"use strict";
(() => {
  const UI = window.HarnessUI;
  const { S, RENDER, h, $, kids, fmtTime, badge, setStatus, field, isRunning, api, act, show, overview, unsafeToggle, refusal } = UI;

  // --- base URL ---
  // A URL from a scope entry (host, host:port, IPv6 bare or in brackets) or from what the
  // operator typed without a scheme: http for a port other than 443, else https.
  function toUrl(text) {
    const t = String(text || "").trim();
    if (!t || t.includes("://")) return t;
    const host = (t.match(/:/g) || []).length > 1 && !t.startsWith("[") ? "[" + t + "]" : t;
    const port = /^(?:\[[^\]]*\]|[^:/?#]*):(\d+)/.exec(host);
    const url = (port && port[1] !== "443" ? "http://" : "https://") + host;
    return /[/?#]/.test(host) ? url : url + "/";
  }
  // The normalised URL, keeping a default port that was typed: a scope entry with that port
  // matches only a URL that spells it out. Throws when `text` is not a URL.
  function baseUrlOf(text) {
    const url = new URL(text);
    const typed = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*:(\d+)(?=[/?#]|$)/i.exec(text);
    const href = typed && !url.port ? url.href.replace("//" + url.host, "//" + url.host + ":" + typed[1]) : url.href;
    return { href, host: url.hostname.toLowerCase(), origin: url.origin };
  }
  const originOf = (text) => { try { return baseUrlOf(toUrl(text)).origin; } catch (e) { return ""; } };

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
    const baseUrl = h("input", { type: "text", value: toUrl(hosts[0]), spellcheck: "false" });
    hostSel.addEventListener("change", () => { baseUrl.value = toUrl(hostSel.value); refreshResume(); });
    baseUrl.addEventListener("change", () => { baseUrl.value = toUrl(baseUrl.value); refreshResume(); });
    const num = (name, extra) => h("input", { type: "number", value: d[name] ?? "", min: (bounds[name] || [])[0], max: (bounds[name] || [])[1], step: 1, ...(extra || {}) });
    const maxNodes = num("max_nodes"), stepBudget = num("step_budget"), chainRounds = num("max_chain_rounds"),
      maxProbes = num("discovery_max_probes"), maxEndpoints = h("input", { type: "number", min: 0, max: 100000, placeholder: "config default" });
    const activeDiscovery = h("input", { type: "checkbox" });
    const protectedPaths = h("textarea", { placeholder: "/admin/*\n/api/users/{id}" });
    const owners = h("textarea", { placeholder: '[{"path": "/api/orders/{id}", "owner": "alice"}]' });
    const useSaved = h("input", { type: "checkbox" });
    const seeds = h("textarea", { placeholder: "[]" });
    const recorded = UI.recordedSession(() => (baseUrl.value = toUrl(baseUrl.value)), originOf);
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
      const terminal = S.runs.filter((j) => originOf(j.base_url) === originOf(baseUrl.value) && !isRunning(j.status));
      resumeSel.replaceChildren(h("option", { value: "", text: "New run (no resume)" }),
        terminal.map((j) => h("option", { value: j.job_id, text: j.job_id + " · " + j.status + " · " + fmtTime(j.started_at) })));
    };
    refreshResume();
    const unsafe = unsafeToggle(ov.unsafe_mode);
    const result = h("div");
    const parseJson = (el, label, fallback) => {
      const t = el.value.trim();
      if (!t) return fallback;
      try { return JSON.parse(t); } catch (e) { throw new Error(label + " is not valid JSON: " + e.message); }
    };
    const submit = async () => {
      result.replaceChildren();
      const refuse = (why) => { setStatus(why, true); result.replaceChildren(h("div", { class: "alert bad", text: why })); };
      let url;
      baseUrl.value = toUrl(baseUrl.value);
      try { url = baseUrlOf(baseUrl.value); } catch (e) { refuse("Base URL '" + baseUrl.value + "' is not a URL: write scheme://host[:port]/, an IPv6 address in brackets"); return; }
      const host = url.host;   // whether it is in scope is the server's decision: its refusal says why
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
        recorded.addTo(body);
      } catch (e) { setStatus(e.message, true); return; }
      if (maxEndpoints.value !== "") body.discovery_max_endpoints = Number(maxEndpoints.value);
      if (resumeSel.value) body.resume_job_id = resumeSel.value;
      const path = profile ? "/ui/api/engagement/" + encodeURIComponent(host) + "/investigate"
        : "/engagement/" + encodeURIComponent(host) + "/investigate";
      if (profile) body.operating_profile = profile;
      if (unsafe.isOn()) body.unsafe_mode = true;
      try {
        const job = await act("Starting " + (body.unsafe_mode ? "an UNSAFE MODE run" : "run") + " on " + host, () => api("POST", path, body));
        recorded.done();
        S.runId = job.job_id; S.runTab = "summary";
        show("runs");
      } catch (e) { result.replaceChildren(h("div", { class: "alert bad", text: refusal(e) })); }
    };
    view.replaceChildren(
      h("div", { class: "card" }, h("h2", { text: "New run" }),
        hosts.length ? null : h("div", { class: "alert bad", text: "No server.allowed_hosts configured: every run is refused. Set the scope in harness/config.local.yaml and restart the server." }),
        (ov.scope_problems || []).map((p) => h("div", { class: "alert", text: "Scope entry " + p })),
        ov.active_enabled ? null : h("div", { class: "alert", text: "Active mode is off (validators.active_enabled). A run sends live traffic, so the server refuses it (403) until the master switch is turned on in Settings." }),
        h("div", { class: "grid" }, field("In-scope host", hostSel, "server.allowed_hosts"), field("Base URL", baseUrl, "scheme://host[:port]/ of an in-scope entry; an entry with a port needs that port here."))),
      h("div", { class: "card" }, h("h3", { text: "Operating profile" }), field("Profile", profileSel), profileInfo),
      h("div", { class: "card" }, h("h3", { text: "Unsafe mode" }), unsafe.el),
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
        recorded.el,
        field("Seed exchanges (JSON list of captured exchanges)", seeds)),
      h("div", { class: "card" }, h("button", { class: "btn primary", type: "button", text: "Start run", onclick: submit }), result));
  };
})();
