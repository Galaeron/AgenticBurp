// AgenticVibe harness web UI: the Tools tab (every API route). Every server value is set as text.
"use strict";
(() => {
  const UI = window.HarnessUI;
  const { S, RENDER, h, $, json, pre, badge, setStatus, ask, field, api, act, overview, unsafeToggle, refusal } = UI;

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
        if (name === "unsafe_mode") {
          // The same gated toggle as the New run form: enabled only when the switch is
          // on and the acknowledgement valid, and sent true only after its confirm.
          const toggle = unsafeToggle((S.overview || {}).unsafe_mode);
          el = { get checked() { return toggle.isOn(); } }; kind = "bool";
          fields.push(toggle.el);
        } else if (s.type === "boolean") {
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
      } catch (e) { out.replaceChildren(h("div", { class: "alert bad", text: refusal(e) })); }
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
      await overview(true);   // the unsafe-mode status the unsafe_mode fields are gated on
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
})();
