// AgenticVibe harness web UI: "From a recorded session" on the New run form.
// A recording is untrusted: everything read from it is set as text. The credentials it holds
// go from the server into the run's request through `kept` below and are never put on the page.
"use strict";
(() => {
  const UI = window.HarnessUI;
  const { h, kids, badge, api, act, field, refusal } = UI;
  const PATH = "/ui/api/session-import";
  let kept = null;   // { origin, body: {roles, seed_exchanges}, names } of the recording the next run starts from

  const counts = (o) => Object.entries(o || {}).map(([name, n]) => name + " (" + n + ")").join(", ");
  function rows(head, data) {
    return h("table", {}, h("thead", {}, h("tr", {}, head.map((t) => h("th", { text: t })))),
      h("tbody", {}, data.map((cells) => h("tr", {}, cells.map((c) => h("td", {}, c instanceof Node ? c : String(c)))))));
  }

  // `target()`: the form's base URL as typed, normalised by the form.
  UI.recordedSession = (target, originOf) => {
    const files = h("input", { type: "file", multiple: true, id: "import-files" });
    const environment = h("input", { type: "file", id: "import-environment" });
    const check = h("input", { type: "checkbox" });
    const out = h("div", { id: "import-preview" });
    const inUse = h("div", { id: "import-in-use" });

    const drawInUse = () => inUse.replaceChildren(...kids(kept ? h("div", { class: "alert" },
      h("p", { text: "This run starts from the recording: " + kept.body.seed_exchanges.length + " requests on " + kept.origin
        + ", as " + (kept.names.join(", ") || "nobody") + ". Its credentials are not shown here." }),
      h("button", { class: "btn", type: "button", text: "Do not use the recording", onclick: () => { kept = null; drawInUse(); } })) : null));

    const request = async (extra) => {
      if (!files.files.length) throw new Error("choose a recording first");
      const body = { target: target(), files: await Promise.all([...files.files].map((f) => f.text())), ...extra };
      if (environment.files.length) body.environment = await environment.files[0].text();
      return api("POST", PATH, body);
    };
    const failed = (e) => out.replaceChildren(h("div", { class: "alert bad", text: refusal(e) }));

    const draw = (p) => {
      const choices = {};
      const identities = p.identities.map((one) => {
        const name = h("input", { type: "text", value: one.name || one.id, maxlength: 64, disabled: !one.kept });
        const role = h("input", { type: "text", value: "user", maxlength: 64, disabled: !one.kept });
        const use = h("input", { type: "checkbox", checked: one.kept, disabled: !one.kept });
        choices[one.id] = () => ({ name: name.value.trim(), role: role.value.trim() || "user", drop: !use.checked });
        return [use, one.id, one.credentials.map((c) => c.kind + " [" + c.mark + "]").join("; "), one.requests, name, role,
          one.expired || one.session ? badge(one.expired || one.session, one.kept ? "muted" : "bad") : ""];
      });
      const anonymous = h("input", { type: "checkbox", checked: true });
      const use = async () => {
        const said = {};
        for (const [id, read] of Object.entries(choices)) said[id] = read();
        if (!anonymous.checked) said.anonymous = { drop: true };
        try {
          const reply = await act("Taking the recording", () => request({ identities: said, include_run: true }));
          kept = { origin: originOf(reply.run.base_url), body: { roles: reply.run.roles, seed_exchanges: reply.run.seed_exchanges },
            names: reply.run.roles.map((r) => r.name || r.role) };
          draw(reply.preview);
          drawInUse();
        } catch (e) { failed(e); }
      };
      const line = (label, text) => (text ? h("p", { class: "note", text: label + ": " + text }) : null);
      out.replaceChildren(...kids(
        h("p", { text: p.taken + " of " + p.entries + " recorded requests would be used (" + p.formats.join(", ") + ")"
          + (p.without_answer ? "; " + p.without_answer + " have no recorded answer" : "") }),
        rows(["Method", "Route", "Requests"], p.requests.map((r) => [r.method, r.route, r.requests])),
        p.left_out.length ? h("h4", { text: "Left out" }) : null,
        p.left_out.length ? rows(["Requests", "Reason"], p.left_out.map((r) => [r.requests, r.text])) : null,
        line("Hosts outside the scope", counts(p.out_of_scope_hosts)), line("Other origins", counts(p.other_origins)),
        line("Variables without a value", counts(p.missing_variables)),
        line("Routes left out by the limit", p.routes_not_taken.map((r) => r.method + " " + r.route).join(", ")),
        h("h4", { text: "Identities" }),
        p.identities.length ? rows(["Use", "Identity", "Credentials", "Requests", "Name", "Role", "Session"], identities) : null,
        p.anonymous_requests ? h("label", { class: "inline" }, anonymous, p.anonymous_requests + " requests without a login") : null,
        p.notes.map((n) => h("p", { class: "note", text: n })),
        h("button", { class: "btn primary", type: "button", id: "import-use", text: "Use in this run", onclick: use })));
    };
    const readIt = async () => {
      out.replaceChildren();
      try { draw((await act("Reading the recording", () => request({ check_sessions: check.checked }))).preview); } catch (e) { failed(e); }
    };
    drawInUse();
    return {
      el: h("div", {}, h("h4", { text: "From a recorded session" }),
        h("p", { class: "note", text: "A HAR file (browser developer tools, exported with sensitive data), a Postman collection v2 or a Burp XML "
          + "export. Reading it sends nothing to the target and the file is not stored." }),
        h("div", { class: "grid" }, field("Recordings", files), field("Postman environment (optional)", environment)),
        h("label", { class: "inline" }, check, "Ask the target once per identity whether its session still works (transport.session_probe; needs active mode)"),
        h("div", { class: "row" }, h("button", { class: "btn", type: "button", id: "import-read", text: "Read recording", onclick: readIt })),
        out, inUse),
      // Add the recording's roles and requests to a run's body; throws when it was read for another target.
      addTo: (body) => {
        if (!kept) return;
        if (kept.origin !== originOf(body.base_url)) throw new Error("The recording was read for " + kept.origin + ": read it again for this base URL, or do not use it");
        const typed = body.roles.some((r) => r.role === "anonymous" && !Object.keys(r.headers).length);
        body.roles = body.roles.concat(kept.body.roles.filter((r) => !typed || r.role !== "anonymous"));
        body.seed_exchanges = body.seed_exchanges.concat(kept.body.seed_exchanges);
      },
      done: () => { kept = null; drawInUse(); },
    };
  };
})();
