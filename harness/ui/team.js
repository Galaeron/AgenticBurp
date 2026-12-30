// AgenticVibe harness web UI: the Team tab (team.enabled): the issues of a host with who judged,
// commented and was given them, and for the owner the audit log. Every server value is set as text.
"use strict";
(() => {
  const UI = window.HarnessUI;
  const { S, RENDER, h, $, badge, setStatus, field, api, fetchRaw, fmtTime, overview } = UI;
  const T = { host: "", issue: "", detail: null, note: "" };
  const shown = (v) => String(v || "").replaceAll("_", " ");

  async function load() {
    const ov = await overview();
    const runs = await api("GET", "/automation/runs");
    const hosts = [...new Set(runs.runs.map((r) => r.host).filter(Boolean))];
    if (!T.host && hosts.length) T.host = hosts[0];
    const issues = T.host ? (await api("GET", "/team/issues/" + encodeURIComponent(T.host))).issues : [];
    const owner = (ov.team || {}).role === "owner";
    return { team: ov.team || {}, hosts, issues, audit: owner ? await api("GET", "/team/audit?limit=200") : null };
  }

  async function open(id) {
    T.issue = id;
    T.detail = await api("GET", "/team/issues/" + encodeURIComponent(T.host) + "/" + encodeURIComponent(id));
  }

  // One change on the version that is on the screen; somebody else's newer one is shown instead of overwritten.
  async function change(body) {
    T.note = "";
    try {
      await api("POST", "/team/issues/" + encodeURIComponent(T.host) + "/" + encodeURIComponent(T.issue),
        { expected_version: T.detail.work.version, ...body });
      setStatus("Saved");
    } catch (e) {
      if (e.status === 409) T.note = "Not saved: somebody changed this issue in the meantime. What is there now is shown below; look at it and try again.";
      else { setStatus("Not saved: " + e.message, true); return; }
    }
    await open(T.issue);
    await RENDER.team();
  }

  function detail(team) {
    const d = T.detail;
    if (!d) return null;
    const work = d.work;
    const verdict = h("select", { id: "team-verdict" }, d.verdicts.map((v) => h("option", { value: v, text: shown(v), selected: v === work.verdict })));
    const people = h("select", { id: "team-people" }, h("option", { value: "", text: "nobody" }),
      d.people.map((p) => h("option", { value: p.account, text: p.name, selected: p.account === (work.assignee || {}).account })));
    const text = h("textarea", { id: "team-text", rows: 3, maxlength: 2000 });
    const button = (label, make) => h("button", { class: "btn", type: "button", text: label, onclick: () => change(make()) });
    const history = work.history.map((c) => h("tr", {}, h("td", { text: fmtTime(c.at) }), h("td", { text: c.name, title: "account " + (c.account || "operator") }),
      h("td", { text: c.action }), h("td", { text: c.value })));
    return h("div", { class: "card", id: "team-issue" }, h("h3", { text: d.title }),
      T.note ? h("p", { class: "alert bad", id: "team-conflict", text: T.note }) : null,
      team.role === "reader" ? null : h("div", {}, field("Judgement", verdict), field("Comment, or why", text),
        h("div", { class: "row" }, button("Judge", () => ({ action: "judge", verdict: verdict.value, text: text.value })),
          button("Comment", () => ({ action: "comment", text: text.value }))),
        field("Given to", people), h("div", { class: "row" }, button("Give", () => ({ action: "assign", assignee: people.value })))),
      h("table", {}, h("tbody", {}, history.length ? history : h("tr", {}, h("td", { text: "Nobody changed this issue yet." })))));
  }

  function auditCard(audit) {
    if (!audit) return null;
    const save = async () => {
      const text = await fetchRaw("/team/audit/export");
      const link = h("a", { href: URL.createObjectURL(new Blob([text], { type: "text/plain" })), download: "team-audit.log" });
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    };
    return h("div", { class: "card", id: "team-audit" }, h("h3", { text: "Audit log" }),
      h("div", { class: "row" }, badge(audit.chain_ok ? "chain holds" : "chain broken", audit.chain_ok ? "ok" : "bad"),
        h("span", { class: "note", text: audit.total + " entries" }), h("button", { class: "btn", type: "button", text: "Export", onclick: save })),
      h("table", {}, h("thead", {}, h("tr", {}, ["When (UTC)", "Who", "Role", "Action", "About", "Outcome"].map((t) => h("th", { text: t })))),
        h("tbody", {}, audit.entries.map((e) => h("tr", {}, h("td", { text: e.at }), h("td", { text: e.name }), h("td", { text: e.role }),
          h("td", { text: e.action }), h("td", { text: Object.entries(e.object || {}).map(([k, v]) => k + " " + v).join(", ") }),
          h("td", {}, badge(e.outcome + (e.status ? " " + e.status : ""), e.outcome === "done" ? "ok" : e.outcome === "refused" ? "warn" : "muted")))))));
  }

  RENDER.team = async () => {
    const view = $("view-team");
    let data;
    try { data = await load(); } catch (e) { view.replaceChildren(h("p", { class: "alert bad", text: e.message })); return; }
    const host = h("select", { id: "team-host", onchange: async () => { T.host = host.value; T.issue = ""; T.detail = null; await RENDER.team(); } },
      data.hosts.map((x) => h("option", { value: x, text: x, selected: x === T.host })));
    const rows = data.issues.map((i) => h("tr", {},
      h("td", {}, h("button", { class: "btn", type: "button", text: "Open", onclick: async () => { T.note = ""; await open(i.issue_id); await RENDER.team(); } })),
      h("td", { text: i.severity }), h("td", { text: i.title }), h("td", { text: shown(i.evidence_state) }),
      h("td", { text: shown(i.work.verdict) || "open" }), h("td", { text: (i.work.assignee || {}).name || "nobody" })));
    view.replaceChildren(h("div", { class: "card" }, h("h2", { text: "Team" }),
      h("p", { class: "note", text: "You are " + data.team.name + " (" + data.team.role + "). A judgement is a person's word beside the proof; it changes no finding." }),
      field("Host", host), h("table", { id: "team-issues" }, h("tbody", {}, rows.length ? rows : h("tr", {}, h("td", { text: "No issue on this host." }))))),
      ...[detail(data.team), auditCard(data.audit)].filter(Boolean));
  };
})();
