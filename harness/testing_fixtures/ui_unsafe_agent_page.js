// Drives the web UI's Unsafe agent page (harness/ui/app.js, unsafe_limits.js, unsafe_agent.js) under node,
// with a minimal DOM (no HTML parser: text can only ever be text) and a fake server behind
// fetch. Usage: node ui_unsafe_agent_page.js <ui_dir> <scenario>; prints one JSON report.
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const [uiDir, scenario] = process.argv.slice(2);
const HOSTILE = "<img src=x onerror=alert(1)>";
const created = [];

// --- a minimal DOM --------------------------------------------------------------
class Node {
  constructor() { this.childNodes = []; this.parentNode = null; }
  append(...xs) { for (const x of xs) { const n = x instanceof Node ? x : new Text(String(x)); n.remove(); n.parentNode = this; this.childNodes.push(n); } }
  replaceChildren(...xs) { for (const c of this.childNodes) c.parentNode = null; this.childNodes = []; this.append(...xs); }
  remove() { const p = this.parentNode; if (p) { p.childNodes = p.childNodes.filter((c) => c !== this); this.parentNode = null; } }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(""); }
  set textContent(v) { this.replaceChildren(String(v)); }
}
class Text extends Node {
  constructor(data) { super(); this.data = data; }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v); }
}
class Element extends Node {
  constructor(tag) {
    super(); this.tagName = tag.toUpperCase(); this.attrs = {}; this.className = ""; this.listeners = {};
    this.style = {}; this.value = ""; this.checked = false; this.disabled = false; this.hidden = false; this.dataset = {};
    this.classList = { toggle: () => {} };
  }
  setAttribute(k, v) { this.attrs[k] = String(v); if (k === "selected" && this.parentNode) this.parentNode.value = this.value; }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); }
  focus() {}
  fire(type) { return Promise.all((this.listeners[type] || []).map((fn) => fn({ target: this, key: "" }))); }
  append(...xs) {
    super.append(...xs);
    // A select's value is its first option's, as in a browser.
    if (this.tagName === "SELECT" && !this.value) { const o = this.childNodes.find((c) => c.tagName === "OPTION"); if (o) this.value = o.value; }
  }
}
const all = (root) => { const out = []; const walk = (n) => { for (const c of n.childNodes) { if (c instanceof Element) { out.push(c); walk(c); } } }; walk(root); return out; };
const body = new Element("body");
const views = { "view-unsafe": new Element("section"), status: new Element("div"), "unsafe-banner": new Element("div") };
for (const v of Object.values(views)) body.append(v);
global.Node = Node;
global.window = global;
global.sessionStorage = { getItem: () => "synthetic-ui-token", setItem() {}, removeItem() {} };
global.setInterval = () => 0; global.clearInterval = () => {};
global.document = {
  body, hidden: false,
  createElement: (tag) => { created.push(tag.toLowerCase()); return new Element(tag); },
  getElementById: (id) => views[id] || all(body).find((e) => e.attrs.id === id) || null,
  querySelectorAll: () => [], addEventListener() {},
};

// --- the fake server ------------------------------------------------------------
const requests = [];
const srv = {
  available: scenario !== "refused" && scenario !== "ack-invalid", startRefusal: "", run: null, pending: [],
};
// GET /settings' unsafe agent block: effective limits (sends changed at run time), configured, changes.
const configured = { max_turns: 40, max_tokens: 400000, max_sends: 500, wall_clock_seconds: 1800, recon_steps: 12 };
const limitsBlock = { limits: { ...configured, max_sends: 60 }, configured: { ...configured },
  changes: [{ at: 1, source: "settings " + HOSTILE, limits: { max_sends: 60 }, previous: { max_sends: 500 } }] };
function settingsRoute(method, data) {
  if (scenario === "offline") throw new TypeError("Failed to fetch");
  if (scenario === "no-block") return [200, { throttle: {} }];
  if (method === "GET") return [200, { throttle: {}, unsafe_agent: limitsBlock }];
  const want = data.unsafe_agent.limits;
  if (want.max_turns === 7) return [422, { detail: [{ loc: ["body", "unsafe_agent", "limits", "max_turns"], msg: "refused " + HOSTILE }] }];
  const previous = {};
  for (const k of Object.keys(want)) previous[k] = limitsBlock.limits[k];
  Object.assign(limitsBlock.limits, want);
  limitsBlock.changes.push({ at: 2, source: "settings", limits: want, previous });
  return [200, { unsafe_agent: limitsBlock }];
}
function overviewBody() {
  if (scenario === "refused") return { unsafe_mode: { enabled: false, available: false, reason: "off: set it in config.local.yaml " + HOSTILE }, unsafe_agent: { runs: [] } };
  if (scenario === "ack-invalid") return { unsafe_mode: { enabled: true, available: false, acknowledgement_valid: false,
    reason: "refused: unsafe mode acknowledgement is not valid now " + HOSTILE, problems: ["acknowledgement has expired " + HOSTILE],
    acknowledgement: { target: "captured.example", operator: "Op " + HOSTILE, start: "2026-01-01", end: "2026-01-02" } }, unsafe_agent: { runs: [] } };
  return { unsafe_mode: { enabled: true, available: true, acknowledgement_valid: true, reason: "", problems: [],
    acknowledgement: { target: "captured.example", operator: "Op " + HOSTILE, start: "2026-12-01", end: "2026-12-31" } },
  unsafe_agent: { modes: ["single", "wave", "parallel", "auto"], runs: srv.run ? [{ run_id: srv.run.run_id, status: srv.run.status, started_at: 1 }] : [], shell_tools: shellTools() } };
}
// The overview's shell-tools status: off with the gate's reason in the flow, on for limits, absent otherwise.
const PROOF_REASON = "refused: no live egress proof is recorded on this machine " + HOSTILE
  + ". The owner runs `python tools/egress_proxy_live_proof.py --build` on this machine before these tools can run";
function shellTools() {
  if (scenario === "flow") return { on: false, setting: true, target: "http://captured.example/", reason: PROOF_REASON };
  if (scenario === "limits") return { on: true, setting: true, target: "http://captured.example/", reason: "" };
  return null;
}
function view() { return { ...srv.run, pending_approvals: srv.pending.length }; }
function route(method, url, data) {
  if (method === "GET" && url === "/ui/api/overview") return [200, overviewBody()];
  if (url === "/settings") return settingsRoute(method, data);
  if (method === "POST" && url === "/unsafe-agent/runs") {
    if (srv.startRefusal) return [403, { detail: srv.startRefusal }];
    srv.run = { run_id: "run" + HOSTILE.length, status: "running", target: data.target_url + HOSTILE, mode: data.mode, model: "local-model",
      phase: "recon " + HOSTILE, budgets: { turns: [3, 40], sends: [1, 60], wrap_up: false }, pause: null,
      leads_by_tier: { lead: 2, "unsafe-reproduced": 1, confirmed: 1, [HOSTILE]: 1 }, agent_run_ids: ["a1"],
      agents: [{ agent: "one", started_by: "agent", status: "running", task: "test /item " + HOSTILE, report: "" }], stop_reason: null, error: "",
      supervisor: { model: "review-model", max_reviews: 3, turns: 2, tokens: 70, reviews: [
        { review: 1, agent: "one", turn: 9, reason: "6 steps in a row brought nothing new", decision: "change", why: "same path", error: "",
          suggestions: [{ approach: "leave /item", probe: "crawl /admin " + HOSTILE, tells: "a page" }], next_step: { tool: "crawl", args: "{}", refused: "" } },
        { review: 2, agent: "agent", turn: 20, reason: "again", decision: "failed", why: "", error: "the call failed", suggestions: [], next_step: null }] },
      limit_changes: [{ at: 3, source: "settings", limits: { max_sends: 900 }, previous: { max_sends: 60 } }] };
    srv.pending = [{ request_id: 7, agent: "agent-1", tool: "http_send", summary: "http_send POST /api/" + HOSTILE },
      { request_id: 8, agent: "agent-2", tool: "http_send", summary: "http_send DELETE /api/x",
        detail: "DELETE https://captured.example/api/x?all=1\n  body: cut " + HOSTILE, body: "cut", requests: [{ body_omitted: 9 }], requests_total: 1 },
      { request_id: 9, agent: "harness:proof", tool: "http_send", summary: "lead L-3 proof POST /api/basket " + HOSTILE,
        lead_id: "L-3 " + HOSTILE, method: "POST", url: "https://captured.example/api/basket", sends: 6 }];
    return [200, view()];
  }
  const m = url.match(/^\/unsafe-agent\/runs\/([^/]+)(?:\/(.*))?$/);
  if (!m || !srv.run || decodeURIComponent(m[1]) !== srv.run.run_id) return [404, { detail: "unknown unsafe agent run" }];
  const sub = m[2] || "";
  if (method === "GET" && !sub) return [200, view()];
  if (method === "GET" && sub === "approvals") return [200, { run_id: srv.run.run_id, pending: srv.pending }];
  if (method === "GET" && sub === "approvals/8") return [200, { request_id: 8, detail: "the whole body " + HOSTILE }];
  const ap = sub.match(/^approvals\/(\d+)$/);
  if (method === "POST" && ap) {
    srv.pending = srv.pending.filter((p) => p.request_id !== Number(ap[1]));
    return [200, { request_id: Number(ap[1]), approved: data.approved, actor: "api:operator-token:0123456789ab (Op)" }];
  }
  if (method === "POST" && sub === "steer") return [200, { run_id: srv.run.run_id, pending_notes: 1 }];
  if (method === "POST" && sub === "pause") { srv.run.status = "paused"; srv.run.pause = { cause: "operator_paused", detail: HOSTILE }; return [200, view()]; }
  if (method === "POST" && sub === "resume") {
    if (srv.run.status !== "paused") return [409, { detail: "the run is " + srv.run.status + ", not paused" }];
    srv.run.status = "running"; srv.run.pause = null; return [200, view()];
  }
  if (method === "POST" && sub === "cancel") { srv.run.status = "cancelled"; return [200, view()]; }
  return [405, { detail: "no such route" }];
}
global.fetch = async (url, init) => {
  const data = init.body === undefined ? undefined : JSON.parse(init.body);
  requests.push({ method: init.method, path: url, headers: init.headers, body: data === undefined ? null : data });
  const [status, out] = route(init.method, url, data);   // a throw here is fetch failing (offline)
  return { ok: status < 400, status, text: async () => JSON.stringify(out) };
};

// --- driving the page -------------------------------------------------------------
for (const name of ["app.js", "unsafe_limits.js", "unsafe_agent.js"]) vm.runInThisContext(fs.readFileSync(path.join(uiDir, name), "utf8"), { filename: name });
const UI = global.HarnessUI;
const page = views["view-unsafe"];
const tick = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
const buttons = (root) => all(root || body).filter((e) => e.tagName === "BUTTON");
const button = (text) => buttons().find((b) => b.textContent === text);
const labelled = (text) => { const l = all(page).find((e) => e.tagName === "LABEL" && e.childNodes[0] && e.childNodes[0].textContent === text); return l && all(l).find((e) => ["INPUT", "SELECT", "TEXTAREA"].includes(e.tagName)); };
const modal = () => all(body).find((e) => e.className === "modal-backdrop");
async function click(text) { const b = button(text); if (!b) throw new Error("no button " + text); if (b.disabled) throw new Error("disabled " + text); b.fire("click"); await tick(); }
async function answerModal(yes) { const m = modal(); if (!m) throw new Error("no modal"); const shown = m.textContent; buttons(m).find((b) => b.textContent === (yes ? "Confirm" : "Cancel")).fire("click"); await tick(); return shown; }
const report = { scenario, steps: {} };
const values = (texts) => Object.fromEntries(texts.map((t) => [t, labelled(t) ? labelled(t).value : null]));
const RUN_FIELDS = ["max_turns", "max_tokens", "max_sends", "wall_clock_seconds", "recon_steps"];
const SERVER_FIELDS = ["Turns (max_turns)", "Sends (max_sends)"];
const snap = (name) => { report.steps[name] = { text: page.textContent, buttons: buttons(page).map((b) => [b.textContent, b.disabled]), requests: requests.length }; };

(async () => {
  UI.S.tab = "unsafe";
  await UI.RENDER.unsafe(); await tick();
  snap("render");
  report.inputs = all(page).filter((e) => ["INPUT", "SELECT", "TEXTAREA"].includes(e.tagName)).length;
  if (scenario === "flow") {
    const target = labelled("Target (the acknowledged target, read-only)");
    report.target = { value: target.value, readonly: "readonly" in target.attrs };
    report.limitMax = labelled("max_turns").attrs.max ?? null;
    report.runFields = values(RUN_FIELDS);
    labelled("max_turns").value = "0";
    labelled("Pasted exchanges (JSON list)").value = JSON.stringify([{ method: "GET", url: "https://captured.example/a" }]);
    await click("Start unsafe agent run");
    snap("not-positive");
    labelled("max_turns").value = "5000";
    srv.startRefusal = "refused: target host 'x' is not the acknowledged target " + HOSTILE;
    await click("Start unsafe agent run"); report.startModal = await answerModal(true);
    snap("start-refused");
    srv.startRefusal = "";
    await click("Start unsafe agent run"); await answerModal(true);
    snap("started");
    await click("Show it whole"); snap("whole");
    const approve = buttons(page).filter((b) => b.textContent === "Approve");
    report.approveButtons = approve.length;
    approve[0].fire("click"); await tick(); report.approveModal = await answerModal(true);
    snap("approved");
    buttons(page).find((b) => b.textContent === "Deny").fire("click"); await tick();
    report.denyOpenedModal = !!modal();
    snap("denied");
    const proofApprove = () => buttons(page).find((b) => b.textContent === "Approve");
    proofApprove().fire("click"); await tick(); report.proofDeclineModal = await answerModal(false);
    report.requestsAfterProofDecline = requests.filter((r) => r.method === "POST").length;
    proofApprove().fire("click"); await tick(); report.proofModal = await answerModal(true);
    snap("proof-approved");
    labelled("Steer note").value = "focus on /api/orders";
    await click("Send note");
    await click("Pause"); snap("paused");
    await click("Resume"); snap("resumed");
    await click("Cancel run"); report.cancelModal = await answerModal(false);
    report.requestsAfterDecline = requests.length;
    await click("Cancel run"); await answerModal(true);
    snap("cancelled");
  }
  if (scenario === "crawl") {
    const source = labelled("Capture source");
    report.sources = all(source).filter((o) => o.tagName === "OPTION").map((o) => o.textContent);
    await click("Start unsafe agent run"); snap("no-paste");     // control: pasted exchanges need a paste
    source.value = "crawl"; labelled("Mode").value = "auto";
    await click("Start unsafe agent run"); await answerModal(true); snap("started");
  }
  if (scenario === "limits") {
    report.serverFields = values(SERVER_FIELDS);
    labelled("Sends (max_sends)").value = "2.5";
    await click("Apply server limits"); snap("fraction");
    labelled("Sends (max_sends)").value = "60";
    await click("Apply server limits"); snap("unchanged");
    labelled("Turns (max_turns)").value = "9";
    await click("Apply server limits"); report.declineModal = await answerModal(false); snap("declined");
    labelled("Turns (max_turns)").value = "7";
    await click("Apply server limits"); await answerModal(true); snap("server-422");
    labelled("Turns (max_turns)").value = "40";
    labelled("Sends (max_sends)").value = "1000000000000";
    await click("Apply server limits"); report.applyModal = await answerModal(true); snap("applied");
    report.runFieldsAfter = values(RUN_FIELDS);
    report.serverFieldsAfter = values(SERVER_FIELDS);
    labelled("Pasted exchanges (JSON list)").value = JSON.stringify([{ method: "GET", url: "https://captured.example/a" }]);
    await click("Start unsafe agent run"); await answerModal(true);
    snap("started");
  }
  if (scenario === "offline" || scenario === "no-block") {
    report.runFields = values(RUN_FIELDS);
    report.serverFields = values(SERVER_FIELDS);
    labelled("Pasted exchanges (JSON list)").value = JSON.stringify([{ method: "GET", url: "https://captured.example/a" }]);
    await click("Start unsafe agent run"); await answerModal(true);
    snap("started");
  }
  report.requests = requests;
  report.created = [...new Set(created)];
  process.stdout.write(JSON.stringify(report));
})().catch((e) => { process.stdout.write(JSON.stringify({ error: String(e && e.stack || e), requests })); process.exitCode = 1; });
