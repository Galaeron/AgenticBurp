// AgenticVibe harness web UI: refreshes that keep the page as the operator left it, and the
// lost-connection banner. Every server value is set as text.
"use strict";
(() => {
  const UI = window.HarnessUI;
  const { S, h, $, badge, statusBadge, isRunning } = UI;

  // --- redraw in place -------------------------------------------------------
  // update(box, ...nodes) makes box's content equal to `nodes` by changing only what differs:
  // an element that is still there stays the same element, so what the operator opened,
  // scrolled, focused, selected or typed stays. Rows that can move carry a data-key.
  const keyOf = (n) => (n.nodeType === 1 && n.dataset ? n.dataset.key || "" : "");
  const alike = (a, b) => a.nodeType === b.nodeType && a.nodeName === b.nodeName && keyOf(a) === keyOf(b) && a.id === b.id;

  function patch(from, to) {
    if (from.nodeType !== 1) { if (from.data !== to.data) from.data = to.data; return; }
    for (const { name } of [...from.attributes]) {
      if (name !== "style" && name !== "open" && !to.hasAttribute(name)) from.removeAttribute(name);
    }
    for (const { name, value } of [...to.attributes]) {
      if (name !== "style" && name !== "open" && from.getAttribute(name) !== value) from.setAttribute(name, value);
    }
    if (from.style.cssText !== to.style.cssText) from.style.cssText = to.style.cssText;
    const on = to._on || {};
    for (const type of Object.keys(from._on || {})) if (!on[type]) from._on[type] = null;
    for (const [type, fn] of Object.entries(on)) UI.listen(from, type, fn);
    children(from, [...to.childNodes]);
    if ("disabled" in to && from.disabled !== to.disabled) from.disabled = to.disabled;
    if (from.matches("input, select, textarea") && from !== document.activeElement) {
      if (from.type === "checkbox") from.checked = to.checked;
      else if (from.value !== to.value) from.value = to.value;
    }
  }
  function children(box, wanted) {
    const keys = new Set(wanted.map(keyOf).filter(Boolean));
    const held = new Map([...box.childNodes].filter((n) => keyOf(n)).map((n) => [keyOf(n), n]));
    let at = box.firstChild;
    const gone = (n) => keyOf(n) && !keys.has(keyOf(n));
    for (const want of wanted) {
      while (at && gone(at)) { const next = at.nextSibling; at.remove(); at = next; }
      const have = keyOf(want) ? held.get(keyOf(want)) : at;
      held.delete(keyOf(want));   // a key used twice: each element is taken once
      if (have && alike(have, want)) {
        if (have === at) at = at.nextSibling; else box.insertBefore(have, at);
        patch(have, want);
      } else box.insertBefore(want, at);
    }
    while (at) { const next = at.nextSibling; at.remove(); at = next; }
  }
  const update = (box, ...nodes) => children(box, UI.kids(nodes).map((n) => (n instanceof Node ? n : document.createTextNode(String(n)))));

  // --- the connection --------------------------------------------------------
  // S.stale: null while the harness answers this page; else { why } and what the page shows
  // dates from S.answeredAt.
  const at = () => (S.answeredAt ? new Date(S.answeredAt).toLocaleTimeString() : "never");
  function drawBanner() {
    const el = $("conn-banner");
    if (!el) return;
    el.hidden = !S.stale;
    el.textContent = !S.stale ? "" : S.stale.refused
      ? "The harness answers but refuses this page's token: it was probably restarted and has a new one. Set it on the "
        + "Connection tab. Last data: " + at() + "; what is shown is from then."
      : "No connection to the harness (" + S.stale.why + "). Last answer: " + at() + "; what is shown is from then. Trying again.";
  }
  function setStale(stale) {
    const was = S.stale;
    S.stale = stale;
    drawBanner();
    if (!was !== !stale && UI.redrawRuns) UI.redrawRuns();
    return !!was && !stale;
  }
  function noAnswer(why) { setStale({ why }); }
  function answered(status, path) {
    // A refused token after good answers: the server is there, the data on the page is old.
    if (status === 401) { if (S.answeredAt) setStale({ refused: true }); return; }
    if (path === "/health" && S.stale && S.stale.refused) return;
    S.answeredAt = Date.now();
    if (setStale(null)) UI.setStatus("The harness answers again");
  }

  // --- a run's state ----------------------------------------------------------
  // A live state is only as fresh as the last answer.
  function runBadge(run) {
    if (S.stale && isRunning(run.status)) return badge("was " + run.status + " at " + at(), "warn");
    // `done` is a good result only when the model review is known to have taken place.
    if (run.status === "done" && run.model_review && run.model_review.status === "limited") return badge("done", "warn");
    if (run.status === "done" && !(run.model_review && run.model_review.status === "complete")) return badge("done", "muted");
    return statusBadge(run.status);
  }
  // What the run says about its model review, in one line.
  function reviewLine(run) {
    const r = run.model_review;
    if (!r) return isRunning(run.status) ? "in progress" : "not recorded for this run: no findings does not mean it was reviewed";
    const x = r.exchanges || {};
    if (r.status === "complete") return "complete: " + x.total + " exchange(s) reviewed";
    return ({ failed: "did not take place: ", limited: "stopped at a limit: " }[r.status] || "incomplete: ") + r.reason + (r.cause ? ". First error: " + r.cause : "");
  }
  function reviewAlert(run) {
    const r = run.model_review;
    if (!r || r.status === "complete") return null;
    return h("div", { class: "alert" + (r.status === "failed" ? " bad" : ""), text: "Model review " + reviewLine(run)
      + ". An absent finding is not a clean result here." });
  }

  Object.assign(UI, { update, noAnswer, answered, runBadge, reviewLine, reviewAlert, POLL_TIMEOUT_MS: 15000 });
})();
