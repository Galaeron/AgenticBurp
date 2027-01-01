// AgenticVibe harness web UI: boot. Every server value is set as text.
"use strict";
(() => {
  const UI = window.HarnessUI;
  const { S, show } = UI;

  // --- boot ----------------------------------------------------------------
  document.addEventListener("DOMContentLoaded", () => {
    for (const b of document.querySelectorAll("#tabs .tab")) b.addEventListener("click", () => show(b.dataset.tab));
    // No refresh redraws the page while a button is being pressed.
    document.addEventListener("pointerdown", () => { S.pointerDown = true; }, true);
    for (const t of ["pointerup", "pointercancel"]) document.addEventListener(t, () => { S.pointerDown = false; }, true);
    show(S.token ? "runs" : "connection");
    UI.schedule();
    if (S.token) UI.overview().catch(() => {});   // an account's role decides which tabs it has
  });
})();
