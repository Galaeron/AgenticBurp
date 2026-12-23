"""Click exploration (crawl_spa(clicks_per_view=...), visit(clicks=...)): click one
control as a user would, hold every write it fires, and report what it revealed.
Split from browser_driver.py, like the router and the upload helpers.
Import these names from harness.browser_driver.
"""
from __future__ import annotations

from harness.browser_driver_policy import _quietly, is_cancelled


# What a view shows, for "what did the click reveal": its visible text length and
# the dialogs and overlays open (a native <dialog open>, ARIA dialogs, CDK/Material
# overlay panes), plus a DOM size so a change with no new text still counts.
_CLICK_STATE_JS = """() => ({
  text: document.body ? (document.body.innerText || '').length : 0,
  nodes: document.getElementsByTagName('*').length,
  dialogs: document.querySelectorAll(
    'dialog[open], [role=dialog], [role=alertdialog], [aria-modal=true], .cdk-overlay-pane, .modal.show'
  ).length
})"""


# visit(clicks=...): at most this many recipe clicks in one load.
_MAX_RECIPE_CLICKS = 4


async def _click_control(page, router, desc: dict, *, wait_ms: int, timeout_ms: int) -> dict:
    """Click the one element `desc["selector"]` names, as a user would, and report
    what it changed. The element is described again and refused (never clicked)
    when the selector no longer names exactly one element, or when it now reads
    as destructive or state-changing (click_candidates.click_refusal). From the
    click until `end_click`, every write the page issues is held, never sent
    (router.click_hold). Returns {"clicked", "reason", "revealed", "dialog",
    "changed"}."""
    from harness.click_candidates import CLICK_CANDIDATES_JS, click_refusal
    selector = str(desc.get("selector") or "")
    if not selector:
        return {"clicked": False, "reason": "no selector"}
    locator = page.locator(selector)
    count = await locator.count()
    if count != 1:
        return {"clicked": False, "reason": f"the selector names {count} elements now"}
    # The element the selector names now, described and checked again.
    current = [d for d in (await page.evaluate(CLICK_CANDIDATES_JS, selector) or [])
               if isinstance(d, dict)]
    if not current:
        return {"clicked": False, "reason": "no longer a click candidate"}
    refusal = click_refusal(current[0])
    if refusal:
        return {"clicked": False, "reason": f"refused: {refusal}"}
    before = await page.evaluate(_CLICK_STATE_JS)
    if router.click_hold is None:
        router.click_hold = {"held": [], "blocked": []}
    popups: list = []

    def on_page(opened) -> None:
        popups.append(opened)
    context = page.context
    context.on("page", on_page)
    try:
        try:
            await locator.click(timeout=min(timeout_ms, 3000), no_wait_after=True)
        except Exception:  # boundary: covered by a banner or toast; the element itself is activated instead
            # Covered by a banner or toast: activate the element itself.
            await locator.evaluate("e => e.click()")
        await page.wait_for_timeout(wait_ms)
    finally:
        _quiet_off(context, "page", on_page)
        for popup in popups:      # a window the click opened is not followed
            await _quietly(popup.close())
    try:
        after = await page.evaluate(_CLICK_STATE_JS)
    except Exception:  # boundary: the click navigated away mid-read, itself a change
        return {"clicked": True, "reason": "", "revealed": 0, "dialog": False, "changed": True}
    revealed = max(0, int(after.get("text", 0)) - int(before.get("text", 0)))
    dialog = int(after.get("dialogs", 0)) > int(before.get("dialogs", 0))
    changed = bool(revealed or dialog or popups or after != before)
    return {"clicked": True, "reason": "opened a window (closed)" if popups else "",
            "revealed": revealed, "dialog": dialog, "changed": changed}


async def _run_recipe_clicks(page, router, obs, clicks, *, wait_ms: int, timeout_ms: int,
                             cancel) -> None:
    """visit(clicks=...): click each recipe selector in order (at most
    _MAX_RECIPE_CLICKS), as `_click_control` does it, stopping at the first one
    not clicked; obs.clicks gets one line per click and obs.held_writes the
    writes they fired (held, never sent). Empty `clicks` clicks nothing."""
    for selector in list(clicks or ())[:_MAX_RECIPE_CLICKS]:
        if is_cancelled(cancel):
            break
        try:
            done = await _click_control(page, router, {"selector": str(selector)},
                                            wait_ms=wait_ms, timeout_ms=timeout_ms)
        except Exception as e:  # boundary: recorded as a click that did not happen
            done = {"clicked": False, "reason": type(e).__name__}
        obs.clicks.append(f"{selector}: clicked" if done.get("clicked") else
                          f"{selector}: not clicked ({done.get('reason')})")
        if not done.get("clicked"):
            break
    if clicks:
        obs.held_writes = list(_end_click(router).get("held") or [])


def _quiet_off(emitter, event: str, handler) -> None:
    try:
        emitter.remove_listener(event, handler)
    except Exception:  # boundary: the listener or its page is already gone
        pass


def _end_click(router) -> dict:
    hold, router.click_hold = router.click_hold, None
    return hold or {"held": [], "blocked": []}
