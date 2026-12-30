"""The drive loops of CoverageTracker: running the queued legs and the per-parameter cases within
the leg and time budgets, and recording each result into the matrix.

Part of harness.coverage_tracker, split by concern. Import these names from
harness.coverage_tracker, the facade, not from this module.

This module never imports the facade. The names tests patch are read at call time on their
owners: `_LEG_STATUS`, `_LEG_STATUS_UNKNOWN`, `_fair_cells`, `_time_fair_cells` on
coverage_tracker_tables, `REQUEST_LEVEL_INPUTS` on validators.injection_targets; `log` on
coverage_tracker_tables; `time` is this module's own.
"""
from __future__ import annotations

import asyncio
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from itertools import chain
from typing import Any

from harness import coverage_tracker_tables as _tables
from harness.route_templates import CLIENT_ROUTE_LEGS, CLIENT_ROUTE_LOCATIONS
from harness.coverage_model import CHECKS_BY_ID, CellStatus
from harness.coverage_model_cells import cell_status_of, status_word
from harness.coverage_tracker_tables import (
    _CASE_STATUS, _LEG_CONFIRMATIONS, _PASSIVE_LEG_CONFIRMATIONS, _attempt_facts, _check_of,
    _covered_status, _passive_first,
)
from harness.validators import injection_targets
from harness.validators.injection_targets import (
    PER_PARAMETER_FIELD_CAP, PER_PARAMETER_LOCATIONS, RUNS_AFTER, case_target,
)


@dataclass
class _ParamDrive:
    """One _drive_parameter_cases call: the leg, cell and representative case, and
    the inputs tested alone, the dispatches used and why the drive stopped."""
    run_case: Any
    ident: Any
    ep_key: str
    check: Any
    rep: Any
    method: str
    path: str
    tested: set = field(default_factory=set)
    used: int = 0
    timed_out: bool = False
    out_of_budget: bool = False


def _drive_order(items, unauthenticated, spent=None):
    """The order a drive dispatches `items` in: passive legs first. Without a
    time bound (`spent` None) the rest share the dispatch budget by count
    (`_fair_cells`); with one, they share the drive's time (`_time_fair_cells`),
    the driver adding each dispatch's seconds to `spent` as it goes."""
    if spent is None:
        return _sources_first(items, _passive_first(_tables._fair_cells(items, unauthenticated)))
    passive = [item for item in items
               if getattr(_check_of(item), "confirmation", "") in _PASSIVE_LEG_CONFIRMATIONS]
    sending = [item for item in items
               if getattr(_check_of(item), "confirmation", "") not in _PASSIVE_LEG_CONFIRMATIONS]
    return chain(_tables._fair_cells(passive, unauthenticated),
                 _sources_first(sending, _tables._time_fair_cells(sending, unauthenticated, spent)))


def _sources_first(items, order):
    """`order`, with each leg of RUNS_AFTER behind the last cell of its source on the same endpoint, whichever identity that
    cell is for: what the source saw is noted for the input. The order of all other cells stays as it is."""
    sources = set(RUNS_AFTER.values())
    left = Counter((item[1], leg) for item in items if (leg := getattr(_check_of(item), "confirmation", "")) in sources)
    held: dict[tuple[str, str], list] = {}
    for item in order:
        leg = getattr(_check_of(item), "confirmation", "")
        source = (item[1], RUNS_AFTER.get(leg, ""))
        if left[source] > 0:
            held.setdefault(source, []).append(item)
            continue
        yield item
        if (item[1], leg) in left:
            left[item[1], leg] -= 1
            if not left[item[1], leg]:
                yield from held.pop((item[1], leg), ())


# Worker pool for the drive (engagement.coverage_drive_workers; 1 = one cell at a
# time, as before). With more workers, a leg in the EXCLUSIVE lane never overlaps
# another send: its oracle reads timing, concurrency or target state (a burst, a
# rate limit, a time-based payload, a write and its read-back, a browser driver a
# leg shares). Only the legs named in _SHARED_LEG_CONFIRMATIONS may overlap, and
# then only on a read (GET, HEAD, OPTIONS): any other method is exclusive, whatever its leg.
# A leg named in neither set (a new one) is exclusive until it is classified.
_EXCLUSIVE_LEG_CONFIRMATIONS = frozenset({
    # timing / concurrency oracles
    "race_condition", "toctou", "rate_limit", "http_request_smuggling",
    # sqlmap: time-based blind techniques, and an external tool run
    "sqlmap",
    # writes, plants, flows and their read-backs (target state)
    "write_integrity", "verb_tamper", "file_upload", "csrf", "client_trust",
    "stored_xss", "sequence", "reset_token", "auth_sequence", "deserialization_oob",
    "xxe",  # an XML POST whatever the captured method
    # multi-step writes on run-owned accounts (business flows, the
    # settlement race) and a password change plus restore -- target state
    "business_flow", "password_change_session",
    # SAML ACS posts start sessions and may consume one-time assertion ids
    "saml_signature",
    # a process-wide prototype probe and its revert: never overlapped
    "prototype_pollution",
    # login lookups and registrations on one run-owned identity: never overlapped
    "identity_drift",
    # concurrent creates with their deletes, and one-time credential bursts: never overlapped
    "uniqueness_race", "one_time_credential",
    # versioned writes and their read-backs on one object: never overlapped
    "optimistic_lock",
    # one browser driver per validator; overlapping visits are not established safe
    "browser_xss", "dom_xss", "browser_messages", "client_injection", "browser_isolation",
    "browser_storage",
    # multi-step protocol flows, not established safe to overlap
    "oauth", "websocket",
    # finished flows: one browser and one login an account, one request at a time
    "oauth_flow",
    # one mailbox and one password an account: a mail is matched to the request it follows
    "reset_flow",
    # logins, registrations and objects of the run's accounts: one at a time
    "session_puzzling", "parallel_sessions", "computable_ids", "lookalike_name", "captcha_bypass", "passkey",
    # tries at one login: one at a time, with a pause
    "password_checks",
    # mails are matched to the request they follow; an export is read back after each object of the run
    "mail_header", "export_formula",
    # a value is read back after it was written, or heard in a stream that others write to as well
    "xml_value", "stream_event",
    # files of the run in one collection: one check at a time
    "upload_two_kinds",
    "upload_photo",
    "upload_active", "upload_tools",
    "upload_settings", "upload_archive", "upload_race",
    # validators.http_request_smuggling (P23): one connection at a time.
    "desync_http2", "desync_length", "request_capture",
    # answers of one mail connection: a second request on it could read the first one's
    "mail_command",
})
# Read-only legs whose oracle is a response diff, a reflected header or an
# out-of-band callback on a unique token: safe to overlap on a GET/HEAD/OPTIONS cell.
_SHARED_LEG_CONFIRMATIONS = frozenset({
    "cross_identity", "jwt_forge", "ssrf", "ssti", "command_injection", "path_traversal",
    "jndi_injection", "query_injection", "code_eval", "format_string", "padding_oracle", "weak_cipher", "pseudo_headers", "parser_disagreement",
    "argument_option", "page_directives", "remote_include",
    "reach_metadata", "reach_services", "reach_protocols", "reach_filter", "soap_action", "authz_reads", "graphql_authz",
    "inband_injection", "access_bypass", "graphql", "type_confusion", "repeated_parameters",
    "open_redirect", "csp", "cors", "nosql", "header_injection", "listing_exposure",
    "filter_bypass", "metrics_exposure", "sensitive_file", "well_known",
})
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_STOP, _WAIT, _GO = "stop", "wait", "go"


def _drive_lane(endpoint: str, check) -> str:
    """"passive" (sends nothing), "shared" (may overlap other shared cells, one in
    flight per identity) or "exclusive" (runs alone) for a drive cell."""
    confirmation = getattr(check, "confirmation", "")
    if confirmation in _PASSIVE_LEG_CONFIRMATIONS:
        return "passive"
    method = str(endpoint).partition(" ")[0].upper()
    if confirmation in _SHARED_LEG_CONFIRMATIONS and method in _READ_METHODS:
        return "shared"
    return "exclusive"


def _drive_workers(value) -> int:
    """engagement.coverage_drive_workers: a real integer of at least 1 (no bool)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"coverage drive workers must be an integer >= 1, got {value!r}")
    return value


def _leg_key(endpoint: str, check, source: bool = False) -> tuple[str, str]:
    """(endpoint, leg) of a cell, or with `source` of the cells it waits for (RUNS_AFTER)."""
    leg = getattr(check, "confirmation", "")
    return endpoint, RUNS_AFTER.get(leg, "") if source else leg


def _refill(window: deque, source, size: int, pool: dict) -> None:
    """Take cells of `source` until `window` holds `size`, or note in `pool` that there are no more."""
    while not pool["exhausted"] and len(window) < size:
        try:
            window.append(next(source))
        except StopIteration:
            pool["exhausted"] = True


async def _run_drive_pool(order, workers: int, claim, dispatch, cell_of, stats: dict) -> None:
    """Dispatch the cells of `order` with up to `workers` in flight.

    `claim(item, running)` is called synchronously, with no await between the
    decision and the claim, so a cell is claimed exactly once and the budget it
    reserves is never handed to another worker; it returns _GO, _WAIT (only while
    cells are in flight: a finishing cell may free what this one needs) or _STOP
    (the budget or deadline is spent: no worker claims again; started cells
    finish). Claims follow `order`, which is read lazily (a time-fair order reads
    the seconds each check has used): a worker takes the first cell of the next
    `workers` that may start now. A shared cell waits while another cell of its
    identity is in flight; an exclusive cell waits until nothing is in flight, and
    no cell behind it is claimed before it, so it always runs alone. A leg of
    RUNS_AFTER waits until its source has finished on the endpoint. With one
    worker this is the plain sequential loop. Cancelling the drive cancels every
    worker; a worker that raises cancels the others and the error propagates."""
    stats.update(workers=workers, max_in_flight=0, exclusive_dispatches=0)
    if workers <= 1:
        for item in order:
            if claim(item, 0) != _GO:
                return
            stats["max_in_flight"] = 1
            stats["exclusive_dispatches"] += _drive_lane(cell_of(item)[1], cell_of(item)[2]) == "exclusive"
            await dispatch(item)
        return
    source = iter(order)
    window: deque = deque()
    cond = asyncio.Condition()
    pool = {"running": 0, "exclusive": False, "stop": False, "exhausted": False}
    busy: dict[str, int] = {}
    in_flight: Counter = Counter()      # (endpoint, leg)

    def startable():
        _refill(window, source, workers, pool)
        waiting = Counter(in_flight)
        for index, item in enumerate(window):
            ident, endpoint, check = cell_of(item)
            lane = _drive_lane(endpoint, check)
            if lane == "exclusive":
                return index if pool["running"] == 0 else None   # never bypassed
            if pool["exclusive"]:
                return None
            if (lane == "passive" or not busy.get(ident)) and not waiting[_leg_key(endpoint, check, source=True)]:
                return index
            waiting[_leg_key(endpoint, check)] += 1
        return None

    async def worker():
        while True:
            async with cond:
                while True:
                    if pool["stop"]:
                        return
                    index = startable()
                    if index is None:
                        if not window and pool["exhausted"]:
                            return
                        await cond.wait()
                        continue
                    item = window[index]
                    verdict = claim(item, pool["running"])
                    if verdict == _STOP:
                        pool["stop"] = True
                        cond.notify_all()
                        return
                    if verdict == _WAIT:
                        await cond.wait()
                        continue
                    del window[index]
                    break
                ident, endpoint, check = cell_of(item)
                lane = _drive_lane(endpoint, check)
                pool["running"] += 1
                in_flight[_leg_key(endpoint, check)] += 1
                stats["max_in_flight"] = max(stats["max_in_flight"], pool["running"])
                if lane == "exclusive":
                    pool["exclusive"] = True
                    stats["exclusive_dispatches"] += 1
                elif lane == "shared":
                    busy[ident] = busy.get(ident, 0) + 1
            try:
                await dispatch(item)
            finally:
                async with cond:
                    pool["running"] -= 1
                    in_flight[_leg_key(endpoint, check)] -= 1
                    if lane == "exclusive":
                        pool["exclusive"] = False
                    elif lane == "shared":
                        busy[ident] -= 1
                    cond.notify_all()

    tasks = [asyncio.ensure_future(worker()) for _ in range(workers)]
    try:
        await asyncio.gather(*tasks)
    except BaseException:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise


class _DriveMixin:
    """Methods of CoverageTracker moved verbatim; see harness.coverage_tracker."""

    async def drive_coverage_legs(self, run_leg, *, driveable: set[str] | None = None,
                                  budget: int = 80, deadline: float | None = None, readiness=None,
                                  workers: int = 1) -> int:
        """Actively FIRE each applicable+pending leg-backed cell via the injected
        async `run_leg(identity, method, path, check) -> result` (result exposing
        .status / .summary, or None to skip), recording the REAL outcome. This is
        what turns the matrix from an after-the-fact record into I1's work-program:
        every applicable deterministic check is attempted deterministically,
        independent of whether the LLM labelled it. Returns the budgeted (sending)
        cells driven; passive judgements are counted in `passive_judged`. Bounded
        by `budget` (a passive leg spends none) so a large surface can't fan out unboundedly, and by
        `deadline` (a `time.monotonic()` value) so it ends in time. `workers` cells
        may be in flight at once (`_run_drive_pool`); 1, the default, drives one at
        a time."""
        workers = _drive_workers(workers)
        self.evaluate_readiness(readiness)
        self.driveable = set(_LEG_CONFIRMATIONS if driveable is None else driveable)
        pending = self.pending_leg_cells(driveable)
        self.queued.update((ident, ep_key, check.id) for ident, ep_key, check in pending)
        # Under a deadline each check's dispatch seconds steer the order (_drive_order).
        seconds: dict[str, float] | None = {} if deadline is not None else None
        count = {"claimed": 0, "spent": 0}

        def claim_leg(item, _running):
            ident, ep_key, check = item
            passive = check.confirmation in _PASSIVE_LEG_CONFIRMATIONS
            if not passive and count["spent"] >= budget:
                self.stopped_by = "leg budget"
                return _STOP
            if deadline is not None and time.monotonic() >= deadline:
                self.stopped_by = "time budget"
                return _STOP
            self._checkpoint_after(count["claimed"])
            count["claimed"] += 1
            count["spent"] += not passive  # Bound attempts, including failed or declined dispatches.
            self.passive_judged += passive
            self.attempted.add((ident, ep_key, check.id))
            return _GO

        async def dispatch_leg(item):
            await self._drive_leg_cell(run_leg, *item, seconds)

        await _run_drive_pool(_drive_order(pending, self._unauthenticated(), seconds), workers,
                                  claim_leg, dispatch_leg, lambda item: item, self.drive_pool)
        return count["spent"]

    async def _drive_leg_cell(self, run_leg, ident, ep_key, check, seconds) -> None:
        """Dispatch one claimed cell of `drive_coverage_legs` and record its outcome."""
        method, _, path = ep_key.partition(" ")
        started = time.monotonic()
        try:
            res = await run_leg(ident, method, path, check)
        except Exception as e:  # boundary: a leg blowing up must not sink coverage
            _tables.log.debug("drive_coverage_legs: %s on %s failed: %s", check.confirmation, ep_key, e)
            self.matrix.record(ident, ep_key, check.id, status=CellStatus.ERROR,
                               reason=f"validator dispatch failed: {type(e).__name__}",
                               validator=check.confirmation, executed=False)
            return
        finally:
            if seconds is not None:
                seconds[check.id] = seconds.get(check.id, 0.0) + time.monotonic() - started
        if res is None:
            self.matrix.record(ident, ep_key, check.id, status=CellStatus.INCONCLUSIVE,
                               reason="validator dispatch returned no result", validator=check.confirmation)
            return
        self._record_leg_result(ident, ep_key, check, res)

    def _note_leg_guardrail(self, ident, ep_key, check, res) -> None:
        """Keep the guardrail a leg's own refusal carried, for the ledger row."""
        guardrail = getattr(res, "guardrail", None)
        if isinstance(guardrail, dict) and guardrail.get("code"):
            self.leg_guardrails[(ident, ep_key, check.id)] = guardrail

    def _record_leg_result(self, ident, ep_key, check, res) -> None:
        self._note_leg_guardrail(ident, ep_key, check, res)
        status = _covered_status(res, _tables._LEG_STATUS.get(status_word(getattr(res, "status", "")),
                                                          _tables._LEG_STATUS_UNKNOWN))
        executed, fresh, referenced = _attempt_facts(res, status)
        self.matrix.record(
            ident, ep_key, check.id, status=status,
            reason=(getattr(res, "summary", "") or f"{check.confirmation} leg driven off the matrix")[:180],
            confidence=getattr(res, "confidence", None),
            validator=getattr(res, "validator", None) or check.confirmation,
            evidence=(getattr(res, "evidence", "") or "")[:200],
            executed=executed, attempts=fresh, referenced_attempts=referenced)

    # --- final pass (harness/run_queue.py FinalPass): the drive goes on, same tracker ---

    def reopen_unattempted(self) -> int:
        """Put back to PENDING each queued cell the drive never attempted, which
        finalize_pending_reasons had closed as SKIPPED with nothing sent. A cell
        with child cases needs nothing: its unrun cases are still PENDING. Returns
        how many cells were reopened."""
        n = 0
        for key in sorted(self.queued - self.attempted):
            cell = self.matrix.cells().get(key)
            if (cell is None or cell.executed or cell.status != CellStatus.SKIPPED
                    or self.matrix.has_cases(*key)):
                continue
            self.matrix.record(*key, status=CellStatus.PENDING, reason="")
            n += 1
        return n

    async def drive_remaining(self, run_leg, *, case_mode: bool, budget: int,
                              deadline: float | None,
                              field_cap: int = PER_PARAMETER_FIELD_CAP) -> dict:
        """Drive what the first drive left (queued, never attempted), with the
        dispatches its leg budget has left, until `deadline`. The drive's own
        stop reason and counters are kept; this returns this pass's."""
        first_stop = self.stopped_by
        self.stopped_by = None
        reopened = 0 if case_mode else self.reopen_unattempted()
        before = len(self.attempted)
        passive_before = self.passive_judged
        if case_mode:
            driven = await self.drive_coverage_cases(run_leg, driveable=self.driveable, budget=budget,
                                                     deadline=deadline, field_cap=field_cap)
        else:
            driven = await self.drive_coverage_legs(run_leg, driveable=self.driveable, budget=budget,
                                                    deadline=deadline)
        out = {"reopened": reopened, "cells_attempted": len(self.attempted) - before,
               "dispatches": driven, "passive_judged": self.passive_judged - passive_before,
               "stopped_by": self.stopped_by,
               "queued_not_attempted": len(self.queued - self.attempted)}
        self.stopped_by = first_stop
        return out

    def record_held_result(self, ident, ep_key, check, case_key, res) -> None:
        """Record the verdict of a cell (or case, with `case_key`) whose held
        replays the final pass ran, the same way the drive records one."""
        if res is None:
            return
        if case_key is None:
            self._record_leg_result(ident, ep_key, check, res)
        else:
            self._record_case_result(ident, ep_key, check, case_key, res,
                                     f"{check.confirmation} driven with its held replays")

    def expand_parameter_cases(self, endpoints: dict[str, dict], *,
                               driveable: set[str] | None = None,
                               per_cell_budget: int = 8) -> int:
        """Enumerate the concrete input cases under each applicable+pending leg cell. A PARAMETER-phase check fans out over the endpoint template's real
        inputs (query/body/object-id); a domain/endpoint check, or a parameter check
        on an endpoint with no captured inputs, gets the single NO_PARAMETER_CASE so
        it is still exercised. Bounded per cell so a wide body cannot fan out
        unboundedly; over-budget cases stay visible (SKIPPED), never counted as
        tested. Returns the number of cases registered (added + budget-skipped)."""
        from harness.coverage_model import Phase, NO_PARAMETER_CASE, derive_input_cases_from_template
        total = 0
        for (ident, ep_key, check) in self.pending_leg_cells(driveable):
            ep = endpoints.get(ep_key) or {}
            # Always register the request-level (no-parameter) case FIRST: it is the
            # representative the leg's whole-request result binds to. A PARAMETER
            # check additionally enumerates the endpoint's concrete inputs: a leg
            # that can test one input alone (`case_target`) is driven on each, and
            # for any other leg they are VISIBILITY, not per-parameter attribution
            # A sibling input is left inconclusive rather than credited
            # with the request-level verdict.
            # The request-level representative is ALWAYS registered (it is the case
            # the leg is actually driven on) -- it is never starved by the budget.
            rep_res = self.matrix.expand_cases(ident, ep_key, check.id, [NO_PARAMETER_CASE])
            total += rep_res["added"]
            # The concrete parameter inputs are enumerated for visibility, bounded by
            # the per-cell budget; over-budget inputs stay visible (SKIPPED).
            params = []
            if check.phase == Phase.PARAMETER:
                params = derive_input_cases_from_template(ep.get("template"))
                if check.confirmation not in CLIENT_ROUTE_LEGS:
                    # A client-side route input is loaded in a browser; no other
                    # leg reaches it, so it is no input of that leg's cell.
                    params = [c for c in params
                              if c.parameter_location not in CLIENT_ROUTE_LOCATIONS]
            elif check.confirmation in PER_PARAMETER_LOCATIONS:
                # An endpoint check whose leg can test one parameter alone (path
                # traversal) fans out over the inputs at the locations that leg
                # injects into; what only its request-level attempt reaches (see
                # REQUEST_LEVEL_INPUTS: the path) stays on the representative. An
                # empty body's root container ("/") names no input.
                locations = PER_PARAMETER_LOCATIONS.get(check.confirmation, ())
                params = [c for c in derive_input_cases_from_template(ep.get("template"))
                          if c.parameter_location in locations and c.parameter_name != "/"]
            if params:
                p_res = self.matrix.expand_cases(ident, ep_key, check.id, params,
                                                 budget_remaining=per_cell_budget)
                total += p_res["added"] + p_res["budget_skipped"]
        return total

    async def drive_coverage_cases(self, run_case, *, driveable: set[str] | None = None,
                                   budget: int = 80, deadline: float | None = None, readiness=None,
                                   field_cap: int = PER_PARAMETER_FIELD_CAP, workers: int = 1) -> int:
        """Fire each PENDING child case via the injected async
        `run_case(identity, method, path, check, case_key) -> result` (result
        exposing .status/.summary/..., or None when the leg produced no send),
        recording the REAL per-case outcome. This is the case-granular analogue
        of `drive_coverage_legs`: confirming one input marks only THAT case, never
        its siblings.

        A leg that cannot test one input on its own is driven ONCE PER CELL, on the
        request-level (no-parameter) representative, and the result binds to THAT
        case: its verdict is NOT stamped onto each enumerated parameter. Every
        other (parameter) case in the cell is recorded INCONCLUSIVE with an explicit
        "no per-parameter attribution" reason -- visible, but never credited with the
        request-level verdict, proof, or a separate execution. A leg that can (see
        `case_target`) is driven once per parameter case instead, at most
        `field_cap` inputs per cell (`_drive_parameter_cases`), and its verdict
        binds to that case only when the leg reports testing exactly that input.

        `budget` bounds DISPATCH ATTEMPTS -- one per `run_case` call, so a cell driven
        per parameter spends one unit per input it dispatches. A passive leg
        (`_PASSIVE_LEG_CONFIRMATIONS`) runs first and spends none. A callback
        that RAISES records the representative ERROR (visible, never swallowed); one
        that returns None records INCONCLUSIVE (dispatched, no usable send). An
        unknown status fails conservatively to INCONCLUSIVE, not an optimistic
        NOT_DETECTED. `deadline`, a `time.monotonic()` value, stops new
        dispatches once passed. Returns the number of budgeted dispatch attempts
        made; passive judgements are counted in `passive_judged`. `workers` cells
        may be in flight at once (`_run_drive_pool`); a per-parameter cell holds
        the leg-budget units it can use while it runs, so concurrent cells never
        spend more than `budget` between them."""
        _drive_workers(workers)
        # group pending cases by cell so each leg is driven once, at request level
        self.evaluate_readiness(readiness)
        cells: dict[tuple[str, str, str], list] = {}
        for (ident, ep_key, check_id, ck) in self.matrix.pending_cases():
            if self.readiness.get((ident, ep_key, check_id), {}).get("status", "ready") != "ready":
                continue
            check = CHECKS_BY_ID.get(check_id)
            if not check or check.confirmation not in _LEG_CONFIRMATIONS:
                continue
            if driveable is not None and check.confirmation not in driveable:
                continue
            cells.setdefault((ident, ep_key, check_id), []).append(ck)

        self.driveable = set(_LEG_CONFIRMATIONS if driveable is None else driveable)
        self.queued.update(cells)
        # Under a deadline each check's dispatch seconds steer the order (_drive_order).
        seconds: dict[str, float] | None = {} if deadline is not None else None
        # attempts: dispatches made (passive ones included, as before); reserved:
        # leg-budget units a per-parameter cell in flight holds and has not used yet.
        count = {"attempts": 0, "passive": 0, "reserved": 0}
        plan: dict = {}

        def claim_case(item, running):
            ident, ep_key, check_id = item
            cks = cells[item]
            check = CHECKS_BY_ID[check_id]
            passive = check.confirmation in _PASSIVE_LEG_CONFIRMATIONS
            committed = count["attempts"] - count["passive"] + count["reserved"]
            if not passive and committed >= budget:
                if running and count["reserved"]:
                    return _WAIT   # a cell in flight may hand back units it does not use
                self.stopped_by = "leg budget"
                return _STOP
            if deadline is not None and time.monotonic() >= deadline:
                self.stopped_by = "time budget"
                return _STOP
            self._checkpoint_after(count["attempts"])
            # the request-level representative the whole-request result binds to
            rep = next((c for c in cks if c.is_no_parameter), cks[0])
            self.attempted.add(item)
            targets = ([c for c in cks if c is not rep and case_target(check.confirmation, c)]
                       if rep.is_no_parameter else [])
            if targets:
                # At most one dispatch per input under the cap, plus the request-level
                # attempt: the units this cell can use, held until it finishes.
                units = min(budget - committed, min(len(targets), field_cap) + 1)
                count["reserved"] += units
            else:
                units = 0
                count["attempts"] += 1
                count["passive"] += passive
            plan[item] = (check, cks, rep, targets, units)
            return _GO

        async def dispatch_case(item):
            ident, ep_key, check_id = item
            check, cks, rep, targets, units = plan.pop(item)
            started = time.monotonic()
            try:
                if targets:
                    used = 0
                    try:
                        used = await self._drive_parameter_cases(
                            run_case, ident, ep_key, check, cks, rep, targets, deadline,
                            units, field_cap)
                    finally:
                        count["reserved"] -= units
                        count["attempts"] += used
                else:
                    await self._drive_request_level(run_case, ident, ep_key, check, cks, rep)
            finally:
                if seconds is not None:
                    seconds[check_id] = seconds.get(check_id, 0.0) + time.monotonic() - started

        await _run_drive_pool(_drive_order(list(cells), self._unauthenticated(), seconds),
                                  _drive_workers(workers), claim_case, dispatch_case,
                                  lambda item: (item[0], item[1], CHECKS_BY_ID[item[2]]),
                                  self.drive_pool)
        self.passive_judged += count["passive"]
        return count["attempts"] - count["passive"]

    async def _drive_request_level(self, run_case, ident, ep_key, check, cks, rep, *,
                                   remainder_only: bool = False) -> None:
        """Drive the leg once on the request-level representative; its verdict
        binds to that case only, and every other case in `cks` is recorded
        INCONCLUSIVE (no per-parameter attribution). `remainder_only` (a leg
        in REQUEST_LEVEL_INPUTS, every parameter case already tested alone) asks
        the leg to test only the input no parameter case names."""
        check_id = check.id
        method, _, path = ep_key.partition(" ")
        no_attr_reason = (f"{check.confirmation} ran at request level; this leg does not "
                          f"attribute per-parameter evidence, so this input is untested")

        def _mark_siblings_inconclusive(reason):
            for c in cks:
                if c.coord_id() != rep.coord_id():
                    self.matrix.record_case(ident, ep_key, check_id, c,
                                            status=CellStatus.INCONCLUSIVE, reason=reason)

        try:
            res = await (run_case(ident, method, path, check, rep, remainder_only=True)
                         if remainder_only else run_case(ident, method, path, check, rep))
        except Exception as e:  # boundary: a leg blowing up is recorded, never swallowed
            _tables.log.debug("drive_coverage_cases: %s on %s failed: %s", check.confirmation, ep_key, e)
            # An attempt was actually dispatched (run_case was invoked and
            # failed mid-flight) -- executed=True distinguishes this from
            # the "no send at all" branch below.
            self.matrix.record_case(
                ident, ep_key, check_id, rep, status=CellStatus.ERROR,
                reason=f"{check.confirmation} attempt errored: {type(e).__name__}: {e}"[:180],
                validator=check.confirmation, executed=False)
            _mark_siblings_inconclusive(f"{check.confirmation} attempt errored at request level")
            return
        if res is None:
            # No request was ever sent (declined/unsupported) -- NOT an
            # execution, however loudly the validator name is attached.
            self.matrix.record_case(
                ident, ep_key, check_id, rep, status=CellStatus.INCONCLUSIVE,
                reason=f"{check.confirmation} produced no send (declined/unsupported)",
                validator=check.confirmation, executed=False)
            _mark_siblings_inconclusive(no_attr_reason)
            return
        self._record_case_result(ident, ep_key, check, rep, res,
                                 f"{check.confirmation} driven at request level"
                                 + (f" on the {injection_targets.REQUEST_LEVEL_INPUTS.get(check.confirmation)} only"
                                    if remainder_only else ""))
        _mark_siblings_inconclusive(no_attr_reason)

    def _record_case_result(self, ident, ep_key, check, case, res, default_reason) -> None:
        self._note_leg_guardrail(ident, ep_key, check, res)
        status = _covered_status(res, cell_status_of(getattr(res, "status", ""), _CASE_STATUS))
        if status in (CellStatus.NOT_DETECTED, CellStatus.CONTROLLED_NEGATIVE) and (
                getattr(res, "control_outcome", "") or "") not in ("", "control_held"):
            # The leg itself says this negative does not cover the case (a
            # named parameter it never reached, or inputs it left untested).
            status = CellStatus.INCONCLUSIVE
        executed, fresh, referenced = _attempt_facts(res, status)
        self.matrix.record_case(
            ident, ep_key, check.id, case, status=status,
            reason=(getattr(res, "summary", "") or default_reason)[:180],
            confidence=getattr(res, "confidence", None),
            validator=getattr(res, "validator", None) or check.confirmation,
            evidence=(getattr(res, "evidence", "") or "")[:200], executed=executed,
            attempts=fresh, referenced_attempts=referenced)

    def _record_parameter_result(self, ident, ep_key, check, case, rep, res) -> None:
        """Bind one per-parameter dispatch's result to `case`. A verdict binds only
        when the leg reports it tested exactly that input
        (ValidationResult.tested_parameters); a leg that does not say keeps the
        no-attribution rule: the case stays INCONCLUSIVE, never tested, and a confirmation
        it cannot place marks the request-level case instead. A result with no
        verdict (skipped, blocked, error, inconclusive) is recorded as it is."""
        self._note_leg_guardrail(ident, ep_key, check, res)
        status = cell_status_of(getattr(res, "status", ""), _CASE_STATUS)
        tested = tuple(tuple(t) for t in (getattr(res, "tested_parameters", ()) or ()))
        if (status not in (CellStatus.CONFIRMED, CellStatus.NOT_DETECTED,
                           CellStatus.CONTROLLED_NEGATIVE)
                or tested == (case_target(check.confirmation, case),)):
            self._record_case_result(ident, ep_key, check, case, res,
                                     f"{check.confirmation} driven on {case.label()}")
            return
        if status == CellStatus.CONFIRMED:
            self._record_case_result(ident, ep_key, check, rep, res,
                                     f"{check.confirmation} confirmed on the request")
        _, fresh, referenced = _attempt_facts(res, CellStatus.INCONCLUSIVE)
        self.matrix.record_case(
            ident, ep_key, check.id, case, status=CellStatus.INCONCLUSIVE,
            reason=f"{check.confirmation} did not report testing {case.label()} on its own, "
                   f"so its {getattr(res, 'status', '')} result is not attributed to this input",
            validator=check.confirmation, executed=False,
            attempts=fresh, referenced_attempts=referenced)

    async def _drive_parameter_cases(self, run_case, ident, ep_key, check, cks, rep,
                                     targets, deadline, remaining, field_cap) -> int:
        """Per-parameter dispatch (owner option b): drive the leg once per input it
        can test alone, so each parameter's verdict binds to that parameter's case
        and concludes nothing else. At most `field_cap` inputs per cell; inputs over
        the cap, the case budget, the leg budget (`remaining` dispatches) or the
        deadline stay inconclusive. When any input was not tested on its own, the
        request-level representative is ALSO driven as before (detection
        unchanged, one more dispatch), bound to itself only. A leg in
        REQUEST_LEVEL_INPUTS drives it even when every input was tested alone,
        bound to the input no parameter case names (`remainder_only`). Returns the
        number of dispatches made."""
        method, _, path = ep_key.partition(" ")
        d = _ParamDrive(run_case, ident, ep_key, check, rep, method, path)
        for n, case in enumerate(targets):
            if n >= field_cap:
                self._param_case_untested(d, case, f"per-parameter field cap ({field_cap}) reached")
            elif d.used >= remaining:
                d.out_of_budget = True
                self.stopped_by = "leg budget"
                self._param_case_untested(d, case, "leg budget reached")
            elif deadline is not None and time.monotonic() >= deadline:
                d.timed_out = True
                self.stopped_by = "time budget"
                self._param_case_untested(d, case, "time budget reached")
            else:
                await self._param_case_dispatch(d, case)
        others = [(c, r) for c, r in self.matrix.cases_for_cell(ident, ep_key, check.id)
                  if c.coord_id() != rep.coord_id()]
        untested = any(c.coord_id() not in d.tested for c, _r in others)
        # A leg whose request-level attempt also reaches an input no parameter
        # case names (path traversal's path segment) runs it even when every
        # parameter was tested alone, on that input only: skipping it would leave
        # the input untested under a clean cell.
        remainder_only = not untested and check.confirmation in injection_targets.REQUEST_LEVEL_INPUTS
        driven = await self._param_request_level(d, cks, remaining, untested, remainder_only)
        if driven is not None:
            return driven
        self._param_representative(d, others)
        return d.used

    def _param_case_untested(self, d: _ParamDrive, case, why: str) -> None:
        """An input the drive stopped before: inconclusive, untested."""
        self.matrix.record_case(d.ident, d.ep_key, d.check.id, case, status=CellStatus.INCONCLUSIVE,
                                reason=f"{d.check.confirmation}: {why} before this input; untested")

    async def _param_case_dispatch(self, d: _ParamDrive, case) -> None:
        """Drive the leg on one input alone and bind its result to that input's case."""
        check, ident, ep_key = d.check, d.ident, d.ep_key
        d.tested.add(case.coord_id())
        d.used += 1
        try:
            res = await d.run_case(ident, d.method, d.path, check, case)
        except Exception as e:  # boundary: recorded on this input only
            _tables.log.debug("drive_coverage_cases: %s on %s %s failed: %s",
                              check.confirmation, ep_key, case.label(), e)
            self.matrix.record_case(
                ident, ep_key, check.id, case, status=CellStatus.ERROR,
                reason=f"{check.confirmation} attempt errored: {type(e).__name__}: {e}"[:180],
                validator=check.confirmation, executed=False)
            return
        if res is None:
            self.matrix.record_case(
                ident, ep_key, check.id, case, status=CellStatus.INCONCLUSIVE,
                reason=f"{check.confirmation} produced no send for {case.label()}",
                validator=check.confirmation, executed=False)
            return
        self._record_parameter_result(ident, ep_key, check, case, d.rep, res)

    async def _param_request_level(self, d: _ParamDrive, cks, remaining, untested: bool,
                                   remainder_only: bool) -> int | None:
        """Drive the request-level representative when an input was not tested alone
        (or the leg reaches a remainder input); returns the dispatch count then, else
        None (a leg budget that cannot afford it is marked spent)."""
        if not d.timed_out and not d.out_of_budget and (untested or remainder_only):
            # Some input was not tested alone (a location this leg cannot target,
            # the field cap, the case budget): keep today's request-level attempt
            # while the leg budget allows one more dispatch. Inputs tested alone
            # keep their own verdicts.
            if d.used < remaining:
                rest = [c for c in cks if c.coord_id() not in d.tested]
                await self._drive_request_level(d.run_case, d.ident, d.ep_key, d.check, rest, d.rep,
                                                remainder_only=remainder_only)
                return d.used + 1
            d.out_of_budget = True
            self.stopped_by = "leg budget"
        return None

    def _param_representative(self, d: _ParamDrive, others) -> None:
        """Record the request-level representative from the per-input verdicts."""
        check, ident, ep_key, rep = d.check, d.ident, d.ep_key, d.rep
        finished = not d.timed_out and not d.out_of_budget and others
        negatives = (CellStatus.NOT_DETECTED, CellStatus.CONTROLLED_NEGATIVE)
        declined = [r for c, r in others if c.coord_id() in d.tested and r.status == CellStatus.SKIPPED
                    and not r.executed and not r.attempts]
        if finished and len(declined) == len(others):
            # The leg ran on every input and declined each on its own precondition
            # (r10: 226 cells whose replayed request lacked the inputs the endpoint
            # template named), sending nothing. Like a request-level refusal, the
            # representative says so, so the cell is not read as an unfinished drive.
            self.matrix.record_case(
                ident, ep_key, check.id, rep, status=CellStatus.SKIPPED,
                reason=f"{check.confirmation} declined every input it was dispatched on "
                       f"({len(declined)}), sending nothing: {declined[0].reason}"[:180],
                validator=check.confirmation)
        elif finished and all(r.status in negatives for _c, r in others):
            self.matrix.record_case(
                ident, ep_key, check.id, rep, status=CellStatus.NOT_DETECTED,
                reason=f"{check.confirmation}: every input ({len(others)}) tested on its own, "
                       f"none detected",
                validator=check.confirmation, executed=True,
                referenced_attempts=tuple(a.get("id") if isinstance(a, dict) else a
                                          for _c, r in others for a in r.attempts))
        else:
            self.matrix.record_case(
                ident, ep_key, check.id, rep, status=CellStatus.INCONCLUSIVE,
                reason=f"{check.confirmation} ran per parameter; the request as a whole is "
                       f"concluded only when every input is", validator=check.confirmation)
