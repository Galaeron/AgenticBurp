"""The harness proof call for explored leads, on synthetic leads and stored exchanges.

A lead with a coded validator is confirmed only when the harness-run proof passes;
one without needs its stored baseline/proof difference to reproduce on replay, and
only while unsafe mode is on; a fabricated quote, a missing baseline or a tampered
exchange leaves it a lead. Nothing but the proof call changes a lead's state.
"""
from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from harness import lead_proof, lead_tiers, leads, store
from harness.confirmation_gate import (TIER_CONFIRMED, TIER_LEAD, TIER_UNSAFE_REPRODUCED,
                                       tier_rank, tier_reachable)
from harness.unsafe_mode import UNSAFE_REPRODUCED
from harness.validators.base import ValidationResult

URL = "http://shop.test/item?id=1"
BASE_DOC = {"url": URL, "method": "GET", "request_headers": {}, "request_body": "",
            "response_status": 200, "response_headers": {},
            "response_body": "<p>item 1: Blue mug</p>"}
PROOF_DOC = dict(BASE_DOC, url="http://shop.test/item?id=1'",
                 response_status=500,
                 response_body="SQLSTATE[42000]: syntax error near ''' at line 1")


def _blob(doc: dict) -> tuple[str, bytes]:
    data = json.dumps(doc, sort_keys=True).encode()
    return hashlib.sha256(data).hexdigest(), data


class _Blobs:
    def __init__(self, *docs: dict):
        self.data = dict(_blob(d) for d in docs)

    def __call__(self, ref: str) -> bytes | None:
        return self.data.get(ref)


BASE_REF, _ = _blob(BASE_DOC)
PROOF_REF, _ = _blob(PROOF_DOC)


def _lead(**kw) -> leads.Lead:
    fields = dict(vulnerability_class="sql injection", url=URL, parameter_location="query",
                  parameter_name="id", baseline_ref=BASE_REF, proof_ref=PROOF_REF,
                  claimed_oracle="SQLSTATE", quotes=("syntax error near",))
    fields.update(kw)
    return leads.Lead(**fields)


class _Send:
    """A harness transport stand-in: answers each request from `answers` by URL."""
    def __init__(self, answers: dict[str, dict]):
        self.answers, self.calls = answers, []

    async def __call__(self, request: dict) -> dict:
        self.calls.append(request)
        return self.answers[request["url"]]


def _reproducing_send() -> _Send:
    return _Send({BASE_DOC["url"]: BASE_DOC, PROOF_DOC["url"]: PROOF_DOC})


class _Validator:
    name = "sqli_boolean"
    mechanism_version = "1"

    def __init__(self, status: str, *, artifacts: bool = True):
        self.status, self.artifacts, self.seen = status, artifacts, []

    async def validate(self, finding, exchange):
        self.seen.append((finding, exchange))
        result = ValidationResult(validator=self.name, status=self.status,
                                  finding_class=finding.vulnerability_class)
        if self.artifacts:
            result = result.with_artifacts(baseline="b-art", attack="a-art", controls=("c-art",))
        return result


class _Registry:
    def __init__(self, validators):
        self.validators, self.calls = validators, []

    def for_lead(self, lead, exchange, *, run_context=None):
        self.calls.append((lead, exchange))
        return list(self.validators)


def _prove(lead, **kw):
    kw.setdefault("fetch_blob", _Blobs(BASE_DOC, PROOF_DOC))
    return asyncio.run(lead_proof.prove(lead, **kw))


class ValidatorRouteTests(unittest.TestCase):
    def test_confirmed_only_when_the_harness_proof_passes(self):
        validator = _Validator("confirmed")
        proven = _prove(_lead(), registry=_Registry([validator]))
        self.assertEqual(proven.state, TIER_CONFIRMED)
        self.assertEqual(proven.proof["validator"], "sqli_boolean")
        self.assertEqual(proven.proof["proven_by"], "lab")
        # The validator judged the stored baseline, with none of the lead's model text.
        finding, exchange = validator.seen[0]
        self.assertEqual(exchange.url, BASE_DOC["url"])
        self.assertEqual((finding.evidence, finding.suggested_test), ("", ""))

    def test_a_validator_that_does_not_confirm_leaves_a_lead_even_in_unsafe_mode(self):
        send = _reproducing_send()
        lead = _prove(_lead(), registry=_Registry([_Validator("not_confirmed")]),
                      unsafe_on=True, send=send)
        self.assertEqual(lead.state, TIER_LEAD)
        self.assertTrue(lead.counterevidence)
        self.assertEqual(send.calls, [], "a coded validator's route never falls back to replay")

    def test_a_confirmation_the_harness_did_not_execute_is_not_confirmed(self):
        # Negative control: "confirmed" with no exchange artifacts is a static,
        # legacy result -- not a harness proof.
        lead = _prove(_lead(), registry=_Registry([_Validator("confirmed", artifacts=False)]))
        self.assertEqual(lead.state, TIER_LEAD)
        self.assertTrue(any("proven static" in c for c in lead.counterevidence),
                        lead.counterevidence)


class RegistryForLeadTests(unittest.TestCase):
    def test_for_lead_routes_like_for_finding_and_unknown_classes_get_none(self):
        from harness import config_model
        from harness.validators.registry import ValidatorRegistry
        with tempfile.TemporaryDirectory() as tmp:
            config = config_model.load_config(local_path=Path(tmp) / "absent.yaml").data
        registry = ValidatorRegistry(config)
        exchange = lead_proof._exchange_of(dict(BASE_DOC, response_status=500,
                                                response_body="Traceback (most recent call last):"))
        routed = registry.for_lead(_lead(vulnerability_class="verbose_error"), exchange)
        self.assertEqual([v.name for v in routed], ["verbose_error_validator"])
        finding = registry.validators["verbose_error"]
        self.assertIsNot(routed[0], finding, "bound per call, never the registered instance")
        self.assertEqual(registry.for_lead(_lead(vulnerability_class="made-up class"), exchange), [])


class ReplayRouteTests(unittest.TestCase):
    def test_reproduced_difference_gives_unsafe_reproduced(self):
        send = _reproducing_send()
        proven = _prove(_lead(), registry=_Registry([]), unsafe_on=True, send=send)
        self.assertEqual(proven.state, UNSAFE_REPRODUCED)
        # Baseline, proof and the harness-built control, every round.
        self.assertEqual(len(send.calls), 3 * lead_proof.DEFAULT_ROUNDS)
        self.assertEqual(proven.proof["verdict"], "inconclusive", "never a confirming proof")
        self.assertEqual(proven.proof["measured_impact"].split(" ")[:3], ["2", "of", "2"])

    def test_a_difference_that_does_not_reproduce_stays_a_lead(self):
        send = _Send({BASE_DOC["url"]: BASE_DOC, PROOF_DOC["url"]: BASE_DOC})
        lead = _prove(_lead(), unsafe_on=True, send=send)
        self.assertEqual(lead.state, TIER_LEAD)
        self.assertIn("2 of 2 replays did not reproduce", " ".join(lead.counterevidence))

    def test_with_unsafe_mode_off_nothing_reaches_unsafe_reproduced(self):
        send = _reproducing_send()
        lead = _prove(_lead(), registry=_Registry([]), unsafe_on=False, send=send)
        self.assertEqual(lead.state, TIER_LEAD)
        self.assertEqual(send.calls, [], "nothing is sent with unsafe mode off")
        self.assertFalse(tier_reachable(TIER_UNSAFE_REPRODUCED, unsafe_on=False))

    def test_a_fabricated_quote_stays_a_lead(self):
        send = _reproducing_send()
        lead = _prove(_lead(quotes=("admin password hash dumped",)), unsafe_on=True, send=send)
        self.assertEqual(lead.state, TIER_LEAD)
        self.assertIn("quote not found", " ".join(lead.counterevidence))
        self.assertEqual(send.calls, [])
        # A quoted span in the explanation is checked the same way.
        lead = _prove(_lead(quotes=(), explanation='the page said "table users has 40 rows"'),
                      unsafe_on=True, send=_reproducing_send())
        self.assertEqual(lead.state, TIER_LEAD)

    def test_an_oracle_that_does_not_separate_the_stored_pair_stays_a_lead(self):
        # The oracle is in neither stored body: a status change alone is not its claim.
        lead = _prove(_lead(claimed_oracle="UNION SELECT"), unsafe_on=True,
                      send=_reproducing_send())
        self.assertEqual(lead.state, TIER_LEAD)
        self.assertIn("claimed oracle does not separate", " ".join(lead.counterevidence))

    def test_no_baseline_cannot_be_proven(self):
        lead = _prove(_lead(baseline_ref=""), registry=_Registry([_Validator("confirmed")]),
                      unsafe_on=True, send=_reproducing_send())
        self.assertEqual(lead.state, TIER_LEAD)
        self.assertIn("no baseline exchange recorded", " ".join(lead.counterevidence))

    def test_a_tampered_or_foreign_exchange_stays_a_lead(self):
        tampered = _Blobs(BASE_DOC, PROOF_DOC)
        tampered.data[PROOF_REF] = tampered.data[PROOF_REF] + b" "
        lead = _prove(_lead(), unsafe_on=True, send=_reproducing_send(), fetch_blob=tampered)
        self.assertIn("does not match its hash", " ".join(lead.counterevidence))
        foreign = dict(BASE_DOC, url="http://other.test/item?id=1")
        ref, _ = _blob(foreign)
        lead = _prove(_lead(baseline_ref=ref), unsafe_on=True, send=_reproducing_send(),
                      fetch_blob=_Blobs(foreign, PROOF_DOC))
        self.assertEqual(lead.state, TIER_LEAD)
        self.assertIn("not the lead's shop.test", " ".join(lead.counterevidence))


POST_URL = "http://shop.test/cart"
POST_BASE = {"url": POST_URL, "method": "POST",
             "request_headers": {"Content-Type": "application/x-www-form-urlencoded",
                                 "Content-Length": "16", "Cookie": "sid=abc; lang=en"},
             "request_body": "qty=1&item=mug%201", "response_status": 200,
             "response_headers": {}, "response_body": "<p>1 mug in cart</p>"}
# The proof changes qty and adds a debug header: two differing parts.
POST_PROOF = dict(POST_BASE, request_body="qty=-5&item=mug%201",
                  request_headers=dict(POST_BASE["request_headers"], **{"X-Debug": "1",
                                                                       "Content-Length": "17"}),
                  response_body="<p>refund issued: -5 mugs</p>")


def _post_lead(**kw) -> leads.Lead:
    fields = dict(vulnerability_class="business logic", url=POST_URL, method="POST",
                  parameter_location="body", parameter_name="qty",
                  baseline_ref=_blob(POST_BASE)[0], proof_ref=_blob(POST_PROOF)[0],
                  claimed_oracle="refund issued")
    fields.update(kw)
    return leads.Lead(**fields)


class _TargetSend:
    """A target stand-in for the POST lead: the oracle shows when qty is negative
    (`leaky_control` makes it show whenever X-Debug is set, so the control leaks).
    `budget` sends are allowed; past it every send is refused, as the run's cap does."""
    def __init__(self, *, leaky_control: bool = False, budget: int = 99,
                 refuse_control: bool = False):
        self.leaky, self.budget, self.refuse_control, self.calls = leaky_control, budget, refuse_control, []

    async def __call__(self, request: dict) -> dict:
        if len(self.calls) >= self.budget:
            raise RuntimeError("refused: the run's send budget is spent")
        if self.refuse_control and "qty=1&" in (request["body"] or "") and "X-Debug" in request["headers"]:
            raise RuntimeError("refused: write not approved")
        self.calls.append(request)
        debug = "X-Debug" in request["headers"]
        if "qty=-" in (request["body"] or "") or (self.leaky and debug):
            return {"response_status": 200, "response_body": "<p>refund issued</p>"}
        return {"response_status": 200, "response_body": "<p>1 mug in cart</p>"}


def _prove_post(lead=None, **kw):
    kw.setdefault("fetch_blob", _Blobs(POST_BASE, POST_PROOF))
    kw.setdefault("unsafe_on", True)
    return asyncio.run(lead_proof.prove(lead or _post_lead(), **kw))


def _req(doc: dict) -> dict:
    return lead_proof._request_of(doc)


class HarnessControlTests(unittest.TestCase):
    def test_the_control_differs_from_the_proof_only_in_the_mutated_part(self):
        base, proof = _req(POST_BASE), _req(POST_PROOF)
        parts, why = lead_proof.mutated_parts(_post_lead(), base, proof)
        self.assertEqual((parts, why), ([("body", "qty")], ""))
        control = lead_proof.control_request(base, proof, parts)
        c_parts, p_parts = lead_proof.request_parts(control), lead_proof.request_parts(proof)
        self.assertEqual([k for k in set(c_parts) | set(p_parts) if c_parts.get(k) != p_parts.get(k)],
                         [("body", "qty")])
        self.assertEqual(control["body"], "qty=1&item=mug%201")
        self.assertEqual(control["method"], "POST", "a write proof keeps a write control")
        self.assertEqual(control["headers"]["X-Debug"], "1", "the proof's other changes stay")
        self.assertNotIn("Content-Length", control["headers"])

    def test_query_json_cookie_and_header_parts_are_restored_alone(self):
        cases = [
            ({"url": "http://a.test/p?x=1&id=2&y=3", "headers": {}, "body": None},
             {"url": "http://a.test/p?x=1&id=2%27&y=3", "headers": {}, "body": None},
             "query", "id", "http://a.test/p?x=1&id=2&y=3"),
            ({"url": "http://a.test/p", "headers": {}, "body": '{"role": "user", "n": 1}'},
             {"url": "http://a.test/p", "headers": {}, "body": '{"role": "admin", "n": 1}'},
             "json", "role", None),
            ({"url": "http://a.test/p", "headers": {"Cookie": "sid=1; uid=7"}, "body": None},
             {"url": "http://a.test/p", "headers": {"Cookie": "sid=1; uid=8"}, "body": None},
             "cookie", "uid", None),
            ({"url": "http://a.test/p", "headers": {"X-User": "7"}, "body": None},
             {"url": "http://a.test/p", "headers": {"X-User": "8"}, "body": None},
             "header", "X-User", None),
        ]
        for base, proof, location, name, url in cases:
            with self.subTest(location=location):
                base, proof = dict(base, method="GET"), dict(proof, method="GET")
                lead = _lead(parameter_location=location, parameter_name=name)
                parts, _ = lead_proof.mutated_parts(lead, base, proof)
                self.assertEqual(len(parts), 1)
                control = lead_proof.control_request(base, proof, parts)
                self.assertEqual(lead_proof.request_parts(control), lead_proof.request_parts(base))
                if url:
                    self.assertEqual(control["url"], url)

    def test_a_control_that_holds_gives_unsafe_reproduced_with_control_evidence(self):
        send, kept = _TargetSend(), []

        def record(doc):
            kept.append(doc)
            return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()

        lead = _prove_post(send=send, record_exchange=record)
        self.assertEqual(lead.state, UNSAFE_REPRODUCED)
        self.assertEqual(len(send.calls), 3 * lead_proof.DEFAULT_ROUNDS,
                         "every control send goes through the given (budgeted) send")
        controls = [a for a in lead.attempts if a.get("control")]
        self.assertEqual([a["control"] for a in controls], ["held", "held"])
        self.assertFalse(any(a["control_oracle_present"] for a in controls))
        self.assertEqual(len(lead.proof["control_artifact_ids"]), 1)
        self.assertEqual(kept[0]["request_body"], "qty=1&item=mug%201")
        self.assertIn("held in 2 of 2 rounds", lead.proof["observed_result"])
        self.assertEqual(lead.proof["counterevidence"], ["no coded validator judged this lead"])
        self.assertEqual(lead.proof["verdict"], "inconclusive", "still never a confirmation")

    def test_a_control_that_shows_the_oracle_is_not_reproduced(self):
        lead = _prove_post(send=_TargetSend(leaky_control=True))
        self.assertEqual(lead.state, TIER_LEAD)
        said = " ".join(lead.counterevidence)
        self.assertIn("showed the proof's result (the claimed oracle)", said)
        self.assertIn("not reproduced", said)
        self.assertIn("oracle present", said)

    def test_a_status_only_lead_whose_control_shows_the_status_is_not_reproduced(self):
        # GET lead with no oracle: a target that fails on any quote, even the control's header.
        proof = dict(PROOF_DOC, request_headers={"X-Trace": "'"})
        fetch = _Blobs(BASE_DOC, proof)
        lead = _lead(proof_ref=_blob(proof)[0], claimed_oracle="", quotes=())

        async def send(request):
            bad = "'" in request["url"] or "'" in str(request["headers"])
            return PROOF_DOC if bad else BASE_DOC

        lead = asyncio.run(lead_proof.prove(lead, unsafe_on=True, send=send, fetch_blob=fetch))
        self.assertEqual(lead.state, TIER_LEAD)
        self.assertIn("control status 500", " ".join(lead.counterevidence))

    def test_a_refused_control_keeps_todays_tier_with_the_reason(self):
        send = _TargetSend(refuse_control=True)
        lead = _prove_post(send=send)
        self.assertEqual(lead.state, UNSAFE_REPRODUCED)
        self.assertEqual(len(send.calls), 4, "one refusal ends the control for this lead")
        self.assertIn("write not approved", lead.proof["limitation"])
        self.assertIn("no harness-built control exchange held in every round: the control "
                      "send was refused or failed", " ".join(lead.proof["counterevidence"]))

    def test_a_spent_budget_on_the_control_keeps_todays_tier_with_the_reason(self):
        send = _TargetSend(budget=5)  # round two's control is the sixth send
        lead = _prove_post(send=send)
        self.assertEqual(lead.state, UNSAFE_REPRODUCED)
        self.assertEqual(len(send.calls), 5)
        self.assertIn("held in 1 of 2 rounds", lead.proof["observed_result"])
        self.assertIn("send budget is spent", lead.proof["limitation"])

    def test_an_unnamed_mutated_part_sends_no_control_and_says_why(self):
        send = _TargetSend()
        lead = _prove_post(_post_lead(parameter_location="", parameter_name=""), send=send)
        self.assertEqual(lead.state, UNSAFE_REPRODUCED)
        self.assertEqual(len(send.calls), 4, "no control was built, so none was sent")
        self.assertIn("differs from the baseline in 2 parts", lead.proof["limitation"])

    def test_route_one_is_unchanged_and_sends_no_control(self):
        send = _reproducing_send()
        lead = _prove(_lead(), registry=_Registry([_Validator("confirmed")]), unsafe_on=True,
                      send=send)
        self.assertEqual(lead.state, TIER_CONFIRMED)
        self.assertEqual(send.calls, [])
        self.assertEqual(lead.proof["control_artifact_ids"], ["c-art"])


class StateChangeTests(unittest.TestCase):
    def test_a_direct_set_is_refused(self):
        with self.assertRaises(leads.LeadStateError):
            _lead(state=TIER_CONFIRMED)
        with self.assertRaises(leads.LeadStateError):
            dataclasses.replace(_lead(), state=UNSAFE_REPRODUCED)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            _lead().state = TIER_CONFIRMED   # type: ignore[misc]

    def test_a_model_cannot_set_state(self):
        found, notes = lead_proof.intake({"leads": [{
            "vulnerability_class": "sqli", "url": URL, "state": "confirmed",
            "proof": {"verdict": "confirmed"}, "impact_hits": 5, "impact_trials": 2}]})
        self.assertEqual([lead.state for lead in found], [TIER_LEAD])
        self.assertEqual((found[0].impact_hits, found[0].impact_trials), (0, 0))
        self.assertTrue(any("only the harness proof call" in n for n in notes))

    def test_a_proven_lead_is_not_re_proved(self):
        proven = _prove(_lead(), registry=_Registry([_Validator("confirmed")]))
        registry = _Registry([_Validator("not_confirmed")])
        self.assertIs(_prove(proven, registry=registry), proven)
        self.assertEqual(registry.calls, [])


class ModelTextTests(unittest.TestCase):
    def test_confirmed_in_text_without_a_lead_is_a_note_not_a_finding(self):
        found, notes = lead_proof.intake("I confirmed SQL injection on /item, it is exploited.")
        self.assertEqual(found, [])
        self.assertEqual(len(notes), 1)
        self.assertIn("recorded as a note, not a finding", notes[0])

    def test_text_without_a_claim_adds_no_note(self):
        self.assertEqual(lead_proof.intake("The id parameter looks numeric."), ([], []))

    def test_with_a_lead_the_claim_still_waits_for_the_proof_call(self):
        found, notes = lead_proof.intake({"text": "confirmed", "leads": [
            {"vulnerability_class": "sqli", "url": URL}]})
        self.assertEqual(len(found), 1)
        self.assertIn("stay unproven until the harness proof call", notes[0])


class TierAndReportTests(unittest.TestCase):
    def test_unsafe_reproduced_is_reported_below_confirmed(self):
        self.assertEqual(TIER_UNSAFE_REPRODUCED, "unsafe-reproduced")
        self.assertLess(tier_rank(TIER_CONFIRMED), tier_rank(TIER_UNSAFE_REPRODUCED))
        self.assertLess(tier_rank(TIER_UNSAFE_REPRODUCED), tier_rank(TIER_LEAD))
        confirmed = _prove(_lead(), registry=_Registry([_Validator("confirmed")]))
        replayed = _prove(_lead(parameter_name="q"), unsafe_on=True, send=_reproducing_send())
        stuck = _prove(_lead(parameter_name="r", quotes=("made up",)))
        with tempfile.TemporaryDirectory() as tmp:
            for lead in (stuck, replayed, confirmed):
                lead_tiers.record(tmp, lead, run_id="r1")
            text = lead_tiers.section_text(lead_tiers.outcomes_for_host(tmp, "shop.test"))
            self.assertEqual(lead_tiers.outcomes_for_host(tmp, "other.test"), [])
        order = [text.index(h) for h in ("### Confirmed by a coded validator (1)",
                                         "### Unsafe-reproduced (below confirmed) (1)",
                                         "### Still leads (1)")]
        self.assertEqual(order, sorted(order), text)

    def test_a_report_with_no_leads_is_byte_identical(self):
        from harness import report_generator
        with tempfile.TemporaryDirectory() as tmp:
            config = {"runs": {"output_dir": str(Path(tmp) / "runs")}}
            with patch.object(store, "_DB_PATH", Path(tmp) / "synthetic.db"):
                now = report_generator.generate_report_for_host(URL, config=config)
                with patch.object(lead_tiers, "report_section", return_value=""):
                    before = report_generator.generate_report_for_host(URL, config=config)
                # Negative control: a lead recorded for this host adds the section.
                lead_tiers.record(Path(tmp) / "runs", _lead())
                after = report_generator.generate_report_for_host(URL, config=config)
        def strip(text: str) -> str:
            return re.sub(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d)?(\.\d+)?(\+00:00|Z| UTC)?", "T", text)
        self.assertEqual(strip(now), strip(before))
        self.assertNotIn("## Explored leads", now)
        self.assertIn("## Explored leads", after)


if __name__ == "__main__":
    unittest.main()
