"""The identity-pool, Collaborator and subdomain-takeover arms: the Burp arm posts
an observation, Python judges it (plane_arms)."""
from __future__ import annotations

import random
import unittest
from types import SimpleNamespace

from harness import plane_arms as pa
from harness import store
from harness import test_plane_arms
from harness.test_plane_observations import _runs

PROTECTED = '{"user": "bob", "email": "bob@example.test", "orders": [17, 18, 19], "balance": 120}'
DENIED = '{"error": "authentication required", "code": 401}'


def _probe(status: int, body: str) -> dict:
    return {"status_code": status, "body": body}


def _verdict(judge, model, plan: dict, can_confirm: bool = True, **obs):
    return judge(model(**obs), plan, can_confirm)


class IdentityCompareJudgeTests(unittest.TestCase):
    IDOR = {"capability": "cross_identity_compare"}

    def judge(self, can_confirm=True, plan=None, **obs):
        return _verdict(pa.judge_identity_compare, pa.IdentityCompareObservation, plan or self.IDOR,
                        can_confirm, **obs)

    def full(self, attempt, anon):
        return dict(identifier_changed=True, source=_probe(200, PROTECTED.replace("bob", "amy")),
                    candidate=_probe(200, PROTECTED), attempt=attempt, anon=anon)

    def test_attempt_matching_b_with_anon_denied_confirms(self):
        v = self.judge(**self.full(_probe(200, PROTECTED), _probe(401, DENIED)))
        self.assertEqual((v.status, v.confidence), ("confirmed", 0.91))

    def test_control_attempt_matching_anon_is_rejected(self):
        v = self.judge(**self.full(_probe(401, DENIED), _probe(401, DENIED)))
        self.assertEqual((v.status, v.confidence), ("rejected", 0.8))

    def test_public_resource_is_inconclusive(self):
        v = self.judge(**self.full(_probe(200, PROTECTED), _probe(200, PROTECTED)))
        self.assertEqual((v.status, v.confidence), ("inconclusive", 0.3))

    def test_no_anon_caps_a_match_at_supported(self):
        v = self.judge(**self.full(_probe(200, PROTECTED), None))
        self.assertEqual((v.status, v.confidence), ("supported", 0.55))

    def test_idor_without_a_differing_identifier_is_invalid(self):
        self.assertEqual(self.judge(identifier_changed=False).status, "invalid")
        boundary = self.judge(plan={"capability": "authorization_boundary_compare"},
                              **{**self.full(_probe(200, PROTECTED), _probe(401, DENIED)),
                                 "identifier_changed": False})
        self.assertEqual(boundary.status, "confirmed")

    def test_unanswered_and_unavailable_are_inconclusive(self):
        self.assertEqual(self.judge(**self.full(_probe(-1, ""), None)).status, "inconclusive")
        v = self.judge(unavailable="no_candidates")
        self.assertEqual(v.status, "inconclusive")
        self.assertIn("No second captured exchange", v.summary)

    def test_a_one_token_difference_still_matches(self):
        one_token = _probe(200, PROTECTED.replace("120", "121"))
        self.assertEqual(self.judge(**self.full(one_token, _probe(401, DENIED))).status, "confirmed")


class SessionLifecycleJudgeTests(unittest.TestCase):
    def fixation(self, can_confirm=False, **obs):
        return _verdict(pa.judge_session_fixation, pa.SessionFixationObservation,
                        {"capability": "session_fixation_compare"}, can_confirm, **obs)

    def test_same_session_id_is_supported_not_confirmed(self):
        # FLIP: the arm posted confirmed 0.9, which the store refused (evidence-only capability).
        v = self.fixation(source_cookies={"theme": "dark", "PHPSESSID": "abc"},
                          other_cookies={"theme": "light", "PHPSESSID": "abc"})
        self.assertEqual((v.status, v.confidence), ("supported", 0.9))
        self.assertIn("cookieCompared=PHPSESSID", v.evidence)

    def test_control_a_rotated_id_is_rejected(self):
        v = self.fixation(source_cookies={"sid": "a"}, other_cookies={"sid": "b"})
        self.assertEqual((v.status, v.confidence), ("rejected", 0.85))

    def test_no_shared_cookie_is_inconclusive(self):
        self.assertEqual(self.fixation(source_cookies={"a": "1"}, other_cookies={"b": "1"}).status, "inconclusive")
        self.assertEqual(pa.session_cookie_name({"theme", "x_auth"}, {"theme", "x_auth"}), "x_auth")

    def logout(self, post, anon, can_confirm=False):
        return _verdict(pa.judge_logout_invalidation, pa.LogoutInvalidationObservation,
                        {"capability": "logout_invalidation_compare"}, can_confirm,
                        pre_logout=_probe(200, PROTECTED), post_logout=post, anon=anon)

    def test_old_session_still_working_is_supported(self):
        v = self.logout(_probe(200, PROTECTED), _probe(401, DENIED))
        self.assertEqual((v.status, v.confidence), ("supported", 0.88))
        self.assertEqual(self.logout(_probe(200, PROTECTED), _probe(401, DENIED), True).status, "confirmed")

    def test_control_old_session_refused_is_rejected(self):
        self.assertEqual(self.logout(_probe(401, DENIED), _probe(401, DENIED)).status, "rejected")

    def test_public_or_no_anon_is_inconclusive(self):
        self.assertEqual(self.logout(_probe(200, PROTECTED), _probe(200, PROTECTED)).confidence, 0.3)
        self.assertEqual(self.logout(_probe(200, PROTECTED), None).confidence, 0.5)
        self.assertEqual(self.logout(_probe(-1, ""), None).status, "inconclusive")


SENT = 1_700_000_000_000


def _oob(**extra) -> dict:
    obs = {"active_mode": True, "applicable": True, "collaborator_available": True,
           "payloads": [{"payload_id": "p1", "payload_host": "p1.oast.example", "parameter": "url", "sent": True,
                         "sent_at_ms": SENT}],
           "interactions": [{"payload_id": "p1", "type": "DNS", "time_ms": SENT + 3000}]}
    obs.update(extra)
    return obs


class CollaboratorJudgeTests(unittest.TestCase):
    ACTIVE = {"capability": "controlled_callback_probe", "active_enabled": True}

    def judge(self, plan=None, **extra):
        return pa.judge_collaborator(pa.CollaboratorObservation(**_oob(**extra)), plan or self.ACTIVE, False)

    def test_bound_interaction_in_the_window_is_supported(self):
        # FLIP: the arm posted confirmed 0.93 (refused by the store: evidence-only capability).
        v = self.judge()
        self.assertEqual((v.status, v.confidence), ("supported", 0.93))
        self.assertIn("parameter 'url'", v.summary)

    def test_control_an_interaction_for_another_payload_is_no_evidence(self):
        v = self.judge(interactions=[{"payload_id": "someone-else", "type": "HTTP", "time_ms": SENT + 1000}])
        self.assertEqual(v.status, "inconclusive")
        self.assertIn("1 interaction(s) matched no payload", v.summary)

    def test_an_interaction_outside_the_send_window_is_no_evidence(self):
        for t in (SENT - pa.CLOCK_SKEW_MS - 1, SENT + pa.OOB_WINDOW_MS + 1):
            self.assertEqual(self.judge(interactions=[{"payload_id": "p1", "type": "DNS", "time_ms": t}]).status,
                             "inconclusive", t)

    def test_an_unsent_payload_proves_nothing(self):
        v = self.judge(payloads=[{"payload_id": "p1", "parameter": "url", "sent": False, "sent_at_ms": SENT}])
        self.assertEqual(v.status, "inconclusive")

    def test_passive_is_not_applicable_even_with_an_interaction(self):
        for plan, extra in ((self.ACTIVE, {"active_mode": False}),
                            ({"capability": "controlled_callback_probe", "active_enabled": False}, {})):
            v = self.judge(plan, **extra)
            self.assertEqual(v.status, "invalid")
            self.assertIn("Not applicable (passive)", v.summary)

    def test_not_applicable_and_unavailable(self):
        self.assertEqual(self.judge(applicable=False).status, "invalid")
        xxe = self.judge({"capability": "xxe_validation", "active_enabled": True}, applicable=False)
        self.assertIn("not XML", xxe.summary)
        self.assertEqual(self.judge(collaborator_available=False, payloads=[]).status, "inconclusive")


class XxeClosingProofTests(unittest.TestCase):
    """xxe_validation confirms only when the calls follow the external entity (role "repeat") and
    no control is called, whatever the first probe drew."""
    PLAN = {"capability": "xxe_validation", "active_enabled": True}

    @staticmethod
    def observed(called, order, sent=lambda n: True) -> dict:
        """The observation of an endpoint that calls the address of request n, which holds an
        entity or not, when `called(n, entity)`; request 0 is the first probe."""
        roles = [""] + ["repeat" if entity else "control" for entity in order]
        payloads = [{"payload_id": f"p{n}", "payload_host": f"p{n}.oast.example", "role": role, "sent": sent(n),
                     "sent_at_ms": SENT + 100 * n} for n, role in enumerate(roles)]
        return _oob(payloads=payloads, interactions=[
            {"payload_id": f"p{n}", "type": "HTTP", "time_ms": SENT + 100 * n + 2000}
            for n, role in enumerate(roles) if sent(n) and called(n, role != "control")])

    def judge(self, called, order=(True, False, False, True, False, True), can_confirm=True, **kw):
        return pa.judge_collaborator(pa.CollaboratorObservation(**self.observed(called, order, **kw)), self.PLAN,
                                     can_confirm)

    def test_a_parser_that_resolves_the_entity_is_confirmed(self):
        v = self.judge(lambda n, entity: entity)
        self.assertEqual((v.status, v.confidence), ("confirmed", 0.93), v.summary)
        self.assertIn("repeats_called=3 controls_called=0", v.evidence)
        self.assertEqual(self.judge(lambda n, entity: entity, can_confirm=False).status, "supported")

    def test_an_endpoint_that_fetches_any_address_is_a_lead(self):
        v = self.judge(lambda n, entity: True)
        self.assertEqual(v.status, "supported")
        self.assertIn("LEAD, not confirmed", v.summary)
        self.assertIn("server-side request forgery", v.summary)

    def test_one_missed_repeat_or_one_called_control_is_a_lead(self):
        self.assertIn("repeat of the same payload", self.judge(lambda n, entity: entity and n != 4).summary)
        self.assertEqual(self.judge(lambda n, entity: entity or n == 5).status, "supported")

    def test_the_first_probe_alone_or_an_incomplete_proof_is_a_lead(self):
        for order, sent in (((), lambda n: True), ((True, False), lambda n: True),
                            ((True, True, True, False), lambda n: True),
                            ((True, False, False, True, False, True), lambda n: n != 5)):
            v = self.judge(lambda n, entity: entity, order, sent=sent)
            self.assertEqual(v.status, "supported", (order, v.summary))
            self.assertIn("no complete set", v.summary)

    def test_calls_by_turns_or_by_chance_are_not_confirmed(self):
        # Of 400 tries: by turns 1 order in C(16, 8) or in C(6, 3) fits, by chance 1 in 65,536 or in 64.
        rng = random.Random(20261229)
        for repeats, turned_most, chance_most in ((8, 0, 0), (3, 30, 14)):
            turned = chance = 0
            for _ in range(400):
                order = [True, False] * repeats
                rng.shuffle(order)
                turned += self.judge(lambda n, entity: n % 2 == 0, order).status == "confirmed"
                chance += self.judge(lambda n, entity: n == 0 or rng.random() < 0.5, order).status == "confirmed"
            self.assertLessEqual(turned, turned_most, repeats)
            self.assertLessEqual(chance, chance_most, repeats)

    def test_the_callback_probe_needs_no_closing_proof(self):
        v = pa.judge_collaborator(pa.CollaboratorObservation(**_oob()),
                                  {"capability": "controlled_callback_probe", "active_enabled": True}, True)
        self.assertEqual(v.status, "confirmed")


class SubdomainTakeoverJudgeTests(unittest.TestCase):
    def judge(self, **obs):
        return pa.judge_subdomain_takeover(pa.SubdomainTakeoverObservation(**obs),
                                           {"capability": "subdomain_takeover_detection"}, False)

    def test_fingerprint_bound_by_cname_is_the_strongest_lead(self):
        v = self.judge(host="docs.example.com", dns_resolved=True, cname_chain=["acme.github.io"],
                       response_status=404, response_body="There isn't a GitHub Pages site here.")
        self.assertEqual((v.status, v.confidence), ("supported", 0.9))   # can_confirm is False
        self.assertIn("acme.github.io", v.summary)

    def test_control_the_same_page_without_dns_binding_is_a_weak_lead(self):
        v = self.judge(host="docs.example.com", dns_resolved=True, cname_chain=[],
                       response_status=404, response_body="There isn't a GitHub Pages site here.")
        self.assertEqual((v.status, v.confidence), ("supported", 0.4))

    def test_application_404_and_ordinary_answers(self):
        # Was SubdomainTakeoverLogic: an app's "Project not found" 404 stays a lead, never confirmed.
        self.assertEqual(self.judge(host="a.example", response_status=404, response_body="Project not found").status,
                         "supported")
        self.assertEqual(self.judge(host="a.example", response_status=200, response_body="<html>hi</html>").status,
                         "rejected")
        self.assertEqual(self.judge(host="a.example", response_status=200, response_body="").confidence, 0.6)
        self.assertEqual(self.judge(host="a.example").status, "inconclusive")

    def test_cname_at_a_provider_with_a_404(self):
        v = self.judge(host="shop.example.com", dns_resolved=True, cname_chain=["x.herokuapp.com"],
                       response_status=404, response_body="Not Found")
        self.assertEqual((v.status, v.confidence), ("supported", 0.5))


class CollaboratorRouteTests(unittest.TestCase):
    """The route judges under the policy stored with the plan's dispatch, not
    the live active flag when the observation arrives."""

    setUp = test_plane_arms.ArmRouteBase.setUp
    _run = test_plane_arms.ArmRouteBase._run
    CAP = "controlled_callback_probe"

    def _set_active(self, on: bool) -> None:
        self.server.orchestrator.validator_registry = SimpleNamespace(active_enabled=on)

    def _dispatch(self, plan_id: str) -> str:
        store.persist_retry_plan(test_plane_arms._plan(plan_id, self.CAP, "ssrf"))
        reply = self.client.post(f"/test-plans/{plan_id}/dispatch", json={"source_exchange_hash": "hash-obs"})
        self.assertEqual(reply.status_code, 200, reply.text)
        return reply.json()["dispatch_nonce"]

    def _observe(self, plan_id: str, nonce: str):
        return self.client.post(f"/test-plans/{plan_id}/observations", json={
            "dispatch_nonce": nonce, "executor": f"burp:{self.CAP}", "source_exchange_hash": "hash-obs",
            "collaborator": _oob()})

    def test_dispatch_policy_decides_active_mode(self):
        passive = self._run("oob-passive", self.CAP, "ssrf", collaborator=_oob())
        self.assertEqual(passive["status"], "invalid")
        self._set_active(True)
        active = self._run("oob-active", self.CAP, "ssrf", collaborator=_oob())
        self.assertEqual(active["status"], "supported", active)
        self.assertEqual(_runs("oob-active"), [("supported", 0)])

    def test_dispatched_passive_then_switched_active_is_still_refused(self):
        nonce = self._dispatch("oob-p2a")
        self._set_active(True)
        reply = self._observe("oob-p2a", nonce)
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertEqual(reply.json()["status"], "invalid")
        self.assertIn("passive", reply.json()["summary"])
        self.assertEqual(_runs("oob-p2a"), [("invalid", 0)])

    def test_dispatched_active_then_switched_off_is_judged_active(self):
        self._set_active(True)
        nonce = self._dispatch("oob-a2p")
        self._set_active(False)
        reply = self._observe("oob-a2p", nonce)
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertEqual(reply.json()["status"], "supported", reply.json())
        self.assertEqual(_runs("oob-a2p"), [("supported", 0)])

    def test_unknown_plan_is_refused(self):
        self._set_active(True)
        reply = self._observe("oob-nowhere", "nonce")
        self.assertNotEqual(reply.status_code, 200, reply.text)
        self.assertEqual(_runs("oob-nowhere"), [])

    def test_undispatched_plan_is_refused_and_judged_passive(self):
        self._set_active(True)
        store.persist_retry_plan(test_plane_arms._plan("oob-undispatched", self.CAP, "ssrf"))
        self.assertIsNone(store.plane_dispatch_policy("oob-undispatched"))
        reply = self._observe("oob-undispatched", "nonce")
        self.assertNotEqual(reply.status_code, 200, reply.text)
        self.assertEqual(_runs("oob-undispatched"), [])

    def test_identity_pool_arm_posts_observations(self):
        reply = self._run("pool-1", "cross_identity_compare", "idor",
                          identity_compare={"identifier_changed": True, "source": _probe(200, PROTECTED),
                                            "candidate": _probe(200, PROTECTED), "attempt": _probe(200, PROTECTED),
                                            "anon": _probe(401, DENIED)})
        self.assertEqual((reply["status"], reply["confirmed"]), ("confirmed", True))



class PlaneDispatchPolicyStoreTests(unittest.TestCase):
    setUp = test_plane_arms.ArmRouteBase.setUp

    def test_getter_returns_the_policy_stored_with_the_latest_dispatch(self):
        self.assertIsNone(store.plane_dispatch_policy("never-stored"))
        store.persist_retry_plan(test_plane_arms._plan("pol-1", "controlled_callback_probe", "ssrf"))
        self.assertIsNone(store.plane_dispatch_policy("pol-1"))
        ok, _, _ = store.issue_plane_dispatch("pol-1", "hash-obs", {"active_enabled": False, "request_budget": 3})
        self.assertTrue(ok)
        self.assertEqual(store.plane_dispatch_policy("pol-1"), {"active_enabled": False, "request_budget": 3})
        store.issue_plane_dispatch("pol-1", "hash-obs", {"active_enabled": True})
        self.assertEqual(store.plane_dispatch_policy("pol-1"), {"active_enabled": True})


if __name__ == "__main__":
    unittest.main()
