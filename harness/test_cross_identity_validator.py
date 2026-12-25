"""
Unit tests for the cross-identity (Autorize-style) access-control validator.

No live target: the _probe seam is replaced with a canned responder that returns
a (status, body) per request headers, so the identity_compare decision logic is
exercised end-to-end deterministically.
"""
import asyncio
import unittest

from harness import identity_headers
from harness.access_shown import ABSENT_NAME, ABSENT_NUMBER
from harness import identity_compare
from harness import principals
from harness.validators.cross_identity_validator import CrossIdentityValidator
from harness.models import Finding, HttpExchange
from harness.testing_fixtures.fake_run import enclosed_case, register_identities

# An active leg sends only through a run; each test runs in one.
_RunCase = enclosed_case(['h', 'localhost'])


def _finding(cls="insecure_direct_object_reference"):
    return Finding(vulnerability_class=cls, confidence=0.9, summary="s", evidence="e",
                   suggested_test="t", basis="derived", severity="high")


def _exchange(method="GET", url="http://localhost/api/tickets/1", status=200, body="OWNER-SECRET-DATA-12345"):
    return HttpExchange(url=url, method=method, request_headers={}, request_body="",
                        response_status=status, response_headers={}, response_body=body)


class _StubbedValidator(CrossIdentityValidator):
    """Replaces the live probe with a canned responder(headers) -> (status, body)."""
    def __init__(self, responder, **kw):
        super().__init__(**kw)
        self._responder = responder
        self.absent_reads = []

    async def _probe(self, url, headers, session_ref=None):
        # The control read of an object (or function) that does not exist.
        if ABSENT_NUMBER in url or ABSENT_NAME in url:
            self.absent_reads.append(headers.get("Authorization"))
            return identity_compare.Probe(404, "Not Found")
        status, body = self._responder(headers)
        return identity_compare.Probe(status, body)

    async def validate(self, finding, exchange):
        # The leg reads its identities from its run's sessions.
        # Register the configured ones there as the engagement does
        # (orchestrator_detect_steps: one session per identity, plus anonymous).
        register_identities(self.run_context, exchange.url)
        return await super().validate(finding, exchange)



class CrossIdentityValidatorTest(_RunCase, unittest.TestCase):
    def setUp(self):
        identity_headers.clear()

    def tearDown(self):
        identity_headers.clear()

    @staticmethod
    def _bob_reads_owner_data(headers):
        if headers.get("Authorization") == "Bearer bob":
            return (200, "OWNER-SECRET-DATA-12345")   # bob sees the owner's data
        return (403, "Forbidden")                     # anon denied

    def test_confirms_real_idor(self):
        # bob (another identity) reaches the owner's protected data; anon is denied;
        # and the DECLARED owner is alice, so bob is not entitled to it.
        identity_headers.set_identity("localhost", "bob", {"Authorization": "Bearer bob"})
        led = principals.OwnershipLedger()
        led.declare("http://localhost/api/tickets/1", owner="alice")

        v = self.leg(_StubbedValidator(self._bob_reads_owner_data, allowed_hosts=["localhost"], ownership=led))
        r = asyncio.run(v.validate(_finding(), _exchange()))
        self.assertEqual(r.status, "confirmed")
        self.assertTrue(r.confirmed)
        self.assertIn("bob", r.summary)
        self.assertIn("declared ownership", r.evidence.lower())

    def test_undeclared_ownership_is_a_supported_lead_not_a_confirmation(self):
        """No similarity-only verdict: the same response match with no
        ownership declared is a lead carrying the analyst's next step -- never a
        confirmation (a resource shared with every logged-in user matches the same
        way) and never a negative (no held control)."""
        identity_headers.set_identity("localhost", "bob", {"Authorization": "Bearer bob"})
        for ownership in (None, principals.OwnershipLedger()):   # no source / nothing declared
            with self.subTest(ownership=type(ownership).__name__):
                v = self.leg(_StubbedValidator(self._bob_reads_owner_data, allowed_hosts=["localhost"],
                                      ownership=ownership))
                r = asyncio.run(v.validate(_finding(), _exchange()))
                self.assertEqual(r.status, "supported")
                self.assertFalse(r.confirmed)
                self.assertNotEqual(r.control_outcome, "control_held")
                self.assertIn("not declared", r.evidence.lower())
                self.assertIn("ownership", r.manual_verification.lower())

    def test_declared_shared_resource_is_authorized_sharing_not_bola(self):
        # The team-announcement case: declared shared with bob -> an observation.
        identity_headers.set_identity("localhost", "bob", {"Authorization": "Bearer bob"})
        led = principals.OwnershipLedger()
        led.declare("http://localhost/api/tickets/1", owner="alice", shared_with={"bob"})
        v = self.leg(_StubbedValidator(self._bob_reads_owner_data, allowed_hosts=["localhost"], ownership=led))
        r = asyncio.run(v.validate(_finding(), _exchange()))
        self.assertEqual(r.status, "not_confirmed")
        self.assertFalse(r.confirmed)
        self.assertEqual(r.control_outcome, "inconclusive")
        self.assertIn("authorized", r.summary.lower())

    def test_credential_alias_accessor_cannot_be_declared_unentitled(self):
        # An identity known only by a credential-derived alias -- role_crawl's
        # "<role>#<hash>" for an unnamed account, or a captured session's
        # "captured:<hmac>" -- could be the owner under another session, so a
        # declared owner cannot make it "not entitled": the result stays a lead.
        led = principals.OwnershipLedger()
        led.declare("http://localhost/api/tickets/1", owner="alice")
        for alias in ("user#1a2b3c4d", "captured:" + "ab" * 32):
            with self.subTest(alias=alias):
                identity_headers.clear()
                identity_headers.set_identity("localhost", alias, {"Authorization": "Bearer bob"})
                v = self.leg(_StubbedValidator(self._bob_reads_owner_data, allowed_hosts=["localhost"],
                                      ownership=led))
                r = asyncio.run(v.validate(_finding(), _exchange()))
                self.assertEqual(r.status, "supported")
                self.assertFalse(r.confirmed)

    def test_rejects_secure_endpoint(self):
        # Every other identity AND anon are denied -> the control held.
        identity_headers.set_identity("localhost", "bob", {"Authorization": "Bearer bob"})

        def responder(headers):
            return (403, "Forbidden") if headers else (401, "Login required")

        v = self.leg(_StubbedValidator(responder, allowed_hosts=["localhost"]))
        r = asyncio.run(v.validate(_finding(), _exchange()))
        self.assertEqual(r.status, "not_confirmed")
        self.assertFalse(r.confirmed)
        self.assertEqual(getattr(r, "control_outcome", ""), "control_held")  # clean denial => control held

    def test_a_refusal_like_the_anonymous_one_is_not_a_held_control(self):
        identity_headers.set_identity("localhost", "bob", {"Authorization": "Bearer bob"}, role="user")
        for cls, exchange in (("idor", _exchange()),
                              ("broken_access_control", _exchange(url="http://localhost/api/admin/users", body=""))):
            with self.subTest(cls):
                v = self.leg(_StubbedValidator(lambda _h: (403, "Forbidden"), allowed_hosts=["localhost"]))
                r = asyncio.run(v.validate(_finding(cls), exchange))
                self.assertEqual((r.status, r.control_outcome), ("inconclusive", "inconclusive"))

    def test_errored_probe_is_inconclusive_not_restricted(self):
        # REGRESSION: one identity's probe ERRORS (network/scope
        # failure); the other identity and anon are cleanly denied. An errored
        # probe is an UNKNOWN, not a denial -- so the leg must report INCONCLUSIVE,
        # never "access correctly restricted" (control_held, 0.8). The latter is
        # treated as a refutation downstream and would turn a transient error into
        # a confident clean bill of health against a real IDOR lead.
        identity_headers.set_identity("localhost", "bob", {"Authorization": "Bearer bob"})
        identity_headers.set_identity("localhost", "carol", {"Authorization": "Bearer carol"})

        def responder(headers):
            if headers.get("Authorization") == "Bearer bob":
                raise RuntimeError("connection reset by peer")   # errored probe -> unknown
            return (403, "Forbidden")                            # carol + anon denied

        v = self.leg(_StubbedValidator(responder, allowed_hosts=["localhost"]))
        r = asyncio.run(v.validate(_finding(), _exchange()))
        self.assertEqual(r.status, "not_confirmed")
        self.assertFalse(r.confirmed)
        self.assertEqual(getattr(r, "control_outcome", ""), "inconclusive")
        self.assertNotEqual(getattr(r, "control_outcome", ""), "control_held")
        self.assertLess(r.confidence, 0.8)
        self.assertNotIn("correctly restricted", (r.summary or "").lower())
        # evidence reports the ACTUAL rejected count, never a blanket "all rejected"
        # (some probes can come back neither rejected nor confirmed).
        self.assertNotIn("all rejected", (r.evidence or "").lower())

    def test_skips_without_identities(self):
        v = self.leg(_StubbedValidator(lambda h: (200, "x"), allowed_hosts=["localhost"]))
        r = asyncio.run(v.validate(_finding(), _exchange()))
        self.assertEqual(r.status, "skipped")

    def test_skips_non_get(self):
        identity_headers.set_identity("localhost", "bob", {"Authorization": "Bearer bob"})
        v = self.leg(_StubbedValidator(lambda h: (200, "x"), allowed_hosts=["localhost"]))
        r = asyncio.run(v.validate(_finding(), _exchange(method="POST")))
        self.assertEqual(r.status, "skipped")

    def test_skips_out_of_scope(self):
        identity_headers.set_identity("evil.example", "bob", {"Authorization": "Bearer bob"})
        v = self.leg(_StubbedValidator(lambda h: (200, "x"), allowed_hosts=["localhost"]))
        r = asyncio.run(v.validate(_finding(), _exchange(url="http://evil.example/api/tickets/1")))
        self.assertEqual(r.status, "skipped")

    def test_skips_token_relative_endpoint(self):
        # /api/users/me has no object identifier to swap -> not an IDOR candidate
        # (the TN3 shared-self-profile false positive). Must skip even though an
        # identity is configured, it's GET, and it's in scope.
        identity_headers.set_identity("localhost", "bob", {"Authorization": "Bearer bob"})
        v = self.leg(_StubbedValidator(lambda h: (200, "x"), allowed_hosts=["localhost"]))
        r = asyncio.run(v.validate(_finding(), _exchange(url="http://localhost/api/users/me")))
        self.assertEqual(r.status, "skipped")
        self.assertIn("object identifier", r.summary)

    def test_has_object_identifier(self):
        from harness.validators.cross_identity_validator import has_object_identifier
        self.assertTrue(has_object_identifier("http://h/api/users/2/profile"))
        self.assertTrue(has_object_identifier("http://h/api/orders/1"))
        self.assertTrue(has_object_identifier("http://h/api/tickets/a1b2c3d4e5f6"))
        self.assertTrue(has_object_identifier("http://h/api/thing?id=5"))
        self.assertFalse(has_object_identifier("http://h/api/users/me"))
        self.assertFalse(has_object_identifier("http://h/api/products"))
        self.assertFalse(has_object_identifier("http://h/dashboard"))

    def test_named_slug_object_identifier(self):
        # Named (non-numeric) object ids after a collection noun: the /users/alice
        # case _ID_SEGMENT can't catch. These ARE swappable objects -> cross-identity
        # should fire.
        from harness.validators.cross_identity_validator import has_object_identifier
        self.assertTrue(has_object_identifier("http://h/users/alice"))
        self.assertTrue(has_object_identifier("http://h/api/v1/tickets/support-42"))
        self.assertTrue(has_object_identifier("http://h/api/users/alice/orders"))
        self.assertTrue(has_object_identifier("http://h/documents/annual-report"))

    def test_named_slug_does_not_reopen_self_profile_fp(self):
        # The conservative guards: a slug after a collection noun is NOT an object
        # id when it's a self-reference, a route verb, or a nested sub-collection.
        # Each of these must stay False or the TN3 (/users/me) false positive class
        # comes back.
        from harness.validators.cross_identity_validator import has_object_identifier
        for url in [
            "http://h/api/users/me",          # self-reference
            "http://h/users/self",            # self-reference
            "http://h/users/search",          # route verb
            "http://h/orders/export",         # route verb
            "http://h/users/new",             # create form
            "http://h/products/reviews",      # nested sub-collection, not an object
            "http://h/api/products",          # bare collection
            "http://h/api/health",            # not a collection at all
            "http://h/settings/profile",      # non-collection prefix + reserved slug
        ]:
            self.assertFalse(has_object_identifier(url), url)

    # --- reject self-comparison; distinct same-role principals ---

    def test_rejects_self_comparison_but_tests_distinct_same_role_user(self):
        """The captured request was made by alice (role user). alice must be
        EXCLUDED (self-comparison), but bob -- a DIFFERENT account with the SAME
        role -- is a distinct principal and IS tested, confirming the real IDOR
        (with alice declared as the owner)."""
        identity_headers.set_identity("localhost", "alice", {"Authorization": "Bearer alice"}, role="user")
        identity_headers.set_identity("localhost", "bob", {"Authorization": "Bearer bob"}, role="user")
        led = principals.OwnershipLedger()
        led.declare("http://localhost/api/tickets/1", owner="alice")

        probed = []

        def responder(headers):
            probed.append(headers.get("Authorization"))
            if headers.get("Authorization") == "Bearer bob":
                return (200, "OWNER-SECRET-DATA-12345")   # bob reaches alice's object
            if headers.get("Authorization") == "Bearer alice":
                return (200, "OWNER-SECRET-DATA-12345")   # alice reaching her own -> must NOT be tested
            return (403, "Forbidden")                     # anon denied

        v = self.leg(_StubbedValidator(responder, allowed_hosts=["localhost"], ownership=led))
        # the captured exchange was made BY alice (source principal)
        ex = _exchange()
        ex.request_headers = {"Authorization": "Bearer alice"}
        r = asyncio.run(v.validate(_finding(), ex))
        self.assertEqual(r.status, "confirmed")
        self.assertIn("bob", r.summary)
        # alice is never tested as an accessor (self-comparison excluded): in a
        # run her credential is sent once, AFTER bob's crossing, as that crossing's
        # baseline -- the source principal's own read replayed (Ticket 6 proof).
        self.assertEqual(probed, [None, "Bearer bob", "Bearer alice"])
        self.assertEqual(v.absent_reads, ["Bearer bob"])   # one absent-object control, as bob

    def test_only_source_principal_configured_skips(self):
        """NEGATIVE CONTROL: if the ONLY configured identity is the source
        principal, there is no distinct principal to test -- skip, never confirm
        a self-comparison as IDOR."""
        identity_headers.set_identity("localhost", "alice", {"Authorization": "Bearer alice"}, role="user")

        def responder(headers):
            return (200, "OWNER-SECRET-DATA-12345")  # would falsely 'match' if self-compared

        v = self.leg(_StubbedValidator(responder, allowed_hosts=["localhost"]))
        ex = _exchange()
        ex.request_headers = {"Authorization": "Bearer alice"}
        r = asyncio.run(v.validate(_finding(), ex))
        self.assertEqual(r.status, "skipped")
        self.assertIn("distinct principal", r.summary.lower())

    def test_role_session_principal_id_distinguishes_same_role(self):
        from harness.role_crawl import RoleSession
        alice = RoleSession(role="user", headers={"Authorization": "Bearer alice"})
        bob = RoleSession(role="user", headers={"Authorization": "Bearer bob"})
        self.assertNotEqual(alice.principal_id(), bob.principal_id())
        # anonymous (no creds) keeps a stable role label
        self.assertEqual(RoleSession(role="anonymous", headers={}).principal_id(), "anonymous")
        # explicit name wins
        self.assertEqual(RoleSession(role="user", headers={}, name="carol").principal_id(), "carol")

    def test_only_applies_to_access_control_classes(self):
        v = self.leg(_StubbedValidator(lambda h: (200, "x"), allowed_hosts=["localhost"]))
        self.assertTrue(v.applies(_finding("insecure_direct_object_reference"), _exchange()))
        self.assertTrue(v.applies(_finding("Broken Access Control"), _exchange()))
        self.assertFalse(v.applies(_finding("sql_injection"), _exchange()))

    # --- V13: function-level authorization (BFLA) on an admin-namespaced route ---

    ADMIN_DATA = "ADMIN USER LIST: alice, bob, carol, dave, eve, frank ..."

    def _carol_sees_admin_data(self, headers):
        auth = headers.get("Authorization")
        if auth in ("Bearer carol", "Bearer root"):
            return (200, self.ADMIN_DATA)      # carol sees exactly what root sees
        return (401, "Unauthorized")           # anon denied

    def _bfla(self, ownership):
        identity_headers.set_identity("localhost", "carol", {"Authorization": "Bearer carol"}, role="user")
        identity_headers.set_identity("localhost", "root", {"Authorization": "Bearer root"}, role="admin")
        v = self.leg(_StubbedValidator(self._carol_sees_admin_data, allowed_hosts=["localhost"], ownership=ownership))
        ex = _exchange(url="http://localhost/api/admin/users", body="")
        return asyncio.run(v.validate(_finding("broken_access_control"), ex))

    def test_confirms_bfla_when_nonadmin_sees_the_admin_data(self):
        # BFLA confirms only via a privileged-DATA oracle -- carol (non-admin)
        # gets the SAME response an admin (root) sees, while anon is denied -- AND
        # a declaration says only root may reach the function, so carol is
        # not entitled. The admin namespace alone is a path-name lead.
        led = principals.OwnershipLedger()
        led.declare("http://localhost/api/admin/users", shared_with={"root"})
        r = self._bfla(led)
        self.assertEqual(r.status, "confirmed")
        self.assertTrue(r.confirmed)
        self.assertIn("privileged", r.summary.lower())
        self.assertIn("declared entitlement", r.evidence.lower())

    def test_bfla_without_declared_entitlement_is_a_supported_lead(self):
        # A management view shared with all staff matches the admin's
        # response identically; without a declaration the match is a lead.
        r = self._bfla(None)
        self.assertEqual(r.status, "supported")
        self.assertFalse(r.confirmed)
        self.assertNotEqual(r.control_outcome, "control_held")
        self.assertIn("function", r.evidence.lower())
        self.assertIn("ownership", r.manual_verification.lower())

    def test_bfla_declared_shared_with_the_user_is_not_confirmed(self):
        led = principals.OwnershipLedger()
        led.declare("http://localhost/api/admin/users", shared_with={"root", "carol"})
        r = self._bfla(led)
        self.assertEqual(r.status, "not_confirmed")
        self.assertFalse(r.confirmed)
        self.assertEqual(r.control_outcome, "inconclusive")
        self.assertIn("entitled", r.summary.lower())

    def test_bfla_reached_without_admin_baseline_is_observation(self):
        # A non-admin reaching the admin namespace with NO admin baseline to
        # compare is a LEAD, not a confirmed bypass (delegated access may be legit).
        identity_headers.set_identity("localhost", "carol", {"Authorization": "Bearer carol"}, role="user")

        def responder(headers):
            if headers.get("Authorization") == "Bearer carol":
                return (200, "ADMIN USER LIST: alice, bob, carol, dave ...")
            return (401, "Unauthorized")

        v = self.leg(_StubbedValidator(responder, allowed_hosts=["localhost"]))
        ex = _exchange(url="http://localhost/api/admin/users", body="")
        r = asyncio.run(v.validate(_finding("broken_access_control"), ex))
        self.assertEqual(r.status, "not_confirmed")
        self.assertFalse(r.confirmed)
        self.assertIn("observation", r.summary.lower())

    def test_bfla_not_confirmed_when_control_holds(self):
        identity_headers.set_identity("localhost", "carol", {"Authorization": "Bearer carol"}, role="user")

        def responder(headers):
            # everyone denied, incl. carol + anon, who is asked to log in
            return (403, "Forbidden") if headers else (401, "Login required")

        v = self.leg(_StubbedValidator(responder, allowed_hosts=["localhost"]))
        ex = _exchange(url="http://localhost/api/admin/users", body="")
        r = asyncio.run(v.validate(_finding("broken_access_control"), ex))
        self.assertEqual(r.status, "not_confirmed")
        self.assertFalse(r.confirmed)
        self.assertEqual(getattr(r, "control_outcome", ""), "control_held")

    def test_bfla_errored_probe_is_inconclusive_not_control_held(self):
        # REGRESSION: the same partial failure on the BFLA path.
        # One non-privileged probe errors, the other is denied -> INCONCLUSIVE,
        # never "authorization holds" (control_held, 0.8).
        identity_headers.set_identity("localhost", "carol", {"Authorization": "Bearer carol"}, role="user")
        identity_headers.set_identity("localhost", "dave", {"Authorization": "Bearer dave"}, role="user")

        def responder(headers):
            if headers.get("Authorization") == "Bearer carol":
                raise RuntimeError("connection reset by peer")   # errored probe -> unknown
            return (403, "Forbidden")                            # dave + anon denied

        v = self.leg(_StubbedValidator(responder, allowed_hosts=["localhost"]))
        ex = _exchange(url="http://localhost/api/admin/users", body="")
        r = asyncio.run(v.validate(_finding("broken_access_control"), ex))
        self.assertEqual(r.status, "not_confirmed")
        self.assertFalse(r.confirmed)
        self.assertEqual(getattr(r, "control_outcome", ""), "inconclusive")
        self.assertLess(r.confidence, 0.8)
        self.assertNotIn("authorization holds", (r.summary or "").lower())

    def test_bfla_skips_when_only_admin_identity(self):
        # an admin reaching an admin function is expected -> can't prove a bypass.
        identity_headers.set_identity("localhost", "root", {"Authorization": "Bearer root"}, role="admin")

        def responder(headers):
            if headers.get("Authorization") == "Bearer root":
                return (200, "ADMIN USER LIST: alice, bob ...")
            return (401, "Unauthorized")

        v = self.leg(_StubbedValidator(responder, allowed_hosts=["localhost"]))
        ex = _exchange(url="http://localhost/api/admin/users", body="")
        r = asyncio.run(v.validate(_finding("broken_access_control"), ex))
        self.assertEqual(r.status, "skipped")

    def test_bfla_anon_reachable_is_missing_auth_not_bfla(self):
        identity_headers.set_identity("localhost", "carol", {"Authorization": "Bearer carol"}, role="user")

        def responder(headers):
            return (200, "ADMIN USER LIST served to everyone including anon ...")

        v = self.leg(_StubbedValidator(responder, allowed_hosts=["localhost"]))
        ex = _exchange(url="http://localhost/api/admin/panel", body="")
        r = asyncio.run(v.validate(_finding("broken_access_control"), ex))
        self.assertEqual(r.status, "skipped")
        self.assertIn("anon", r.summary.lower())


if __name__ == "__main__":
    unittest.main()
