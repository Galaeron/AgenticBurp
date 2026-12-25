"""Read-only authorization.

16. AV-ATHZ-FILTER-01 (hidden owner filter) and AV-ATHZ-EXPAND-01 (expansion) are
    catalog rows that dispatch to authz_reads, so the coverage drive reaches them:
    the tracker offers each only where its shape fits, readiness hands the leg the
    row's own class, and the leg then runs that one check (against the owned
    127.0.0.1 fixture of test_authz_reads).
17. cross_identity's admin-namespace path gains a role-header variant: a denied
    low-privilege GET sent again with X-Role: admin (and friends). It confirms against
    a header-trusting fixture only with both controls denied (no header; an unrelated
    value); a strict fixture gives no confirmation; off (the shipped default) nothing
    with a role header is sent and the switch is named (summary, handoff, preflight).
Answer 15 (learning B's own record) is pinned in test_authz_reads.
"""
from __future__ import annotations

import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import yaml

from harness import engagement, guardrails, run_handoff
from harness.coverage_model import CHECKS_BY_ID, CellStatus
from harness.coverage_tracker import CoverageTracker, endpoint_view
from harness.models import Finding, HttpExchange
from harness.safety_gate import reset_default_gate
from harness.test_authz_reads import _AuthzBase, _get
from harness.validators.registry import ValidatorRegistry

ROWS = ("AV-ATHZ-FILTER-01", "AV-ATHZ-EXPAND-01")


# -- 16: catalog rows -------------------------------------------------------------
_ORDERS, _ORDER, _ME, _OPEN = "GET /api/orders", "GET /api/orders/{id}", "GET /api/me", "GET /api/news"


def _tracker():
    st = engagement.EngagementState(host="t.test")
    for key in (_ORDERS, _ORDER, _ME, _OPEN):
        method, _, path = key.partition(" ")
        st._ep(method, path)
    for key in (_ORDERS, _ORDER, _ME):          # authenticated reads (role data)
        st.endpoints[key].access = {"user": 200}
        st.endpoints[key].reachable_roles = ["user"]
    tracker = CoverageTracker()
    eps = endpoint_view(st)
    tracker.build(eps, ["user"], {"user": "user"})
    return tracker, eps


class CatalogRowTests(unittest.TestCase):
    def test_rows_dispatch_to_authz_reads_with_their_own_leg_class(self):
        for check_id, leg in zip(ROWS, ("authz_reads_owner_filters", "authz_reads_expansion")):
            row = CHECKS_BY_ID[check_id]
            self.assertEqual((row.confirmation, row.vulnerability_class, row.leg_class),
                             ("authz_reads", "idor", leg))

    def test_drive_offers_each_row_only_where_its_shape_fits(self):
        tracker, eps = _tracker()

        def applicable(check_id):
            return {ep for ep in eps if tracker.matrix.get("user", ep, check_id).status
                    != CellStatus.NOT_APPLICABLE}
        self.assertEqual(applicable("AV-ATHZ-FILTER-01"), {_ORDERS})
        self.assertEqual(applicable("AV-ATHZ-EXPAND-01"), {_ORDERS, _ORDER, _ME})
        cells = {(ep, c.id) for _, ep, c in tracker.pending_leg_cells({"authz_reads"})}
        self.assertIn((_ORDERS, "AV-ATHZ-FILTER-01"), cells)
        self.assertIn((_ORDER, "AV-ATHZ-EXPAND-01"), cells)
        self.assertIn((_ME, "AV-ATHN-HDR-01"), cells)
        # Negative controls: an unauthenticated read gets neither row, and a driver
        # without the authz_reads leg is offered neither.
        self.assertNotIn((_OPEN, "AV-ATHZ-EXPAND-01"), cells)
        others = {c.id for _, _ep, c in tracker.pending_leg_cells({"cross_identity", "idor_read"})}
        self.assertFalse(others & set(ROWS))

    def test_readiness_hands_the_leg_the_row_class(self):
        try:
            reg = ValidatorRegistry({"server": {"allowed_hosts": ["127.0.0.1"]},
                                     "validators": {"active_enabled": True,
                                                    "authz_reads": {"enabled": True}}})
            ex = _get("http://127.0.0.1:9/api/orders", response={"data": []})
            for check_id, leg, mech in (("AV-ATHZ-FILTER-01", "authz_reads_owner_filters",
                                         "authz_reads.owner_filters"),
                                        ("AV-ATHZ-EXPAND-01", "authz_reads_expansion",
                                         "authz_reads.expansion"),
                                        ("AV-ATHN-HDR-01", "header_identity_trust",
                                         "authz_reads.header_identity")):
                d = reg.capability_for_check(CHECKS_BY_ID[check_id], ex)
                self.assertEqual((d["status"], d["finding_class"], d["mechanism_id"]),
                                 ("ready", leg, mech), check_id)
            # Control: the leg off -> not ready.
            off = ValidatorRegistry({"server": {"allowed_hosts": ["127.0.0.1"]},
                                     "validators": {"active_enabled": True}})
            self.assertEqual(off.capability_for_check(CHECKS_BY_ID[ROWS[0]], ex)["status"], "disabled")
        finally:
            reset_default_gate()


class RowDispatchTests(_AuthzBase, unittest.TestCase):   # TestCase named for the static check
    """The class readiness hands the leg runs exactly that row's check."""

    def _orders(self, app):
        return _get(app.origin + "/api/orders",
                    response={"data": [{"id": 11, "userId": 1}, {"id": 13, "userId": 1}]})

    def test_owner_filter_row_runs_only_the_owner_filter_check(self):
        app = self.app(owner="honour")
        r = self.one(self.run_leg(self.orch({"authz_reads"}), app, self._orders(app),
                                  "authz_reads_owner_filters"), "authz_reads")
        self.assertEqual(r.status, "confirmed", r.summary)
        self.assertTrue(r.summary.startswith("IDOR confirmed (hidden owner filter)"), r.summary)
        self.assertFalse([q for _m, _p, q in app.received if "expand" in q or "include" in q])

    def test_expansion_row_sends_no_owner_parameter(self):
        # Negative control: the same capture and fixture through the expansion row: the
        # owner filter is never tried, so the honouring handler is not confirmed.
        app = self.app(owner="honour")
        r = self.one(self.run_leg(self.orch({"authz_reads"}), app, self._orders(app),
                                  "authz_reads_expansion"), "authz_reads")
        self.assertFalse(r.confirmed, r.summary)
        self.assertNotIn("owner_filters", r.summary)
        self.assertFalse([q for _m, _p, q in app.received if "userId" in q])
        self.assertTrue([q for _m, _p, q in app.received if q.startswith("expand=")])


# -- 17: role-header variant --------------------------------------------------------
_TOKENS = {"Bearer tok-admin": "admin", "Bearer tok-user": "user"}
_USERS = {"users": [{"id": i, "email": f"u{i}@example.test", "role": "user"} for i in range(1, 6)]}


class _Admin(BaseHTTPRequestHandler):
    mode = "trust"   # "trust": X-Role: admin is believed; "any": any X-Role; "strict": the token
    hits: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        h = {k.lower(): v for k, v in self.headers.items()}
        role = _TOKENS.get(h.get("authorization", ""))
        sent = {k: v for k, v in h.items() if k.startswith("x-")}
        type(self).hits.append((self.command, self.path, role, sent))
        if role is None:
            status, doc = 401, {"error": "unauthorized"}
        elif role == "admin" or (self.mode == "trust" and (
                h.get("x-role") == "admin" or h.get("x-user-role") == "admin")) or (
                self.mode == "any" and "x-role" in h) or (
                self.mode == "soft" and h.get("x-role") == "admin"):
            status, doc = 200, _USERS
            if self.mode == "soft" and role != "admin":
                doc = {"success": False, "message": "You are not an administrator, so nothing is shown"}
        else:
            status, doc = 403, {"error": "forbidden"}
        raw = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_POST = do_PUT = do_PATCH = do_DELETE = do_GET


class RoleHeaderTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Admin)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        _Admin.hits, _Admin.mode = [], "trust"
        reset_default_gate()
        self.addCleanup(reset_default_gate)

    def run_xid(self, *, variant):
        from harness.run_context import RunContext
        xid = {"enabled": True}
        if variant is not None:
            xid["role_header_variant"] = variant
        reg = ValidatorRegistry({"server": {"allowed_hosts": ["127.0.0.1"]},
                                 "validators": {"active_enabled": True, "cross_identity": xid}})
        rc = RunContext.create(run_id="o4-role", allowed_hosts=["127.0.0.1"], max_requests=200,
                               gate_config={"active_enabled": True}, config={})
        handoff = run_handoff.attach(rc, host="127.0.0.1", base_url=self.base)
        for sid, pid, token, role in (("s-admin", "root", "tok-admin", "admin"),
                                      ("s-user", "ulla", "tok-user", "user")):
            rc.sessions.register(sid, pid, {"Authorization": f"Bearer {token}"},
                                 allowed_origins=[self.base], name=pid, role=role)
        rc.sessions.register("s-anon", "anonymous", {}, allowed_origins=[self.base])
        ex = HttpExchange(url=self.base + "/api/admin/users", method="GET",
                          request_headers={"Authorization": "Bearer tok-admin"},
                          response_status=200, response_body=json.dumps(_USERS))
        finding = Finding(vulnerability_class="bfla", confidence=0.6, severity="high",
                          summary="bfla", evidence="", suggested_test="", basis="derived")

        async def go():
            async with rc:
                v = reg.bind_run_context([reg.validators["cross_identity"]], rc)[0]
                result = await asyncio.wait_for(v.validate(finding, ex), 60)
            await rc.aclose()
            return result
        result = asyncio.run(go())
        return result, list(_Admin.hits), handoff.snapshot()["untested"], reg

    @staticmethod
    def _role_sends(hits):
        return [h for h in hits if set(h[3]) & {"x-role", "x-user-role", "x-roles",
                                                "x-forwarded-role", "x-admin"}]

    def test_on_confirms_against_a_header_trusting_fixture(self):
        result, hits, _u, _r = self.run_xid(variant=True)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertTrue(result.summary.startswith(
            "Broken function-level authorization via a role header: non-privileged identity "
            "'ulla'"), result.summary)
        self.assertIn("X-Role: admin", result.summary)
        self.assertEqual({h[0] for h in hits}, {"GET"})
        # Both controls were sent as the low-privilege identity and denied.
        user = [h for h in hits if h[2] == "user"]
        self.assertIn({}, [{k: v for k, v in h[3].items() if k != "x-harness-run"} for h in user])                        # no header
        self.assertTrue([h for h in user if h[3].get("x-role", "admin") != "admin"])  # unrelated
        self.assertIsNone(result.guardrail)

    def test_on_strict_fixture_gives_no_confirmation(self):
        _Admin.mode = "strict"
        result, hits, _u, _r = self.run_xid(variant=True)
        self.assertFalse(result.confirmed, result.summary)
        self.assertEqual(result.control_outcome, "control_held")   # the plain verdict stands
        self.assertTrue(result.summary.startswith("Function-level authorization holds"))
        self.assertIn("Role headers: held: none of X-Role", result.summary)
        self.assertEqual(len(self._role_sends(hits)), 5)            # each header tried once

    def test_header_any_value_is_not_confirmed(self):
        # Negative control: any X-Role value opens it, so the unrelated-value control is
        # not denied: the header's presence, not the privileged value, decides.
        _Admin.mode = "any"
        result, hits, _u, _r = self.run_xid(variant=True)
        self.assertFalse(result.confirmed, result.summary)
        self.assertTrue([h for h in hits if h[2] == "user" and h[3].get("x-role", "admin") != "admin"])

    def test_a_200_that_refuses_the_header_is_not_confirmed(self):
        _Admin.mode = "soft"
        result, hits, _u, _r = self.run_xid(variant=True)
        self.assertTrue([h for h in hits if h[2] == "user" and h[3].get("x-role") == "admin"])
        self.assertFalse(result.confirmed, result.summary)

    def test_off_sends_no_role_header_and_names_the_flag(self):
        for variant in (None, False):   # the default, and the switch written off
            with self.subTest(variant=variant):
                _Admin.hits = []
                result, hits, untested, reg = self.run_xid(variant=variant)
                self.assertEqual(self._role_sends(hits), [])
                self.assertFalse(result.confirmed)
                self.assertEqual(result.control_outcome, "control_held")   # verdict unchanged
                self.assertIn("Role headers (X-Role, X-User-Role, X-Roles, X-Forwarded-Role, "
                              "X-Admin) were not tried: validators.cross_identity."
                              "role_header_variant is off.", result.summary)
                self.assertIsNone(result.guardrail)   # a held control carries no guardrail
                self.assertIn("validators.cross_identity.role_header_variant",
                              [g["setting"] for g in untested["guardrails"]])
                pre = reg.guardrail_preflight(None)
                flag = {g["setting"]: g for g in pre["groups"]}[
                    "validators.cross_identity.role_header_variant"]
                self.assertEqual((flag["code"], flag["checks"]),
                                 ("owner_flag", ["cross_identity (role headers)"]))
                self.assertNotIn("cross_identity", pre["legs"])   # the leg itself runs

    def test_shipped_default_is_off_and_preflight_names_it_only_when_off(self):
        cfg = yaml.safe_load((Path(__file__).parent / "config.yaml").read_text(encoding="utf-8"))
        self.assertIs(cfg["validators"]["cross_identity"]["role_header_variant"], False)
        self.assertIn("cross_identity", guardrails.OWNER_FLAGS)
        from harness.safety_gate import SafetyGateConfig
        gate = SafetyGateConfig(active_enabled=True, allow_mutating_replay=True)
        on = guardrails.preflight(gate_config=gate, active_enabled=True, disabled={},
                                  registered={"cross_identity": SimpleNamespace(
                                      active=True, role_header_variant=True)})
        self.assertEqual(on["groups"], [])
        off = guardrails.preflight(gate_config=gate, active_enabled=True, disabled={},
                                   registered={"cross_identity": SimpleNamespace(
                                       active=True, role_header_variant=False)})
        self.assertEqual([g["checks"] for g in off["groups"]], [["cross_identity (role headers)"]])


if __name__ == "__main__":
    unittest.main()
