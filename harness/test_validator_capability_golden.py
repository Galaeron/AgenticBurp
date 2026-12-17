"""Golden readiness test for refactor item 5: catalog check -> capability decision.

The fixture (testing_fixtures/validator_capability_golden.json) was recorded from
the code BEFORE `ValidatorRegistry.capability_for_check`'s per-family chain moved
to per-class readiness declarations (refactor/integration 9ad2964e). It holds the
full decision (status, reason code, mechanism, finding class) for every coverage
catalog check x capture x run state x registry state.

Regenerate only on an intended readiness change, and say so in the commit:
    python -m harness.test_validator_capability_golden --record
"""
from __future__ import annotations

import json
import os
import sys
import unittest
from types import SimpleNamespace

from harness.models import HttpExchange

FIXTURE = os.path.join(os.path.dirname(__file__), "testing_fixtures",
                       "validator_capability_golden.json")

_JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxIiwiaWF0IjoxNzAwMDAwMDAwfQ.c2lnbmF0dXJl")
_PICKLE = "gASVBQAAAAAAAACMAWGULg=="


def _x(method, url, *, body="", headers=None, status=200, rheaders=None, rbody=""):
    return HttpExchange(method=method, url=url, request_headers=headers or {},
                        request_body=body, response_status=status,
                        response_headers=rheaders or {}, response_body=rbody)


def captures() -> dict[str, HttpExchange | None]:
    base = "http://127.0.0.1:3000"
    json_h = {"Content-Type": "application/json"}
    form_h = {"Content-Type": "application/x-www-form-urlencoded"}
    html = {"Content-Type": "text/html"}
    return {
        "none": None,
        "get_object": _x("GET", f"{base}/api/items/1?q=x&next=http://a.example/",
                         headers={"Cookie": f"session={_PICKLE}",
                                  "Authorization": f"Bearer {_JWT}"},
                         rheaders={"Content-Type": "application/json"},
                         rbody='{"id": 1, "owner": "alice"}'),
        "get_bad_jwt": _x("GET", f"{base}/api/items/2",
                          headers={"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIi.c2ln"}),
        "get_html": _x("GET", f"{base}/index.html", rheaders=html, rbody="<html>hi</html>"),
        "get_html_https": _x("GET", "https://127.0.0.1:3000/index.html", rheaders=html,
                             rbody="<html>hi</html>"),
        "get_no_media_type": _x("GET", f"{base}/blob", rbody="x"),
        "get_listing": _x("GET", f"{base}/ftp/", rheaders=html,
                          rbody='<html><title>Index of /ftp/</title><a href="a.md">a.md</a>'
                                '<a href="b.bak">b.bak</a><a href="c.kdbx">c.kdbx</a></html>'),
        "get_metrics": _x("GET", f"{base}/metrics", rheaders={"Content-Type": "text/plain"},
                          rbody="# HELP x_total X.\n# TYPE x_total counter\nx_total 1\n"),
        "get_env_file": _x("GET", f"{base}/.env", rheaders={"Content-Type": "text/plain"},
                           rbody="DB_PASSWORD=hunter2\nSECRET_KEY=abc\n"),
        "get_lookup": _x("GET", f"{base}/rest/user/security-question?email=a%40b.c",
                         rheaders={"Content-Type": "application/json"}, rbody="{}"),
        "get_oauth": _x("GET", f"{base}/oauth/authorize?response_type=code&client_id=c"
                               f"&redirect_uri=http://a.example/cb&state=s"),
        "get_ws_cookie": _x("GET", f"{base}/socket", headers={
            "Cookie": "sid=1", "Upgrade": "websocket", "Connection": "Upgrade"}, status=101),
        "get_ws_no_cookie": _x("GET", f"{base}/socket", headers={
            "Upgrade": "websocket", "Connection": "Upgrade"}, status=101),
        "polling": _x("GET", f"{base}/socket.io/?EIO=4&transport=polling&t=abc", rbody="0{}"),
        "polling_cookie": _x("GET", f"{base}/socket.io/?EIO=4&transport=polling&t=abc",
                             headers={"Cookie": "sid=1"}, rbody="0{}"),
        "post_login_form": _x("POST", f"{base}/rest/user/login", body="email=a%40b.c&password=x",
                              headers=form_h, rheaders=html, rbody="<html>ok</html>"),
        "post_login_json_token": _x("POST", f"{base}/rest/user/login",
                                    body='{"email": "a@b.c", "password": "x"}', headers=json_h,
                                    rheaders={"Content-Type": "application/json"},
                                    rbody='{"authentication": {"token": "' + _JWT + '"}}'),
        "post_login_no_user": _x("POST", f"{base}/rest/user/login", body='{"password": "x"}',
                                 headers=json_h),
        "post_register": _x("POST", f"{base}/api/Users/register",
                            body='{"email": "a@b.c", "password": "x"}', headers=json_h,
                            status=201),
        "post_signin_mongo": _x("POST", f"{base}/signin", body='{"username": "a", "password": "x"}',
                                headers=json_h),
        "post_create": _x("POST", f"{base}/api/Feedbacks",
                          body='{"comment": "x", "rating": 5, "price": 3}', headers=json_h,
                          status=201, rheaders={"Content-Type": "application/json"},
                          rbody='{"id": 7, "comment": "x"}'),
        "post_create_form": _x("POST", f"{base}/api/Feedbacks", body="comment=x&rating=5",
                               headers=form_h, status=201),
        "put_update": _x("PUT", f"{base}/api/Products/3",
                         body='{"description": "d", "price": 9, "role": "user"}', headers=json_h),
        "patch_update": _x("PATCH", f"{base}/api/Users/2", body='{"plan": "basic"}',
                           headers=json_h),
        "delete_object": _x("DELETE", f"{base}/api/Products/3"),
        "post_checkout": _x("POST", f"{base}/api/checkout",
                            body='{"paymentId": 1, "deliveryId": 1}', headers=json_h),
        "put_coupon": _x("PUT", f"{base}/rest/basket/1/coupon/ABC", body="{}", headers=json_h),
        "post_2fa_disable": _x("POST", f"{base}/rest/2fa/disable",
                               body='{"password": "x"}', headers=json_h),
        "get_change_password": _x("GET", f"{base}/rest/user/change-password"
                                         f"?current=a&new=b&repeat=b",
                                  headers={"Authorization": f"Bearer {_JWT}"}),
        "post_logout": _x("POST", f"{base}/rest/user/logout", body="{}", headers=json_h),
        "get_offscope": _x("GET", "http://elsewhere.example/api/items/1"),
    }


class _Sessions:
    def __init__(self, identities):
        self._identities = identities

    def identities(self):
        return list(self._identities)


def _session(pid, headers, health="healthy"):
    return SimpleNamespace(principal_id=pid, headers=headers, health=health,
                           name=pid, session_id=pid)


def run_states() -> dict[str, object]:
    from harness.safety_gate import SafetyGate, SafetyGateConfig

    def run(*, writes, ceilings=None, identities=(), in_scope=True):
        cfg = {"active_enabled": True, "allow_mutating_replay": writes,
               "mutating_ceiling_by_check": ceilings or {}}
        return SimpleNamespace(
            scope=SimpleNamespace(in_scope=lambda url, _ok=in_scope: _ok and "elsewhere" not in url),
            gate=SafetyGate(SafetyGateConfig.from_dict(cfg)),
            sessions=_Sessions(identities))

    alice = _session("alice", {"Authorization": f"Bearer {_JWT}"})
    anon = _session("anonymous", {})
    expired = _session("bob", {"Authorization": "Bearer x"}, health="expired")
    return {
        "none": None,
        "ro_noid": run(writes=False),
        "ro_ids": run(writes=False, identities=(alice, anon)),
        "rw_noid": run(writes=True),
        "rw_auth_only": run(writes=True, identities=(alice,)),
        "rw_expired_anon": run(writes=True, identities=(expired, anon)),
        "rw_ids_ceil": run(writes=True, identities=(alice, anon),
                           ceilings={"business_flow": 2, "password_change_session": 2}),
        "rw_ids_low_ceil": run(writes=True, identities=(alice, anon),
                               ceilings={"business_flow": 1, "password_change_session": 1}),
        "out_of_scope": run(writes=True, identities=(alice, anon), in_scope=False),
    }


def configs() -> dict[str, dict]:
    hosts = {"server": {"allowed_hosts": ["127.0.0.1"]}}
    return {
        "default": {**hosts, "validators": {}},
        "off": {**hosts, "validators": {"enabled": False}},
        "active": {**hosts, "validators": {"active_enabled": True}},
        "active_xid": {**hosts, "validators": {
            "active_enabled": True, "allow_mutating_replay": True,
            "cross_identity": {"enabled": True}}},
        "active_xid_put": {**hosts, "validators": {
            "active_enabled": True, "allow_mutating_replay": True,
            "cross_identity": {"enabled": True, "delete_restore_method": "PUT"}}},
        "active_some_off": {**hosts, "validators": {
            "active_enabled": True, "sqlmap": {"enabled": False}, "nosql": {"enabled": False},
            "write_integrity": {"enabled": False}, "browser_xss": {"enabled": False}}},
    }


def _decision_key(d: dict) -> str:
    return "|".join(str(d.get(k)) for k in ("status", "reason_code", "mechanism_id",
                                            "mechanism_version", "finding_class"))


def capability_decisions() -> dict[str, str]:
    from harness.coverage_model_catalog import CHECKS_BY_ID
    from harness.validators.registry import ValidatorRegistry
    out: dict[str, str] = {}
    xs, runs = captures(), run_states()
    for cname, config in configs().items():
        registry = ValidatorRegistry(config)
        # `validator=None`: the registry's own instance. `validator=False`: the
        # coverage drive's "no local leg for this confirmation".
        modes = {"reg": None, "nolocal": False} if cname == "active" else {"reg": None}
        for check_id in sorted(CHECKS_BY_ID):
            check = CHECKS_BY_ID[check_id]
            for xname, exchange in xs.items():
                for rname, run in runs.items():
                    for mname, validator in modes.items():
                        got = registry.capability_for_check(
                            check, exchange.model_copy() if exchange is not None else None,
                            run_context=run, validator=validator)
                        out[f"{cname}|{mname}|{check_id}|{xname}|{rname}"] = _decision_key(got)
    return out


def _pack(data: dict[str, str]) -> dict:
    """Compact form: decisions interned; one row per (config, mode, check, capture)
    holding the decision index for each run state, in `runs` order."""
    runs = list(run_states())
    table: dict[str, int] = {}
    rows: dict[str, list[int]] = {}
    for key, value in data.items():
        row, _, run = key.rpartition("|")
        rows.setdefault(row, [0] * len(runs))[runs.index(run)] = table.setdefault(value, len(table))
    return {"runs": runs, "decisions": list(table),
            "rows": {k: ",".join(map(str, v)) for k, v in rows.items()}}


def _unpack(packed: dict) -> dict[str, str]:
    runs, table = packed["runs"], packed["decisions"]
    return {f"{row}|{run}": table[int(i)] for row, idx in packed["rows"].items()
            for run, i in zip(runs, idx.split(","))}


class ValidatorCapabilityGoldenTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(FIXTURE, encoding="utf-8") as fh:
            cls.golden = _unpack(json.load(fh))
        cls.current = capability_decisions()

    def _diff(self, got: dict, want: dict) -> list[str]:
        keys = sorted(set(got) | set(want))
        return [f"{k}: {want.get(k)!r} -> {got.get(k)!r}" for k in keys
                if got.get(k) != want.get(k)]

    def test_fixture_is_broad(self):
        statuses = {v.split("|")[0] for v in self.golden.values()}
        codes = {v.split("|")[1] for v in self.golden.values()}
        self.assertEqual(statuses, {"ready", "disabled", "unsupported", "needs_prerequisite",
                                    "policy_denied"})
        self.assertGreater(len(codes), 25, sorted(codes))
        self.assertGreater(len(self.golden), 50000)

    def test_capability_decisions_unchanged(self):
        diff = self._diff(self.current, self.golden)
        self.assertEqual(diff[:20], [], f"{len(diff)} capability decisions moved")

    def test_negative_control_detects_a_moved_decision(self):
        """The comparison is live: loosening one readiness rule shows up as a diff."""
        from harness.validators.registry import ValidatorRegistry
        real = ValidatorRegistry.capability_for_check

        def loose(self, check, exchange, **kw):
            got = real(self, check, exchange, **kw)
            if check.id == "WSTG-BUSL-02" and got["reason_code"] == "no_trust_field":
                got = dict(got, status="ready", reason_code="ready")
            return got
        ValidatorRegistry.capability_for_check = loose
        try:
            diff = self._diff(capability_decisions(), self.golden)
        finally:
            ValidatorRegistry.capability_for_check = real
        self.assertTrue(diff)
        self.assertTrue(all("WSTG-BUSL-02" in d for d in diff), diff[:5])


def _record() -> None:
    data = capability_decisions()
    with open(FIXTURE, "w", encoding="utf-8") as fh:
        json.dump(_pack(data), fh, indent=0, sort_keys=True)
        fh.write("\n")
    print(f"recorded {len(data)} decisions to {FIXTURE}")


if __name__ == "__main__":
    if "--record" in sys.argv:
        _record()
    else:
        unittest.main()
