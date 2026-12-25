"""POST /test-plans/{id}/observations -- the Burp plane posts
what it observed, Python judges it with its validator's own judge.

Each migrated capability has: the ported Java-only rule (a unit test on the
pure judge, with a control), and the route path (dispatch -> observation ->
recorded verdict, with a negative control)."""
from __future__ import annotations

import sqlite3
import unittest
from contextlib import closing
from types import SimpleNamespace

from harness import store
from harness.models import HttpExchange, TestPlan

URL = "https://plane-observe.invalid/account"


def _plan(plan_id: str, capability: str, finding_class: str) -> TestPlan:
    return TestPlan(id=plan_id, capability=capability, finding_class=finding_class, category=None,
                    source_exchange_url=URL, execution_plane="burp", source_exchange_hash="hash-obs")


def _runs(plan_id: str):
    with closing(sqlite3.connect(store._DB_PATH)) as conn:
        return conn.execute("SELECT status, confirmed FROM validation_runs WHERE plan_id = ?",
                            (plan_id,)).fetchall()


class FramingJudgeTests(unittest.TestCase):
    """CspClickjackingLogic's parsing rules, now Python's."""

    def judge(self, csp=None, xfo=None):
        from harness.validators.csp_validator import judge_framing
        return judge_framing(csp, xfo)

    def test_any_origin_sources_are_not_protection(self):
        for csp in ("frame-ancestors *", "frame-ancestors https:", "frame-ancestors https://*",
                    "frame-ancestors data:"):
            with self.subTest(csp=csp):
                self.assertTrue(self.judge(csp).vulnerable)

    def test_a_directive_name_inside_another_value_is_not_a_directive(self):
        self.assertTrue(self.judge("report-uri /frame-ancestors/report").vulnerable)

    def test_controls_restrictive_sources_protect(self):
        for csp in ("frame-ancestors 'self'", "frame-ancestors 'none'", "frame-ancestors",
                    "frame-ancestors https://app.example", "frame-ancestors *, frame-ancestors 'self'"):
            with self.subTest(csp=csp):
                self.assertFalse(self.judge(csp).vulnerable)

    def test_x_frame_options(self):
        self.assertFalse(self.judge(None, " DENY ").vulnerable)
        self.assertTrue(self.judge(None, "ALLOW-FROM https://a.example").vulnerable)
        self.assertTrue(self.judge(None, None).vulnerable)
        # An any-origin frame-ancestors overrides a valid X-Frame-Options.
        self.assertTrue(self.judge("frame-ancestors *", "DENY").vulnerable)

    def test_the_local_validator_uses_the_same_judge(self):
        # Caller level: CspValidator's verdict path (no send) on a scheme-only
        # frame-ancestors, which must not read as protection.
        from harness.validators.csp_validator import CspValidator, FetchedHeaders
        def verdict(csp):
            fetched = FetchedHeaders({"Content-Type": "text/html",
                                      "Content-Security-Policy": csp})
            fetched.status, fetched.final_url = 200, URL
            return CspValidator().judge_headers("Clickjacking", HttpExchange(url=URL, method="GET"),
                                                fetched, "burp").status
        self.assertEqual(verdict("frame-ancestors https:"), "confirmed")
        self.assertEqual(verdict("frame-ancestors 'self'"), "not_confirmed")  # control


class InfoDisclosurePatternTests(unittest.TestCase):
    """InfoDisclosureLogic's patterns the Python scan lacked, ported."""

    def names(self, body):
        from harness.error_disclosure import scan_exchange
        return {name for name, _, _ in scan_exchange(SimpleNamespace(
            response_body=body, response_headers={}, response_status=500))}

    def test_ported_patterns_match(self):
        cases = {
            "dotnet_system_frame": "   at System.Data.SqlClient.SqlConnection.OnError(SqlException ex)",
            "php_error": "Warning: include(): failed in C:\\inetpub\\site\\index.php on line 12",
            "node_error": "    at handler (/srv/app/dist/server.ts:41:7)",
            "ruby_stacktrace": "app/models/user.rb:12:in `find_by_token'",
            "sql_error_detail": "You have an error in your SQL syntax; check the manual",
        }
        for name, body in cases.items():
            with self.subTest(name=name):
                self.assertIn(name, self.names(body))

    def test_control_ordinary_content_matches_nothing(self):
        self.assertEqual(self.names("<p>Welcome back. Your order at 10:42 shipped.</p>"), set())

    def test_the_local_validator_reports_a_ported_pattern(self):
        # Caller level: VerboseErrorValidator.validate on an exchange that only a
        # ported (Java-only) pattern recognises; the control body stays negative.
        import asyncio
        from harness.models import Finding
        from harness.validators.verbose_error_validator import VerboseErrorValidator
        finding = Finding(vulnerability_class="Verbose Error", confidence=0.5, severity="low",
                          summary="stack trace", evidence="", suggested_test="", basis="derived")
        def status(body):
            exchange = HttpExchange(url=URL, method="GET", response_status=500, response_body=body)
            return asyncio.run(VerboseErrorValidator().validate(finding, exchange)).status
        self.assertEqual(status("app/models/user.rb:12:in `find_by_token'"), "confirmed")
        self.assertEqual(status("Something went wrong."), "not_confirmed")


class TransportCheckTests(unittest.TestCase):
    """CryptoTransportLogic's rules the Python checks lacked, ported."""

    def test_each_cookie_is_checked_on_its_own(self):
        from harness.validators.crypto_validator import check_cookies
        hardened = "a=1; Secure; HttpOnly; SameSite=Lax"
        self.assertTrue(check_cookies([hardened, "b=2; HttpOnly; SameSite=Lax"]).vulnerable)
        self.assertFalse(check_cookies([hardened, hardened.replace("a=1", "c=3")]).vulnerable)  # control

    def test_a_blank_hsts_is_no_policy(self):
        from harness.validators.crypto_validator import check_hsts
        self.assertTrue(check_hsts("https", "  ").vulnerable)
        self.assertFalse(check_hsts("https", "max-age=31536000").vulnerable)  # control

    def test_cleartext_credentials_raise_severity(self):
        from harness.validators.crypto_validator import check_cleartext
        self.assertEqual(check_cleartext("http", True).severity, "high")
        self.assertEqual(check_cleartext("http", False).severity, "medium")

    def test_the_local_validator_reads_each_joined_cookie(self):
        # Caller level: the capture joins two Set-Cookie headers with a newline;
        # the hardened first cookie must not hide the second's missing Secure.
        import asyncio
        from harness.models import Finding
        from harness.validators.crypto_validator import CryptoValidator
        finding = Finding(vulnerability_class="Weak Crypto", confidence=0.5, severity="low",
                          summary="", evidence="", suggested_test="", basis="derived")
        def verdict(cookies):
            exchange = HttpExchange(url="http://plane-observe.invalid/", method="GET", response_status=200,
                                    response_headers={"Set-Cookie": cookies})
            async def go():  # plain HTTP: no TLS socket; the no-run guard needs a run
                from harness.run_context import RunContext
                async with RunContext.create(allowed_hosts=["plane-observe.invalid"]) as run:
                    validator = CryptoValidator(allowed_hosts=["plane-observe.invalid"])
                    validator.run_context = run
                    return await validator.validate(finding, exchange)
            return asyncio.run(go()).summary
        hardened = "a=1; Secure; HttpOnly; SameSite=Lax"
        self.assertIn("Cookie Attributes", verdict(hardened + "\nb=2; HttpOnly; SameSite=Lax"))
        self.assertNotIn("Cookie Attributes", verdict(hardened + "\n" + hardened.replace("a=1", "c=3")))


class CachePoisoningJudgeTests(unittest.TestCase):
    """WebCachePoisoningLogic's rules the Python judge lacked, ported."""

    def test_a_cache_hit_indicator_makes_persistence_critical(self):
        from harness.validators.web_cache_poisoning_validator import judge_unkeyed_header, looks_cached
        self.assertTrue(looks_cached("HIT", None))
        self.assertTrue(looks_cached(None, "12"))
        self.assertFalse(looks_cached("MISS", "0"))
        self.assertFalse(looks_cached(None, "soon"))
        self.assertEqual(judge_unkeyed_header("m", True, True, "HIT", None).severity, "critical")
        self.assertEqual(judge_unkeyed_header("m", True, True, "MISS", None).severity, "high")

    def test_persistence_counts_without_probe_reflection(self):
        from harness.validators.web_cache_poisoning_validator import judge_unkeyed_header
        self.assertTrue(judge_unkeyed_header("m", False, True).vulnerable)
        self.assertFalse(judge_unkeyed_header("m", False, False).vulnerable)  # control
        self.assertTrue(judge_unkeyed_header("m", True, False).vulnerable)   # reflected only


class HeaderInjectionJudgeTests(unittest.TestCase):
    """HeaderInjectionLogic's rules the Python judge lacked, ported."""

    def judge(self, baseline=False, value=None):
        from harness.validators.header_injection_validator import judge_header_probe
        return judge_header_probe("next", "X-Probe", "injected", baseline, value)

    def test_a_baseline_marker_proves_nothing(self):
        result = self.judge(baseline=True, value="injected")
        self.assertFalse(result.vulnerable)
        self.assertFalse(result.checked)

    def test_the_injected_value_is_compared_trimmed(self):
        self.assertTrue(self.judge(value=" injected ").vulnerable)
        self.assertFalse(self.judge(value="injected-other").vulnerable)  # control
        self.assertFalse(self.judge(value=None).vulnerable)               # control


class OpenRedirectJudgeTests(unittest.TestCase):
    """OpenRedirectLogic's rules, judged by open_redirect_validator.judge_redirect_response."""

    def judge(self, status, location):
        from harness.validators.open_redirect_validator import judge_redirect_response
        return judge_redirect_response(status, location, URL, "probe.example")

    def test_a_redirect_without_location_has_nothing_to_judge(self):
        self.assertEqual(self.judge(302, ""), "no_location")
        self.assertEqual(self.judge(200, ""), "rejected")             # control: not a redirect

    def test_the_parsed_destination_host_confirms_ignoring_case(self):
        self.assertEqual(self.judge(302, " HTTPS://Probe.Example/proof "), "confirmed")
        self.assertEqual(self.judge(302, "https://evil.example/?u=probe.example"), "candidate")  # control

    def test_the_probe_host_on_a_non_redirect_status_is_a_candidate(self):
        self.assertEqual(self.judge(200, "https://probe.example/proof"), "candidate")
        self.assertEqual(self.judge(302, "/home"), "rejected")       # control


class CsrfJudgeTests(unittest.TestCase):
    """CsrfLogic.evaluate/readBack/preflight rules, now Python's."""

    def probe(self, **kw):
        from harness.validators.csrf_validator import CsrfProbe, CsrfReadBack
        shown = CsrfReadBack("/profile", "display_name", 200, False, 200, True, 200, True)
        args = dict(method="POST", cookie_auth_present=True, token_found=True, original_status=200,
                    forged_status=200, anonymous_status=403, read_back=shown)
        args.update(kw)
        return CsrfProbe(**args)

    def status(self, **kw):
        from harness.validators.csrf_validator import judge_csrf_probe
        return judge_csrf_probe(self.probe(**kw)).status

    def test_confirmation_needs_every_condition(self):
        self.assertEqual(self.status(), "confirmed")
        self.assertEqual(self.status(original_status=201, forged_status=204), "confirmed")  # any 2xx pair
        self.assertEqual(self.status(method="GET"), "invalid")
        self.assertEqual(self.status(cookie_auth_present=False), "rejected")
        self.assertEqual(self.status(token_found=False), "supported")
        self.assertEqual(self.status(forged_status=-1), "supported")         # removal probe not run
        self.assertEqual(self.status(forged_status=403), "rejected")         # token checked
        self.assertEqual(self.status(original_status=403, forged_status=403), "invalid")  # repeated refusal
        self.assertEqual(self.status(anonymous_status=-1), "supported")      # no no-cookie control
        self.assertEqual(self.status(anonymous_status=200), "rejected")      # not gated on the session
        self.assertEqual(self.status(anonymous_status=500), "supported")     # not a clean refusal
        self.assertEqual(self.status(read_back=None), "supported")           # a 2xx is not a change

    def test_the_read_back_needs_absent_before_and_two_reads_after(self):
        from harness.validators.csrf_validator import CsrfReadBack
        self.assertTrue(CsrfReadBack("/p", "f", 200, False, 200, True, 204, True).shows_change())  # control
        for rb in (CsrfReadBack("/p", "f", 200, False, 200, True, 200, False),   # one-shot flash
                   CsrfReadBack("/p", "f", 200, True, 200, True, 200, True),     # marker already there
                   CsrfReadBack("/p", "f", 403, False, 200, True, 200, True),    # before refused
                   CsrfReadBack("/p", "f", 200, False, 500, True, 200, True),    # after failed
                   CsrfReadBack("/p", "f", 200, False, 200, True, 302, True)):   # again redirected
            with self.subTest(rb=rb):
                self.assertFalse(rb.shows_change())
        self.assertIn("again status=200 (marker absent)",
                      CsrfReadBack("/p", "f", 200, False, 200, True, 200, False).describe())

    def test_a_preflighted_request_is_at_most_supported(self):
        from harness.validators.csrf_validator import judge_csrf_probe, preflight_reason
        json = preflight_reason("POST", "application/json; charset=utf-8")
        self.assertIn("application/json", json)
        capped = judge_csrf_probe(self.probe(preflight=json))
        self.assertEqual(capped.status, "supported")
        self.assertLessEqual(capped.confidence, 0.5)
        self.assertIn("preflight needed", capped.detail)
        self.assertEqual(self.status(preflight=json, forged_status=403), "rejected")       # refusals unchanged
        self.assertEqual(self.status(preflight=json, anonymous_status=200), "rejected")
        self.assertEqual(self.status(preflight=None), "confirmed")                         # control

    def test_preflight_reasons(self):
        from harness.validators.csrf_validator import preflight_reason
        for method, ct in (("POST", None), ("POST", "application/x-www-form-urlencoded"),
                           ("post", "multipart/form-data; boundary=x"), ("POST", "Text/Plain;charset=UTF-8"),
                           ("GET", "application/json")):
            with self.subTest(method=method, ct=ct):
                self.assertIsNone(preflight_reason(method, ct))
        self.assertIsNotNone(preflight_reason("POST", "text/plainx"))   # an essence match, not a prefix
        self.assertIn("PUT", preflight_reason("PUT", "application/x-www-form-urlencoded"))

    def test_a_samesite_session_cookie_mitigates(self):
        """The local validator's SameSite rule, now applied to the plane probe too."""
        from harness.validators.csrf_validator import session_cookie_samesite
        self.assertEqual(self.status(samesite="Lax"), "rejected")
        self.assertEqual(self.status(samesite="None"), "confirmed")                        # control
        self.assertEqual(session_cookie_samesite(["theme=dark; SameSite=Strict",
                                                  "sessionid=x; Path=/; SameSite=Lax"]), "Lax")
        self.assertIsNone(session_cookie_samesite(["theme=dark; SameSite=Strict"]))       # control


class SstiJudgeTests(unittest.TestCase):
    """SstiPayloadLogic's rules, now Python's: the nonce-wrapped product is the proof."""

    def test_only_the_legs_own_probe_shape_has_a_marker(self):
        from harness.validators.ssti_validator import evaluated_marker
        self.assertEqual(evaluated_marker("a1b2c3{{89*97}}a1b2c3"), "a1b2c38633a1b2c3")
        self.assertEqual(evaluated_marker("a1b2c3<%= 89*97 %>a1b2c3"), "a1b2c38633a1b2c3")
        self.assertIsNone(evaluated_marker("{{7*13}}"))                          # control: Java's old probe
        self.assertIsNone(evaluated_marker("a1b2c3{{89*97}}zzzzzz"))             # control: boundaries differ

    def test_the_raw_payload_surviving_makes_it_a_candidate(self):
        from harness.validators.ssti_validator import judge_ssti_probe
        self.assertEqual(judge_ssti_probe(True, True), "candidate")
        self.assertEqual(judge_ssti_probe(True, False), "confirmed")             # control
        self.assertEqual(judge_ssti_probe(False, True), "rejected")


class NoSqlJudgeTests(unittest.TestCase):
    """NoSqlInjectionLogic's rules (the Python leg had neither), ported."""

    def judge(self, baseline, status, body=""):
        from harness.validators.nosql_validator import judge_operator_probe
        return judge_operator_probe(baseline, status, body)

    def test_a_driver_error_signature_is_evidence(self):
        self.assertEqual(self.judge(200, 500, "MongoError: unknown operator: $ne"), ("error", "mongoerror"))
        self.assertEqual(self.judge(200, 500, "Internal Server Error"), ("rejected", ""))       # control

    def test_a_denied_request_turned_success_is_a_flip(self):
        self.assertEqual(self.judge(401, 200)[0], "flip")
        self.assertEqual(self.judge(200, 200)[0], "rejected")                                    # control
        self.assertEqual(self.judge(401, 302)[0], "rejected")                                    # control

    def test_no_response_is_not_a_negative(self):
        self.assertEqual(self.judge(200, None)[0], "no_response")
        self.assertEqual(self.judge(200, -1)[0], "no_response")


class SleepTimingJudgeTests(unittest.TestCase):
    """CommandInjectionTimingLogic's differential rule (the Python leg had none), ported."""

    def judge(self, baseline, short, long):
        from harness.validators.command_injection_validator import judge_sleep_timing
        return judge_sleep_timing(baseline, short, long, 2, 6)

    def test_a_delta_tracking_the_requested_difference_is_timing(self):
        self.assertEqual(self.judge(100, 2100, 6100), "timing")
        self.assertEqual(self.judge(100, 6100, 6200), "slow")       # control: delta does not track
        self.assertEqual(self.judge(100, 150, 4200), "rejected")    # control: short not slower

    def test_the_bounds_are_the_java_ones(self):
        self.assertEqual(self.judge(0, 801, 2401 + 2000), "timing")     # 0.4x sleep, 0.5x delta
        self.assertEqual(self.judge(0, 800, 6000), "rejected")          # control: not > 0.4x of 2s
        self.assertEqual(self.judge(0, 1000, 11001), "slow")            # control: delta > 2.5x


class CorsOriginJudgeTests(unittest.TestCase):
    """cors_validator.judge_origin_response: the one rule the local probe and the plane share."""
    ORIGIN = "https://probe.example"

    def judge(self, acao, acac=None):
        from harness.validators.cors_validator import judge_origin_response
        return judge_origin_response(self.ORIGIN, acao, acac)

    def test_a_reflected_origin_is_vulnerable_with_or_without_credentials(self):
        self.assertTrue(self.judge(" HTTPS://Probe.Example ", "true").vulnerable)
        self.assertTrue(self.judge(self.ORIGIN).vulnerable)
        self.assertFalse(self.judge("https://app.example", "true").vulnerable)   # control: another origin
        self.assertFalse(self.judge(None, "true").vulnerable)                    # control: absent

    def test_a_wildcard_is_informational_even_with_credentials(self):
        # Java's CorsMisconfigLogic called *+credentials "supported"; browsers
        # refuse that combination for credentialed reads.
        judged = self.judge("*", "true")
        self.assertEqual((judged.vulnerable, judged.test_name), (False, "Wildcard Origin + Credentials"))
        self.assertEqual(self.judge("*").test_name, "Wildcard Origin")


class ForgedTokenJudgeTests(unittest.TestCase):
    """The former JwtForgeryLogic.evaluate rules, now jwt_forge_validator.judge_forged_token."""
    BODY = '{"account":"synthetic"}'

    def judge(self, forged_status, forged_body, no_token, original_len=None, forged_len=None):
        from harness.validators.jwt_forge_validator import judge_forged_token
        original_len = len(self.BODY) if original_len is None else original_len
        forged_len = len(forged_body) if forged_len is None else forged_len
        return judge_forged_token("alg:none", 200, original_len, (forged_status, forged_body), forged_len, no_token)[0]

    def test_accepted_with_the_original_shape_on_a_gated_resource_is_confirmed(self):
        self.assertEqual(self.judge(200, self.BODY, (401, "unauthorized")), "confirmed")
        self.assertEqual(self.judge(200, self.BODY, (401, ""), original_len=1000), "supported")  # control: shape

    def test_a_refused_or_empty_answer_is_a_refusal(self):
        self.assertEqual(self.judge(401, "unauthorized", None), "rejected")
        self.assertEqual(self.judge(200, "{}", None), "rejected")                # empty collection: not accepted
        self.assertEqual(self.judge(200, '<form><input type="password" name="pw"></form>', None), "rejected")

    def test_the_no_token_control_decides(self):
        self.assertEqual(self.judge(200, self.BODY, (200, self.BODY)), "rejected")    # Public resource
        self.assertEqual(self.judge(200, self.BODY, (502, "bad gateway")), "supported")  # not a clean refusal
        self.assertEqual(self.judge(200, self.BODY, (200, "")), "confirmed")         # 2xx, empty: a refusal
        # Java said "supported" for a control never sent; the arm now always sends it, so an
        # unanswered control leaves the forged acceptance unexplained.
        self.assertEqual(self.judge(200, self.BODY, (None, "")), "inconclusive")
        self.assertEqual(self.judge(200, self.BODY, None), "inconclusive")


class ReflectionContextJudgeTests(unittest.TestCase):
    """The former XssPayloadLogicTest (Burp extension), now validators.reflection_context."""
    TAG, JS, ATTR, ECHO = '"><script>__C__</script>', "'-__C__-'", '"onmouseover="__C__', "__C__"

    def classify(self, template, body, canary="ABC123"):
        from harness.validators.reflection_context import classify
        return classify(template, canary, body)

    def js(self, body):
        return self.classify(self.JS, body)

    def test_the_java_templates_are_the_ones_judged(self):
        # XssPayloads.java (payload selection stays in Java) sends exactly these templates.
        import json
        import re
        from pathlib import Path
        from harness.validators.reflection_context import PAYLOAD_CONTEXTS
        java = (Path(__file__).resolve().parents[1] / "burp-extension/src/main/java/com/harness/llm/logic/"
                "XssPayloads.java").read_text(encoding="utf-8")
        block = java[java.index("TEMPLATES = List.of("):]
        block = block[:block.index(");")]
        templates = [json.loads(lit) for lit in re.findall(r'"(?:[^"\\]|\\.)*"', block)]
        self.assertEqual(templates, list(PAYLOAD_CONTEXTS))

    def test_raw_tag_breakout_is_confirmed_encoded_is_only_echo(self):
        self.assertEqual(self.classify(self.TAG, '<html>"><script>ABC123</script></html>'), "confirmed")
        self.assertEqual(self.classify(self.TAG, "&quot;&gt;&lt;script&gt;ABC123&lt;/script&gt;"), "supported")
        self.assertEqual(self.classify(self.TAG, "<html>no match here</html>"), "rejected")
        self.assertEqual(self.classify(self.TAG, None), "rejected")
        self.assertEqual(self.classify(self.TAG, '"><script></script>', canary=""), "rejected")

    def test_plain_echo_never_confirms(self):
        self.assertEqual(self.classify(self.ECHO, "<div>ABC123</div>"), "supported")
        self.assertEqual(self.classify("unknown __C__ <script>", "unknown ABC123 <script>"), "supported")

    def test_js_string_breakout(self):
        self.assertEqual(self.js("<script>var x=''-ABC123-'';</script>"), "confirmed")
        # The payload as a whole literal, or after an escaped quote, is just a string.
        self.assertEqual(self.js("<script>var x='-ABC123-'</script>"), "supported")
        self.assertEqual(self.js("<script>var x='a\\'-ABC123-'</script>"), "supported")

    def test_r28_inert_positions(self):
        self.assertEqual(self.classify(self.TAG, "<script>console.log('ordinary application script');</script>"),
                         "rejected")
        self.assertEqual(self.classify(self.TAG, '<textarea>"><script>ABC123</script></textarea>'), "supported")
        self.assertEqual(self.classify(self.TAG, '<!-- q="><script>ABC123</script> -->'), "supported")
        self.assertEqual(self.classify(self.TAG, '<input value=\'"><script>ABC123</script>\'>'), "supported")
        self.assertEqual(self.classify(self.ATTR, '<p>"onmouseover="ABC123</p>'), "supported")

    def test_attribute_breakouts_and_a_later_executable_occurrence(self):
        self.assertEqual(self.classify(self.TAG, '<input value=""><script>ABC123</script>">'), "confirmed")
        self.assertEqual(self.classify(self.ATTR, '<input value=""onmouseover="ABC123">'), "confirmed")
        self.assertEqual(self.classify(self.TAG, '<title>"><script>ABC123</script></title>'
                                                 '<p>"><script>ABC123</script></p>'), "confirmed")

    def test_n4_event_handler_and_javascript_url_strings_confirm(self):
        for body in ('<button onclick="track(\'\'-ABC123-\'\')">Go</button>',
                     '<body ONLOAD="init(\'\'-ABC123-\'\')">',
                     "<button onclick=track(''-ABC123-'')>Go</button>",
                     '<button onclick="track(&#39;\'-ABC123-\'&#39;)">',
                     '<button onclick="track(&apos;\'-ABC123-\'&apos;)">',
                     '<a href="javascript:go(\'\'-ABC123-\'\')">Go</a>',
                     '<a href=" \tJava&#x0A;Script:go(\'\'-ABC123-\'\')">Go</a>',
                     '<a href="javascript:go(%27\'-ABC123-\'%27)">Go</a>',
                     '<iframe src="javascript:go(\'\'-ABC123-\'\')"></iframe>',
                     '<form action="javascript:go(\'\'-ABC123-\'\')"></form>'):
            with self.subTest(body=body):
                self.assertEqual(self.js(body), "confirmed")

    def test_n4_inert_contexts_stay_unconfirmed(self):
        for body in ("<p>''-ABC123-''</p>",
                     '<input value="\'\'-ABC123-\'\'">',
                     '<button title="track(\'\'-ABC123-\'\')">',
                     '<a href="/go?q=\'\'-ABC123-\'\'">',
                     '<img src="javascript:go(\'\'-ABC123-\'\')">',
                     "<button onclick='track(''-ABC123-'')'>",
                     '<button onclick="track(&quot;\'-ABC123-\'&quot;)">',
                     '</button onclick="track(\'\'-ABC123-\'\')">',
                     '<!-- <button onclick="track(\'\'-ABC123-\'\')"> -->',
                     '<textarea><b onclick="t(\'\'-ABC123-\'\')"></textarea>',
                     '<button onclick="track(\'" data-x="\'-ABC123-\'\')">',
                     '<button onclick="track(\'\'-ABC123" x="-\'\')">'):
            with self.subTest(body=body):
                self.assertNotEqual(self.js(body), "confirmed")

    def test_n4_character_references_decode_as_a_parser_does(self):
        from harness.validators.reflection_context import decode_character_references as decode
        for raw, expected in (("&#39;", "'"), ("&#x27;", "'"), ("&#39x", "'x"), ("&apos;", "'"), ("&quot;", '"'),
                              ("&quot)", '")'), ("&quotx", "&quotx"), ("&quot=", "&quot="), ("&apos", "&apos"),
                              ("&#0;", "\ufffd"), ("&#x110000;", "\ufffd"), ("&#;", "&#;"),
                              ("&unknown;", "&unknown;"), ("&amp;#39;", "&#39;")):
            with self.subTest(raw=raw):
                self.assertEqual(decode(raw), expected)

    def test_n4_javascript_url_source(self):
        from harness.validators.reflection_context import javascript_url_source as source
        self.assertEqual(source("javascript:go()"), "go()")
        self.assertEqual(source(" \tJava\nScript:go()"), "go()")
        self.assertEqual(source("JAVASCRIPT:%27"), "'")
        self.assertEqual(source("javascript:%zz"), "%zz")
        for value in ("/go?x", "vbscript:x", "javascript go", "%6Aavascript:x", None):
            with self.subTest(value=value):
                self.assertIsNone(source(value))

    def test_q5_script_types_the_browser_runs(self):
        from harness.validators.reflection_context import runs_as_script as runs
        for attrs in ({}, {"type": ""}, {"type": "text/javascript"}, {"type": " \tText/JavaScript\n"},
                      {"type": "application/ecmascript"}, {"type": "text/javascript1.5"}, {"type": "MODULE"},
                      {"type": "text&#47;javascript"}, {"language": ""}, {"language": "JavaScript"},
                      {"type": "", "language": "vbscript"}):
            with self.subTest(attrs=attrs):
                self.assertTrue(runs(attrs))
        for attrs in ({"type": "text/template"}, {"type": "application/json"}, {"type": "application/ld+json"},
                      {"type": "importmap"}, {"type": "speculationrules"}, {"type": "text/babel"},
                      {"type": "text/javascript; charset=utf-8"}, {"type": " "}, {"type": "text/java\u017fcript"},
                      {"type": "text/template", "language": "javascript"}, {"language": "vbscript"}):
            with self.subTest(attrs=attrs):
                self.assertFalse(runs(attrs))

    def test_q5_data_block_scripts_do_not_confirm(self):
        for body in ("<script type=\"text/template\">var q=''-ABC123-'';</script>",
                     "<script type=text/template>var q=''-ABC123-'';</script>",
                     "<SCRIPT TYPE='application/json'>{\"q\":''-ABC123-''}</SCRIPT>",
                     "<script type=\"text/template\" type=\"text/javascript\">var q=''-ABC123-'';</script>"):
            with self.subTest(body=body):
                self.assertNotEqual(self.js(body), "confirmed")
        self.assertEqual(self.js("<script type=\"module\">var q=''-ABC123-'';</script>"), "confirmed")
        self.assertEqual(self.js("<script type=\"text/template\"></script><script>var q=''-ABC123-'';</script>"),
                         "confirmed")

    def test_q5_template_content_is_inert_until_it_closes(self):
        for template, body in (
                (self.JS, "<template><script>var q=''-ABC123-'';</script></template>"),
                (self.JS, "<template><button onclick=\"track(''-ABC123-'')\">Go</button></template>"),
                (self.JS, "<template><a href=\"javascript:go(''-ABC123-'')\">x</a></template>"),
                (self.JS, "<TEMPLATE id=t><template></template><script>var q=''-ABC123-'';</script></TEMPLATE>"),
                (self.TAG, '<template><div title=""><script>ABC123</script>"></div></template>'),
                (self.ATTR, '<template><div title=""onmouseover="ABC123"></div></template>')):
            with self.subTest(body=body):
                self.assertNotEqual(self.classify(template, body), "confirmed")
        for template, body in (
                (self.JS, "<template><p>row</p></template><script>var q=''-ABC123-'';</script>"),
                (self.JS, "</template><template></template><script>var q=''-ABC123-'';</script>"),
                (self.JS, "<script>var t='<template>';var q=''-ABC123-'';</script>"),
                (self.TAG, '<template></template><div title=""><script>ABC123</script>"></div>')):
            with self.subTest(body=body):
                self.assertEqual(self.classify(template, body), "confirmed")


ACCOUNT = '{"account":"synthetic"}'


def _send(variant, status, body=ACCOUNT):
    return {"variant": variant, "status_code": status, "body_length": len(body), "body": body}


# The observations the Java arm posts for its end-to-end tests
# (ValidationExecutor{Soundness,Residuals,RoundThree}Test), with the verdict each
# test used to assert from Java. name -> (observation, expected status).
JWT_SCENARIOS = {
    "token gated": ({"alg_none": _send("alg:none", 200), "no_token": _send("no token", 401, "unauthorized"),
                     "garbled": _send("garbled signature", 200)}, "confirmed"),
    "public": ({"alg_none": _send("alg:none", 200), "no_token": _send("no token", 200),
                "garbled": _send("garbled signature", 200)}, "rejected"),
    "verified": ({"alg_none": _send("alg:none", 401, "unauthorized"),
                  "garbled": _send("garbled signature", 401, "unauthorized"), "token_alone_status": 200}, "rejected"),
    "needs the session": ({"alg_none": _send("alg:none", 401, "unauthorized"),
                           "garbled": _send("garbled signature", 401, "unauthorized"),
                           "token_alone_status": 401}, "inconclusive"),
    "kept cookie, verified": ({"alg_none": _send("alg:none", 401, "unauthorized"),
                               "garbled": _send("garbled signature", 401, "unauthorized"), "token_alone_status": 401,
                               "kept_cookie_names": ["tenant"], "token_with_kept_status": 200,
                               "kept_forged": _send("garbled signature, with the kept cookies", 401, "unauthorized")},
                              "rejected"),
    "kept cookie, unverified": ({"alg_none": _send("alg:none", 401, "unauthorized"),
                                 "garbled": _send("garbled signature", 401, "unauthorized"), "token_alone_status": 401,
                                 "kept_cookie_names": ["tenant"], "token_with_kept_status": 200,
                                 "kept_forged": _send("alg:none, with the kept cookies", 200),
                                 "kept_no_token": _send("kept cookies alone", 401, "unauthorized")}, "supported"),
    "kept cookie, still refused": ({"alg_none": _send("alg:none", 401, "unauthorized"),
                                    "garbled": _send("garbled signature", 401, "unauthorized"),
                                    "token_alone_status": 401, "kept_cookie_names": ["tenant"],
                                    "token_with_kept_status": 401}, "inconclusive"),
    "kept cookie, kept alone accepted": ({"alg_none": _send("alg:none", 401, "unauthorized"),
                                          "garbled": _send("garbled signature", 401, "unauthorized"),
                                          "token_alone_status": 401, "kept_cookie_names": ["tenant"],
                                          "token_with_kept_status": 200,
                                          "kept_forged": _send("alg:none, with the kept cookies", 200),
                                          "kept_no_token": _send("kept cookies alone", 200)}, "rejected"),
    "garbled accepted only": ({"alg_none": _send("alg:none", 401, "unauthorized"),
                               "garbled": _send("garbled signature", 200),
                               "no_token": _send("no token", 401, "unauthorized")}, "confirmed"),
    "garbled unanswered": ({"alg_none": _send("alg:none", 401, "unauthorized"),
                            "garbled": _send("garbled signature", -1, "")}, "inconclusive"),
    "no carrier": ({"carrier": ""}, "invalid"),
}


XSS_TEMPLATES = ('"><script>__C__</script>', "'-__C__-'", '"onmouseover="__C__', "__C__")


def _xss_probes(page, parameter="q"):
    """The observation the Java reflection arm posts when every probe of `parameter`
    is answered by page(rendered payload) (None = no response)."""
    probes = []
    for n, template in enumerate(XSS_TEMPLATES):
        canary = f"LLMHARNESS_{n:012x}"
        body = page(template.replace("__C__", canary))
        echoed = body is not None and canary in body
        probes.append({"parameter": parameter, "template": template, "canary": canary,
                       "response_received": body is not None, "canary_in_body": echoed,
                       "body": body if echoed else ""})
    return probes


def _echo(before, after, encode=False):
    def page(rendered):
        if encode:  # HTML-encodes & < > " but not the single quote, as many templates do
            rendered = (rendered.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                        .replace('"', "&quot;"))
        return f"<html><body>{before}{rendered}{after}</body></html>"
    return page


# The pages the Java arm's end-to-end tests (ValidationExecutor*Test) serve,
# with the verdict each test used to assert from Java.
# name -> (page(rendered payload), expected status).
XSS_SCENARIOS = {
    "ordinary script": (lambda r: "<script>console.log('ordinary application script');</script>", "rejected"),
    "plain page": (lambda r: "same response content", "rejected"),
    "raw in html text": (_echo("<p>Results for ", "</p>"), "confirmed"),
    "raw in textarea": (_echo("<textarea>", "</textarea>"), "supported"),
    "event handler string": (_echo("<button onclick=\"track('", "')\">Go</button>", True), "confirmed"),
    "javascript url string": (_echo("<a href=\"javascript:go('", "')\">Go</a>", True), "confirmed"),
    "text node": (_echo("<p>Results for ", "</p>", True), "supported"),
    "plain attribute": (_echo("<input name=\"q\" value=\"", "\">", True), "supported"),
    "single-quoted handler": (_echo("<button onclick='track(\"", "\")'>Go</button>", True), "supported"),
    "ordinary link": (_echo("<a href=\"/go?q='", "'\">Go</a>", True), "supported"),
    "template script type": (_echo("<script type=\"text/template\">var q='", "';</script>", True), "supported"),
    "json script type": (_echo("<script type='application/json'>{\"q\": '", "'}</script>", True), "supported"),
    "script inside template": (_echo("<template><script>var q='", "';</script></template>", True), "supported"),
    "handler inside template": (_echo("<template><button onclick=\"track('", "')\">Go</button></template>", True),
                                "supported"),
    "plain script": (_echo("<script>var q='", "';</script>", True), "confirmed"),
    "text/javascript type": (_echo("<script type=\"text/javascript\">var q='", "';</script>", True), "confirmed"),
    "module type": (_echo("<script type=module>var q='", "';</script>", True), "confirmed"),
    "script after template": (_echo("<template><p>row</p></template><script>var q='", "';</script>", True),
                              "confirmed"),
}


class ObservationRouteTests(unittest.TestCase):
    def setUp(self):
        from harness.test_pairing_contract import PairingCallerTests
        fixture = PairingCallerTests("test_health_is_liveness_and_pairing_requires_credential")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.server = fixture.server
        self.client = fixture.client
        self.client.headers.update(fixture.auth)
        self.server.orchestrator.validator_registry = SimpleNamespace(active_enabled=False)
        self.server.orchestrator.config = {"runs": {}}

    def _dispatch(self, plan_id: str) -> str:
        reply = self.client.post(f"/test-plans/{plan_id}/dispatch", json={"source_exchange_hash": "hash-obs"})
        self.assertEqual(reply.status_code, 200, reply.text)
        return reply.json()["dispatch_nonce"]

    def _observe(self, plan_id: str, capability: str, nonce: str, **observation):
        body = {"dispatch_nonce": nonce, "executor": f"burp:{capability}",
                "source_exchange_hash": "hash-obs", **observation}
        return self.client.post(f"/test-plans/{plan_id}/observations", json=body)

    def _run(self, plan_id, capability, finding_class, **observation):
        store.persist_retry_plan(_plan(plan_id, capability, finding_class))
        return self._observe(plan_id, capability, self._dispatch(plan_id), **observation)

    # -- csp_clickjacking_validation ------------------------------------------
    CSP = "csp_clickjacking_validation"

    def _csp(self, plan_id, csp=None, status=200, content_type="text/html; charset=utf-8", xfo=None):
        return self._run(plan_id, self.CSP, "Clickjacking", csp_clickjacking={
            "response_status": status, "content_type": content_type,
            "content_security_policy": csp, "x_frame_options": xfo})

    def test_csp_exposure_is_recorded_as_supported_evidence(self):
        reply = self._csp("csp-1", csp="frame-ancestors https:")
        self.assertEqual(reply.status_code, 200, reply.text)
        body = reply.json()
        self.assertEqual((body["status"], body["confirmed"], body["accepted"]), ("supported", False, True))
        self.assertIn("frame-ancestors", body["summary"])
        self.assertEqual(_runs("csp-1"), [("supported", 0)])
        self.assertEqual(store.get_test_plan("csp-1")["status"], "supported")

    def test_csp_restrictive_framing_is_rejected(self):
        body = self._csp("csp-2", csp="frame-ancestors 'self'").json()
        self.assertEqual((body["status"], body["confirmed"]), ("rejected", False))
        self.assertEqual(_runs("csp-2"), [("rejected", 0)])

    def test_csp_non_document_is_not_applicable(self):
        self.assertEqual(self._csp("csp-3", content_type="application/json").json()["status"], "invalid")
        self.assertEqual(self._csp("csp-4", status=None).json()["status"], "inconclusive")

    # -- info_disclosure_scan ---------------------------------------------------
    INFO = "info_disclosure_scan"

    def _info(self, plan_id, body, finding_class="Verbose Error"):
        return self._run(plan_id, self.INFO, finding_class, info_disclosure={
            "response_status": 500, "response_headers": {"Content-Type": "text/html"},
            "response_body": body})

    def test_a_stack_trace_is_recorded_as_supported_evidence(self):
        body = self._info("info-1", "Traceback (most recent call last):\n  boom").json()
        self.assertEqual((body["status"], body["confirmed"]), ("supported", False))
        self.assertIn("python_traceback", body["evidence"])
        self.assertEqual(_runs("info-1"), [("supported", 0)])

    def test_no_trace_on_an_error_claim_is_rejected(self):
        self.assertEqual(self._info("info-2", "<p>Something went wrong.</p>").json()["status"], "rejected")

    def test_no_trace_on_a_data_exposure_claim_is_inconclusive(self):
        # Python's rule: a stack-trace scan cannot refute a claim about served data.
        reply = self._info("info-3", "<p>ok</p>", finding_class="Information Disclosure")
        self.assertEqual(reply.json()["status"], "inconclusive")

    def test_another_capabilitys_observation_is_refused(self):
        reply = self._run("info-4", self.INFO, "Verbose Error",
                          csp_clickjacking={"response_status": 200, "content_type": "text/html"})
        self.assertEqual((reply.status_code, reply.json()["detail"]["reason"]), (422, "observation_mismatch"))

    # -- crypto_transport_validation ---------------------------------------------
    CRYPTO = "crypto_transport_validation"

    def _crypto(self, plan_id, **obs):
        return self._run(plan_id, self.CRYPTO, "Weak Crypto", crypto_transport=obs)

    def test_cleartext_credentials_are_recorded_as_supported_evidence(self):
        body = self._crypto("crypto-1", scheme="http", request_carries_credentials=True).json()
        self.assertEqual((body["status"], body["confirmed"]), ("supported", False))
        self.assertIn("credentials", body["summary"])
        self.assertEqual(_runs("crypto-1"), [("supported", 0)])

    def test_hardened_https_is_rejected(self):
        body = self._crypto("crypto-2", scheme="https", strict_transport_security="max-age=31536000",
                            set_cookies=["s=1; Secure; HttpOnly; SameSite=Strict"]).json()
        self.assertEqual(body["status"], "rejected")
        body = self._crypto("crypto-3", scheme="https", strict_transport_security="max-age=31536000",
                            set_cookies=["s=1; HttpOnly; SameSite=Strict"]).json()
        self.assertEqual(body["status"], "supported")  # control: one gap is enough

    # -- web_cache_poisoning_detection --------------------------------------------
    CACHE = "web_cache_poisoning_detection"

    def _cache(self, plan_id, **obs):
        return self._run(plan_id, self.CACHE, "Web Cache Poisoning",
                         web_cache_poisoning={"marker": "harness-cache-probe.example", "probe_received": True,
                                              "followup_received": True, **obs})

    def test_a_persisted_marker_is_a_supported_candidate(self):
        body = self._cache("cache-1", probe_reflected=True, followup_reflected=True,
                           followup_cache_status="HIT").json()
        self.assertEqual((body["status"], body["confirmed"]), ("supported", False))
        self.assertIn("cache-served", body["summary"])
        self.assertEqual(_runs("cache-1"), [("supported", 0)])

    def test_no_reflection_is_rejected(self):
        self.assertEqual(self._cache("cache-2").json()["status"], "rejected")

    def test_an_unanswered_send_is_not_a_negative(self):
        # FLIP (Python's rule wins): Java posted "inconclusive" itself for a missing
        # follow-up. A reflected probe is already a candidate (the leg's "reflected,
        # did not persist" primitive), and a probe that was not reflected is a negative.
        body = self._cache("cache-4", probe_reflected=True, followup_received=False).json()
        self.assertEqual((body["status"], body["confirmed"]), ("supported", False))
        self.assertEqual(self._cache("cache-7", followup_received=False).json()["status"], "rejected")
        # FLIP (Python's O4 rule wins): an unanswered poisoning probe with a clean
        # follow-up was "rejected" under Java's arm; it is now inconclusive.
        body = self._cache("cache-5", probe_received=False).json()
        self.assertEqual(body["status"], "inconclusive")
        self.assertIn("poisoning probe got no response", body["summary"])
        # Control: a persisted marker is a candidate even if the probe went unanswered.
        body = self._cache("cache-6", probe_received=False, followup_reflected=True).json()
        self.assertEqual(body["status"], "supported")

    def test_a_header_that_was_not_sent_is_reported_as_not_run(self):
        body = self._cache("cache-8", probe_received=False, followup_received=False,
                           not_run="the query is not part of the cache key").json()
        self.assertEqual((body["status"], body["confirmed"]), ("inconclusive", False))
        self.assertIn("not run: the query is not part of the cache key", body["summary"])

    def test_no_marker_is_inconclusive(self):
        reply = self._run("cache-3", self.CACHE, "Web Cache Poisoning", web_cache_poisoning={"marker": ""})
        self.assertEqual(reply.json()["status"], "inconclusive")

    # -- header_injection_validation ---------------------------------------------
    HDR = "header_injection_validation"

    def _hdr(self, plan_id, **obs):
        return self._run(plan_id, self.HDR, "Header Injection", header_injection={
            "parameter": "next", "marker_header": "X-Harness-Crlf-Test", "marker_value": "injected-12345",
            "response_received": True, **obs})

    def test_an_injected_header_is_recorded_as_supported_evidence(self):
        body = self._hdr("hdr-1", response_marker_value="injected-12345").json()
        self.assertEqual((body["status"], body["confirmed"]), ("supported", False))
        self.assertEqual(_runs("hdr-1"), [("supported", 0)])

    def test_no_injected_header_is_rejected(self):
        self.assertEqual(self._hdr("hdr-2").json()["status"], "rejected")

    def test_a_baseline_marker_is_invalid_and_no_response_inconclusive(self):
        self.assertEqual(self._hdr("hdr-3", baseline_has_marker=True,
                                   response_marker_value="injected-12345").json()["status"], "invalid")
        self.assertEqual(self._hdr("hdr-4", response_received=False).json()["status"], "inconclusive")

    def test_a_replayed_observation_is_refused(self):
        store.persist_retry_plan(_plan("csp-5", self.CSP, "Clickjacking"))
        nonce = self._dispatch("csp-5")
        obs = {"csp_clickjacking": {"response_status": 200, "content_type": "text/html"}}
        self.assertEqual(self._observe("csp-5", self.CSP, nonce, **obs).status_code, 200)
        reply = self._observe("csp-5", self.CSP, nonce, **obs)
        self.assertEqual((reply.status_code, reply.json()["detail"]["reason"]), (409, "duplicate_submission"))
        self.assertEqual(len(_runs("csp-5")), 1)

    def test_a_mismatched_observation_consumes_nothing(self):
        store.persist_retry_plan(_plan("csp-6", self.CSP, "Clickjacking"))
        nonce = self._dispatch("csp-6")
        reply = self._observe("csp-6", self.CSP, nonce)  # no observation at all
        self.assertEqual((reply.status_code, reply.json()["detail"]["reason"]), (422, "observation_mismatch"))
        reply = self._observe("csp-6", self.CSP, "not-the-nonce-" + "x" * 30,
                              csp_clickjacking={"response_status": 200, "content_type": "text/html"})
        self.assertEqual(reply.json()["detail"]["reason"], "dispatch_nonce_mismatch")
        self.assertEqual(_runs("csp-6"), [])
        reply = self._observe("csp-6", self.CSP, nonce,
                              csp_clickjacking={"response_status": 200, "content_type": "text/html"})
        self.assertEqual(reply.status_code, 200, reply.text)

    def test_an_unknown_plan_is_a_404(self):
        reply = self._observe("no-such-plan", self.CSP, "x" * 32, csp_clickjacking={})
        self.assertEqual((reply.status_code, reply.json()["detail"]["reason"]), (404, "unknown_plan"))

    # -- open_redirect_validation (confirm-capable) ------------------------------
    REDIR = "open_redirect_validation"

    def _redir(self, plan_id, **obs):
        return self._run(plan_id, self.REDIR, "Open Redirect", open_redirect={
            "parameter": "next", "injected_url": "https://harness-redirect-probe.example/proof",
            "response_received": True, **obs})

    def test_a_redirect_to_the_probe_host_is_confirmed(self):
        body = self._redir("redir-1", status_code=302,
                           location="https://harness-redirect-probe.example/proof").json()
        self.assertEqual((body["status"], body["confirmed"]), ("confirmed", True))
        self.assertEqual(_runs("redir-1"), [("confirmed", 1)])

    def test_an_on_origin_redirect_is_rejected(self):
        body = self._redir("redir-2", status_code=302, location="/home").json()
        self.assertEqual((body["status"], body["confirmed"]), ("rejected", False))

    def test_a_redirect_without_location_is_invalid(self):
        self.assertEqual(self._redir("redir-3", status_code=302).json()["status"], "invalid")

    def test_the_probe_host_without_a_redirect_is_only_supported(self):
        body = self._redir("redir-4", status_code=200,
                           location="https://harness-redirect-probe.example/proof").json()
        self.assertEqual((body["status"], body["confirmed"]), ("supported", False))

    def test_no_response_is_inconclusive(self):
        body = self._redir("redir-5", response_received=False).json()
        self.assertEqual(body["status"], "inconclusive")

    # -- csrf_validation (evidence-only) -----------------------------------------
    CSRF = "csrf_validation"
    SHOWN = {"target": "/profile", "field": "display_name", "before_status": 200, "after_status": 200,
             "after_has_marker": True, "again_status": 200, "again_has_marker": True}

    def _csrf(self, plan_id, **obs):
        return self._run(plan_id, self.CSRF, "CSRF", csrf={
            "method": "POST", "cookie_auth_present": True, "token_carriers": ["body parameter csrf_token"],
            "original_status": 200, "forged_status": 200, "anonymous_status": 403, "read_back": self.SHOWN,
            "cross_site_headers": ["Origin: https://csrf-probe.invalid"], **obs})

    def test_a_shown_csrf_change_is_recorded_as_supported_evidence(self):
        body = self._csrf("csrf-1").json()
        self.assertEqual((body["status"], body["confirmed"]), ("supported", False))
        self.assertIn("marker shown", body["evidence"])
        self.assertEqual(_runs("csrf-1"), [("supported", 0)])

    def test_an_enforced_csrf_token_is_rejected(self):
        self.assertEqual(self._csrf("csrf-2", forged_status=403, anonymous_status=-1,
                                    read_back=None).json()["status"], "rejected")

    def test_a_refused_text_plain_variant_names_the_preflight(self):
        body = self._csrf("csrf-3", content_type="application/json", text_plain_status=403, read_back=None,
                          read_back_note="only the request as captured, which needs a CORS preflight, "
                                         "succeeded").json()
        self.assertEqual(body["status"], "supported")
        self.assertIn("application/json", body["summary"])
        self.assertIn("text/plain was refused", body["evidence"])
        accepted = self._csrf("csrf-4", content_type="application/json", text_plain_status=200).json()
        self.assertNotIn("preflight", accepted["summary"])                                  # control

    def test_a_samesite_lax_session_cookie_is_rejected(self):
        body = self._csrf("csrf-5", set_cookies=["session=x; SameSite=Lax"]).json()
        self.assertEqual(body["status"], "rejected")

    # -- ssti_validation (evidence-only) -----------------------------------------
    SSTI = "ssti_validation"
    PROBE = "a1b2c3{{89*97}}a1b2c3"

    def _ssti(self, plan_id, *probes):
        return self._run(plan_id, self.SSTI, "SSTI", ssti={"probes": [
            {"parameter": "name", "payload": self.PROBE, "response_received": True, **p} for p in probes]})

    def test_an_evaluated_template_is_recorded_as_supported_evidence(self):
        body = self._ssti("ssti-1", {}, {"evaluated_in_response": True}).json()
        self.assertEqual((body["status"], body["confirmed"]), ("supported", False))
        self.assertIn("a1b2c38633a1b2c3", body["evidence"])
        self.assertEqual(_runs("ssti-1"), [("supported", 0)])

    def test_no_evaluation_is_rejected(self):
        self.assertEqual(self._ssti("ssti-2", {}, {"payload_in_response": True}).json()["status"], "rejected")

    def test_an_unanswered_probe_is_not_a_negative(self):
        self.assertEqual(self._ssti("ssti-3", {}, {"response_received": False}).json()["status"], "inconclusive")

    def test_a_probe_without_the_nonce_shape_proves_nothing(self):
        body = self._ssti("ssti-4", {"payload": "{{7*13}}", "evaluated_in_response": True}).json()
        self.assertEqual(body["status"], "invalid")
        self.assertEqual(self._ssti("ssti-5", {}).json()["status"], "rejected")                 # control
        self.assertEqual(self._run("ssti-6", self.SSTI, "SSTI", ssti={"probes": []}).json()["status"], "invalid")

    # -- nosql_validation (evidence-only) ----------------------------------------
    NOSQL = "nosql_validation"

    def _nosql(self, plan_id, **obs):
        return self._run(plan_id, self.NOSQL, "NoSQL Injection", nosql={
            "parameter": "user", "payload": '{"$ne":null}', "baseline_status": 401, "response_received": True,
            "status_code": 401, **obs})

    def test_a_driver_error_is_recorded_as_supported_evidence(self):
        body = self._nosql("nosql-1", status_code=500, response_body="E11000 duplicate key error").json()
        self.assertEqual((body["status"], body["confirmed"]), ("supported", False))
        self.assertIn("e11000", body["evidence"])
        self.assertEqual(_runs("nosql-1"), [("supported", 0)])

    def test_an_auth_flip_is_supported(self):
        self.assertEqual(self._nosql("nosql-2", status_code=200).json()["status"], "supported")

    def test_no_change_is_rejected(self):
        self.assertEqual(self._nosql("nosql-3").json()["status"], "rejected")

    def test_an_unanswered_nosql_probe_is_inconclusive(self):
        body = self._nosql("nosql-4", response_received=False, status_code=None).json()
        self.assertEqual(body["status"], "inconclusive")

    # -- command_injection_validation (evidence-only) ----------------------------
    CMDI = "command_injection_validation"

    def _cmdi(self, plan_id, *probes, **obs):
        return self._run(plan_id, self.CMDI, "Command Injection", command_injection={
            "parameter": "host", "short_seconds": 2, "long_seconds": 6, "baseline_ms": 100,
            "baseline_received": True, **obs, "probes": [
                {"template": "; sleep {N} ;", "short_ms": 150, "short_received": True, "long_ms": 160,
                 "long_received": True, **p} for p in probes]})

    def test_a_tracking_delay_is_recorded_as_supported_evidence(self):
        body = self._cmdi("cmdi-1", {}, {"short_ms": 2200, "long_ms": 6300}).json()
        self.assertEqual((body["status"], body["confirmed"]), ("supported", False))
        self.assertEqual(body["confidence"], 0.75)
        self.assertEqual(_runs("cmdi-1"), [("supported", 0)])

    def test_no_delay_is_rejected(self):
        self.assertEqual(self._cmdi("cmdi-2", {}, {}).json()["status"], "rejected")

    def test_a_timed_out_send_is_not_timing_evidence(self):
        body = self._cmdi("cmdi-3", {"short_ms": 2200, "long_ms": 30000, "long_received": False}).json()
        self.assertEqual(body["status"], "inconclusive")
        self.assertEqual(self._cmdi("cmdi-4", {}, baseline_received=False).json()["status"], "inconclusive")

    def test_sleeps_that_do_not_increase_are_invalid(self):
        self.assertEqual(self._cmdi("cmdi-5", {}, long_seconds=2).json()["status"], "invalid")
        self.assertEqual(self._cmdi("cmdi-6").json()["status"], "invalid")

    # -- cors_misconfiguration_detection (confirm-capable) ----------------------
    CORS = "cors_misconfiguration_detection"

    def _cors(self, plan_id, **obs):
        return self._run(plan_id, self.CORS, "CORS Misconfiguration", cors={
            "probe_origin": "https://evil-harness-probe.example", "response_received": True,
            "status_code": 200, **obs})

    def test_a_reflected_origin_is_confirmed(self):
        body = self._cors("cors-1", access_control_allow_origin="https://evil-harness-probe.example",
                          access_control_allow_credentials="true").json()
        self.assertEqual((body["status"], body["confirmed"]), ("confirmed", True))
        self.assertEqual(_runs("cors-1"), [("confirmed", 1)])
        body = self._cors("cors-2", access_control_allow_origin="https://evil-harness-probe.example").json()
        self.assertEqual((body["status"], body["confirmed"]), ("confirmed", True))
        self.assertIn("without the user's cookies", body["evidence"])

    def test_no_grant_and_a_wildcard_are_rejected(self):
        self.assertEqual(self._cors("cors-3").json()["status"], "rejected")
        body = self._cors("cors-4", access_control_allow_origin="*", access_control_allow_credentials="true").json()
        self.assertEqual((body["status"], body["confirmed"]), ("rejected", False))
        self.assertIn("Informational", body["summary"])

    def test_no_response_or_no_probe_origin_is_inconclusive(self):
        self.assertEqual(self._cors("cors-5", response_received=False).json()["status"], "inconclusive")
        self.assertEqual(self._cors("cors-6", probe_origin=" ").json()["status"], "inconclusive")

    # -- jwt_validation (confirm-capable) -----------------------------------------
    def test_jwt_scenarios_from_the_java_arm_tests(self):
        for n, (name, (obs, expected)) in enumerate(JWT_SCENARIOS.items()):
            with self.subTest(name):
                body = self._run(f"jwt-{n}", "jwt_validation", "JWT Signature Bypass", jwt={
                    "carrier": "header Authorization", "removed_headers": ["authorization"],
                    "original_status": 200, "original_body_length": len(ACCOUNT), **obs}).json()
                self.assertEqual(body["status"], expected, body["summary"])
                self.assertEqual(body["confirmed"], expected == "confirmed")
        self.assertEqual(_runs("jwt-0"), [("confirmed", 1)])

    def test_a_jwt_lead_beside_kept_cookies_names_them(self):
        obs, _ = JWT_SCENARIOS["kept cookie, unverified"]
        body = self._run("jwt-lead", "jwt_validation", "JWT Signature Bypass", jwt={
            "carrier": "header Authorization", "original_status": 200, "original_body_length": len(ACCOUNT),
            **obs}).json()
        self.assertIn("cookies kept (not credential-like): tenant", body["evidence"])
        self.assertIn("lead to check by hand", body["summary"])

    # -- reflection_context_validation (confirm-capable) ---------------------------
    XSS = "reflection_context_validation"

    def _xss(self, plan_id, probes):
        return self._run(plan_id, self.XSS, "Cross-Site Scripting", xss={"probes": probes}).json()

    def test_xss_scenarios_from_the_java_arm_tests(self):
        for n, (name, (page, expected)) in enumerate(XSS_SCENARIOS.items()):
            with self.subTest(name):
                body = self._xss(f"xss-{n}", _xss_probes(page))
                self.assertEqual(body["status"], expected, body["summary"])
                self.assertEqual(body["confirmed"], expected == "confirmed")
        self.assertEqual(_runs("xss-2"), [("confirmed", 1)])
        self.assertEqual(_runs("xss-3"), [("supported", 0)])

    def test_an_xss_confirmation_names_its_context_and_parameter(self):
        body = self._xss("xss-ctx", _xss_probes(XSS_SCENARIOS["event handler string"][0]))
        self.assertIn("JS_SINGLE_QUOTED_STRING", body["summary"])
        self.assertIn("param=q payload='-__C__-'", body["evidence"])

    def test_a_later_parameter_can_still_confirm(self):
        probes = (_xss_probes(_echo("<textarea>", "</textarea>"), "a")
                  + _xss_probes(_echo("<p>", "</p>"), "b"))
        self.assertEqual(self._xss("xss-later", probes)["status"], "confirmed")

    def test_xss_without_probes_or_responses(self):
        body = self._xss("xss-none", [])
        self.assertEqual(body["status"], "inconclusive")
        self.assertIn("No mutable URL/body parameter", body["summary"])
        self.assertEqual(self._xss("xss-silent", _xss_probes(lambda r: None))["status"], "inconclusive")
        # A partly answered run with no reflection is still a negative result.
        probes = _xss_probes(lambda r: "nothing")
        probes[0]["response_received"] = False
        self.assertEqual(self._xss("xss-partial", probes)["status"], "rejected")

    def test_a_probe_without_a_real_canary_is_not_judged(self):
        probes = _xss_probes(_echo("<p>", "</p>"))
        for probe in probes:
            probe["canary"] = "x"
        self.assertEqual(self._xss("xss-short", probes)["status"], "invalid")

    def test_a_reflection_past_the_posted_body_is_still_an_echo(self):
        probes = _xss_probes(lambda r: "nothing")
        probes[0].update(canary_in_body=True, body_truncated=True)  # canary beyond the posted 64 KiB
        body = self._xss("xss-trunc", probes)
        self.assertEqual(body["status"], "supported")
        self.assertIn("body truncated", body["evidence"])

    # -- bounded_rate_limit_probe (evidence-only; Python's polarity) -------------
    RATE = "bounded_rate_limit_probe"

    def _rate(self, plan_id, sends):
        return self._run(plan_id, self.RATE, "Missing Rate Limiting",
                         rate_limit={"burst": len(sends), "sends": sends}).json()

    @staticmethod
    def _sends(*statuses, **extra):
        return [{"status_code": code, "retry_after_present": False, "body": "ok", **extra} for code in statuses]

    def test_throttling_seen_means_the_endpoint_is_limited(self):
        # Flip pinned (orchestrator 2026-12-16): Java's arm said "supported 0.82"
        # when it SAW 429/503; the hypothesis is a MISSING limit, so throttling refutes it.
        body = self._rate("rl-429", self._sends(200, 200, 429, 429, 429))
        self.assertEqual((body["status"], body["confirmed"]), ("rejected", False))
        self.assertIn("IS limited", body["summary"])
        self.assertEqual(self._rate("rl-503", self._sends(200, 503, 200, 200, 200))["status"], "rejected")
        retry = self._sends(200, 200, 200, 200, 200)
        retry[3]["retry_after_present"] = True
        self.assertEqual(self._rate("rl-retry", retry)["status"], "rejected")
        self.assertEqual(self._rate("rl-text", self._sends(200, 200, body="Too many requests, slow down"))["status"],
                         "rejected")

    def test_no_throttling_is_weak_evidence_never_confirmed(self):
        body = self._rate("rl-none", self._sends(200, 200, 200, 200, 200))
        self.assertEqual((body["status"], body["confirmed"]), ("supported", False))
        self.assertLessEqual(body["confidence"], 0.3)
        self.assertIn("5-request burst is weak", body["summary"])
        self.assertEqual(_runs("rl-none"), [("supported", 0)])

    def test_unanswered_sends_are_not_a_result(self):
        self.assertEqual(self._rate("rl-drop", self._sends(200, 200, -1, 200, 200))["status"], "inconclusive")
        self.assertEqual(self._rate("rl-one", self._sends(200, -1, -1, -1, -1))["status"], "inconclusive")
        self.assertEqual(self._rate("rl-empty", [])["status"], "inconclusive")

    # -- websocket_cswsh_validation (evidence-only) -----------------------------
    WS = "websocket_cswsh_validation"

    def _ws(self, plan_id, status, upgrade=True, creds=True):
        return self._run(plan_id, self.WS, "Cross-Site WebSocket Hijacking", websocket={
            "is_websocket_upgrade": upgrade, "carries_credentials": creds,
            "probe_origin": "https://evil-harness-probe.example", "status_code": status}).json()

    def test_a_foreign_origin_upgrade_is_supported_with_or_without_credentials(self):
        # Former WebsocketCswshLogicTest cases. Python's rule wins: 101 is the finding
        # (0.85) with or without credentials (Java: supported 0.55 without); the
        # capability is evidence-only, so never confirmed (Java posted confirmed=true,
        # which the plane refused as capability_cannot_confirm).
        body = self._ws("ws-1", 101)
        self.assertEqual((body["status"], body["confirmed"], body["confidence"]), ("supported", False, 0.85))
        self.assertIn("authenticated socket", body["summary"])
        body = self._ws("ws-2", 101, creds=False)
        self.assertEqual((body["status"], body["confidence"]), ("supported", 0.85))
        self.assertIn("carried no Cookie/Authorization", body["summary"])
        self.assertEqual(_runs("ws-2"), [("supported", 0)])

    def test_an_enforced_origin_is_rejected(self):
        self.assertEqual(self._ws("ws-3", 403)["status"], "rejected")
        self.assertEqual(self._ws("ws-4", 200)["status"], "rejected")

    def test_not_a_handshake_or_no_response(self):
        self.assertEqual(self._ws("ws-5", -1, upgrade=False)["status"], "invalid")
        # Java said rejected 0.5 for no response; Python: not a negative result.
        self.assertEqual(self._ws("ws-6", -1)["status"], "inconclusive")

    # -- api_security_validation: mass assignment (evidence-only) ---------------
    MA = "api_security_validation"

    @staticmethod
    def _send(status, body=""):
        return {"sent": status != -2, "status_code": -1 if status == -2 else status, "body": body}

    def _ma(self, plan_id, before, write, after, method="PATCH", captured="{}", **extra):
        obs = {"method": method, "body_is_json_object": True, "field_name": "role", "field_value_json": '"admin"',
               "field_already_in_request": False, "captured_response_body": captured,
               "before": self._send(*before), "write": self._send(*write), "after": self._send(*after), **extra}
        return self._run(plan_id, self.MA, "Mass Assignment", mass_assignment=obs).json()

    USER, ADMIN = '{"id":1,"name":"alice","role":"user"}', '{"id":1,"name":"alice","role":"admin"}'

    def test_a_controlled_change_is_the_finding_but_never_confirmed(self):
        # Former MassAssignmentLogicTest.persistedChangeIsConfirmed positive control.
        # Python's rule: 0.75; api_security_validation is evidence-only, so supported
        # (Java posted confirmed=true, which the plane refused as capability_cannot_confirm).
        body = self._ma("ma-1", (200, self.USER), (200, self.ADMIN), (200, self.ADMIN))
        self.assertEqual((body["status"], body["confirmed"], body["confidence"]), ("supported", False, 0.75))
        self.assertEqual(_runs("ma-1"), [("supported", 0)])
        # N3 create-style: the evidence says which objects were read.
        body = self._ma("ma-2", (200, '{"id":43,"role":"user"}'), (201, '{"id":44,"role":"admin"}'),
                        (200, '{"id":44,"role":"admin"}'), method="POST", create_style=True,
                        read_targets="read before: /users/43, read after: /users/44")
        self.assertEqual(body["status"], "supported")
        self.assertIn("read after: /users/44", body["evidence"])

    def test_an_echo_or_an_unclean_baseline_is_a_candidate_only(self):
        # Java: supported 0.45 / 0.4; Python's rule: a candidate, inconclusive.
        echo = self._ma("ma-3", (200, self.USER), (200, self.ADMIN), (200, self.USER))
        self.assertEqual(echo["status"], "inconclusive")
        self.assertIn("Candidate only", echo["summary"])
        self.assertEqual(self._ma("ma-4", (405, "method not allowed"), (200, "{}"), (200, '{"role":"admin"}'))["status"],
                         "inconclusive")                                  # after read, no clean before read
        self.assertEqual(self._ma("ma-5", (200, self.ADMIN), (200, self.ADMIN), (200, self.ADMIN),
                                  captured=self.ADMIN)["status"], "inconclusive")   # already admin
        self.assertEqual(self._ma("ma-6", (200, self.USER), (200, "{}"), (200, self.ADMIN),
                                  captured=self.ADMIN)["status"], "inconclusive")   # Java-only guard kept

    def test_a_refusal_naming_the_field_is_a_candidate_not_a_rejection(self):
        # FLIP (Python's rule wins): Java rejected a 400 that names the field (0.75);
        # api_security_validator calls any echo of the field a candidate. Still never a finding.
        body = self._ma("ma-7", (200, '{"name":"sample"}'),
                        (400, '{"error":"Unknown field. Request rejected.","rejected":{"role":"admin"}}'), (-2,))
        self.assertEqual((body["status"], body["confirmed"]), ("inconclusive", False))

    def test_no_evidence_is_rejected(self):
        body = self._ma("ma-8", (200, self.USER), (200, self.USER), (200, self.USER))
        self.assertEqual((body["status"], body["confidence"]), ("rejected", 0.2))
        self.assertEqual(self._ma("ma-9", (200, self.USER), (403, "no"), (-2,))["status"], "rejected")
        # Values compare as parsed JSON: role "Admin" or a non-JSON body is not the value.
        self.assertEqual(self._ma("ma-10", (200, self.USER), (200, "{}"), (200, '{"role":"Admin"}'))["status"],
                         "rejected")

    def test_mass_assignment_not_applicable_or_unanswered(self):
        self.assertEqual(self._ma("ma-11", (-2,), (-2,), (-2,), method="GET")["status"], "invalid")
        self.assertEqual(self._ma("ma-12", (-2,), (-2,), (-2,), body_is_json_object=False)["status"], "invalid")
        self.assertEqual(self._ma("ma-13", (-2,), (-2,), (-2,), field_already_in_request=True)["status"], "invalid")
        self.assertEqual(self._ma("ma-14", (200, self.USER), (-1,), (-2,))["status"], "inconclusive")
        unread = self._ma("ma-15", (200, self.USER), (200, "{}"), (-1,))
        self.assertEqual(unread["status"], "inconclusive")
        self.assertIn("read-back got no response", unread["summary"])

    # -- race_condition_validation (evidence-only; a lead at most) ---------------
    RACE = "race_condition_validation"

    def _race(self, plan_id, *attempts, method="POST", original=200, body='{"code":"SAVE10"}'):
        sends = [{"status_code": a[0], "body": a[1] if len(a) > 1 else "ok"} for a in attempts]
        return self._run(plan_id, self.RACE, "Race Condition", race={
            "method": method, "request_body": body, "original_status": original, "attempts": sends}).json()

    def test_repeated_clean_success_is_a_lead_never_confirmed(self):
        # Former RaceConditionLogicTest: Java confirmed 2..n-1 successes (0.75; the plane
        # refused it, the capability cannot confirm) and called all-succeed supported 0.45.
        # Python's rule: without a state read-back repeated success is a lead only.
        for plan_id, attempts in (("race-1", [(200,), (200,), (409,), (409,), (409,)]),
                                  ("race-2", [(200,)] * 5)):
            body = self._race(plan_id, *attempts)
            self.assertEqual((body["status"], body["confirmed"], body["confidence"]), ("supported", False, 0.3))
            self.assertIn("Lead, not confirmed", body["summary"])

    def test_at_most_one_clean_success_is_rejected(self):
        self.assertEqual(self._race("race-3", (200,), (409,), (409,), (409,), (409,))["status"], "rejected")
        self.assertEqual(self._race("race-4", *[(409,)] * 5)["status"], "rejected")
        # Python's clean-success rule, not Java's 2xx count: rejection wording or another status.
        self.assertEqual(self._race("race-5", *[(200, "Coupon already redeemed")] * 5)["status"], "rejected")
        self.assertEqual(self._race("race-6", *[(201,)] * 5)["status"], "rejected")

    def test_race_not_applicable_or_unanswered(self):
        self.assertEqual(self._race("race-7", *[(200,)] * 5, method="GET")["status"], "invalid")
        self.assertEqual(self._race("race-8", *[(200,)] * 5, body="grant_type=password")["status"], "invalid")
        self.assertEqual(self._race("race-9", (200,), (-1,), (-1,), (-1,), (-1,))["status"], "inconclusive")
        self.assertEqual(self._race("race-10", (200,), (409,), (-1,), (409,), (409,))["status"], "inconclusive")


if __name__ == "__main__":
    unittest.main()
