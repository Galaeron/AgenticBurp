"""validators.saml_signature.wrapping: does the service read the element whose signature it checked?

Through the real dispatch, against made-up services on 127.0.0.1 (test_saml_signature_leg's fixture:
an HMAC over the element's text stands in for XML-DSig). Each service verifies honestly and differs
only in which assertion it then reads.
"""
import base64
import hmac
import re
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

from harness.saml_surface import assertion_facts, decode_saml_message
from harness.test_saml_signature_leg import (_ANN, _ASSERTION_RE, _NAMEID_RE, _SIG_RE, _SP, _Base, _acs_exchange,
                                             _config, _mac)
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import saml_signature_validator as leg
from harness.validators import saml_wrapping as sw

setUpModule, tearDownModule = module_temp_store()

_SHOWN = "Annabel Examplesson"
_NS = ('xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"')
_NAME_RE = re.compile(r'Name="displayName"[^>]*>\s*<saml:AttributeValue>([^<]*)<')


def _sign(element: str, after: str) -> str:
    signature = ('<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignatureValue>'
                 f"{_mac(element)}</ds:SignatureValue></ds:Signature>")
    return element.replace(after, after + signature, 1)


def message(*, sign: str = "assertion", attribute: str = "displayName", role: str = "") -> str:
    issuer = "<saml:Issuer>https://idp.fixture.test</saml:Issuer>"
    attributes = "".join(f'<saml:Attribute Name="{name}"><saml:AttributeValue>{value}</saml:AttributeValue></saml:Attribute>'
                         for name, value in (("role", role), (attribute, _SHOWN)) if name and value)
    assertion = (f'<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a-1" Version="2.0" '
                 f'IssueInstant="2026-11-29T10:00:00Z">{issuer}<saml:Subject><saml:NameID>{_ANN}</saml:NameID></saml:Subject>'
                 f'<saml:AuthnStatement AuthnInstant="2026-11-29T10:00:00Z" SessionIndex="_s-91"/>'
                 f"<saml:AttributeStatement>{attributes}</saml:AttributeStatement></saml:Assertion>")
    if sign in ("assertion", "both"):
        assertion = _sign(assertion, issuer)
    status = '<samlp:Status><samlp:StatusCode Value="ok"/></samlp:Status>'
    xml = f'<samlp:Response {_NS} ID="_r-1" Version="2.0">{issuer}{status}{assertion}</samlp:Response>'
    return _sign(xml, issuer) if sign in ("response", "both") else xml


def _valid(element: str) -> bool:
    given = re.search(r"<ds:SignatureValue>([0-9a-f]+)<", element)
    return bool(given) and hmac.compare_digest(_mac(_SIG_RE.sub("", element, count=1)), given[1])


class _Service(_SP):
    """`mode`: which assertion it reads once a signature was found to be good."""

    def __init__(self, mode, *, shows=True):
        self.shows, self.profile, self.posted = shows, "", []
        super().__init__(mode)

    def accept(self, xml):
        self.posted.append(xml)
        read = self.read(xml)
        if read is None:
            return None
        self.profile = (_NAME_RE.findall(read) or [""])[0]
        return f"{_NAMEID_RE.findall(read)[0]} {self.profile if self.shows else ''}"

    def read(self, xml):
        found = _ASSERTION_RE.findall(xml)
        good = [a for a in found if _valid(a)]
        if self.mode == "one_only" and len(found) != 1 or self.mode == "one_login" and len(self.posted) > 5:
            return None
        if self.mode == "inside":       # follows the signature to the element it names, wherever that is
            held = re.search(r"<ds:SignatureValue>([0-9a-f]+)</ds:SignatureValue><ds:Object>(.*?)</ds:Object>", xml, re.S)
            if held and hmac.compare_digest(_mac(held[2]), held[1]):
                return xml.replace(held[2], "")
        if self.mode.startswith("response"):
            return self.read_response(xml)
        if not good:
            return None
        return {"first": found[0], "last": found[-1]}.get(self.mode, good[0])

    def read_response(self, xml):
        """The signature is over a whole Response; "response_outer" reads the outermost one."""
        inner = re.search(r"<samlp:Extensions>(<samlp:Response.*</samlp:Response>)</samlp:Extensions>", xml, re.S)
        signed = inner[1] if inner else xml
        if not _valid(signed):
            return None
        return (xml.replace(signed, "") if inner else xml) if self.mode == "response_outer" else signed


class WrappingTests(_Base, unittest.TestCase):
    def service(self, mode, **kwargs):
        service = _Service(mode, **kwargs)
        self.addCleanup(service.close)
        return service

    def judge(self, service, xml=None, *, on=True, ceiling=9):
        def config():
            cfg = _config()
            cfg["validators"]["saml_signature"] = {"enabled": True, "wrapping": on}
            return cfg
        exchange = _acs_exchange(service.origin, base64.b64encode((xml or message()).encode()).decode())
        with patch("harness.test_saml_signature_leg._config", config):
            report = self.one(self.dispatch(self.orch(), exchange,
                                            gate={"mutating_ceiling_by_check": {"saml_signature": ceiling}}))
        text = f"{report.summary} {report.evidence}"
        for private in (_ANN, _SHOWN, parse_qs(exchange.request_body)["SAMLResponse"][0][:40], "agb"):
            self.assertNotIn(private, text)
        # Every message names the captured account and issuer, and no other.
        for posted in service.posted:
            self.assertLessEqual(set(_NAMEID_RE.findall(posted)), {_ANN})
        return report

    def test_reading_another_element_than_the_signed_one_confirms(self):
        for mode, name, posts in (("first", "altered_first", 7), ("last", "altered_last", 8),
                                  ("inside", "signed_inside_altered", 9)):
            with self.subTest(mode=mode):
                service = self.service(mode)
                report = self.judge(service)
                self.assertEqual(report.status, "confirmed", report.evidence)
                self.assertEqual(report.finding_class, "saml_signature_bypass")
                self.assertIn(f"signature wrapping ({name})", report.summary)
                self.assertIn("attribute displayname", report.evidence)
                self.assertNotIn("LEFT CHANGED", report.evidence)
                self.assertEqual(len(service.posts()), posts)
                self.assertEqual(service.profile, _SHOWN)       # the last post put the value back

    def test_services_that_read_what_they_verified_do_not_confirm(self):
        for mode in ("signed_original", "one_only"):
            with self.subTest(mode=mode):
                service = self.service(mode)
                report = self.judge(service)
                self.assertEqual(report.status, "not_confirmed", report.evidence)
                self.assertEqual(report.control_outcome, "control_held")
                self.assertNotIn("OBSERVATION", report.summary)
                self.assertIn("refused or read from the signed original: altered_first, altered_last, "
                              "signed_inside_altered", report.evidence)
                self.assertLessEqual(len(service.posts()), 9)

    def test_without_a_sign_of_which_copy_was_read_it_is_a_lead(self):
        for service, xml in ((self.service("first", shows=False), None),
                             (self.service("signed_original"), message(attribute="uid"))):
            with self.subTest(mode=service.mode):
                report = self.judge(service, xml)
                self.assertEqual(report.status, "not_confirmed", report.evidence)
                self.assertIn("OBSERVATION (not confirmed)", report.summary)
                self.assertEqual(report.control_outcome, "inconclusive")

    def test_a_signed_response_is_wrapped_whole(self):
        report = self.judge(self.service("response_outer"), message(sign="response"))
        self.assertEqual(report.status, "confirmed", report.evidence)
        self.assertIn("signed_in_extensions", report.summary)
        self.assertEqual(self.judge(self.service("response_signed"), message(sign="response")).status, "not_confirmed")

    def test_the_altered_message_alone_must_be_refused(self):
        def forgiving(service, xml):        # it lets another display name pass, and nothing else
            found = _ASSERTION_RE.findall(xml)
            return found[0] if found and (_valid(found[0]) or "SessionIndex=\"_s-91\"" in xml
                                          and "Signature" in xml) else None
        with patch.object(_Service, "read", forgiving):
            report = self.judge(self.service("forgiving"))
        self.assertEqual((report.status, report.control_outcome), ("not_confirmed", ""), report.evidence)
        self.assertIn("the altered message alone logged in", report.evidence)

    def test_the_captured_message_must_still_log_in_afterwards(self):
        service = self.service("one_login")
        with patch.object(_Service, "read", lambda s, xml: None if len(s.posted) > 6 else (
                _ASSERTION_RE.findall(xml) or [None])[0] if any(map(_valid, _ASSERTION_RE.findall(xml))) else None):
            report = self.judge(service)
        self.assertEqual((report.status, report.control_outcome), ("not_confirmed", ""), report.evidence)
        self.assertIn("did not log in", report.evidence)
        self.assertIn("LEFT CHANGED", report.evidence)

    def test_no_answer_to_an_arrangement_is_undecided_not_refused(self):
        def drops(service, xml):
            found = _ASSERTION_RE.findall(xml)
            if len(found) > 1:
                raise ConnectionAbortedError
            return found[0] if found and _valid(found[0]) else None
        service = self.service("drops")
        service.server.handle_error = lambda *args: None
        with patch.object(_Service, "read", drops):
            report = self.judge(service)
        self.assertEqual((report.status, report.control_outcome), ("not_confirmed", ""), report.evidence)
        self.assertIn("got no answer", report.evidence)

    def test_off_posts_what_it_posted_before(self):
        service = self.service("first")
        report = self.judge(service, on=False)
        self.assertEqual(report.status, "not_confirmed")
        self.assertEqual(len(service.posts()), 4)
        self.assertNotIn("wrapping", report.evidence)
        variants, _ = leg.build_variants(message())
        self.assertEqual(service.posted, [message(), *(variants[n] for n in ("broken_control", *leg.VARIANTS))])

    def test_a_ceiling_for_the_old_posts_only_says_so(self):
        service = self.service("first")
        report = self.judge(service, ceiling=8)
        self.assertEqual((report.status, len(service.posts())), ("not_confirmed", 4))
        self.assertIn("saml_signature >= 9, which is 8", report.evidence)

    def test_a_missing_signature_check_needs_no_wrapping(self):
        service = self.service("first")
        with patch.object(_Service, "read", lambda s, xml: (_ASSERTION_RE.findall(xml) or [None])[0]):
            report = self.judge(service)
        self.assertEqual((report.status, len(service.posts())), ("confirmed", 4))
        self.assertIn("signature_removed", report.summary)


class BuildTests(unittest.TestCase):
    def altered(self, xml):
        return sw.shown_attribute(xml, {_ANN}, lambda value: True)

    def test_the_copy_differs_only_in_a_display_attribute_and_its_id(self):
        xml = message(role="staff")
        altered = self.altered(xml)
        self.assertEqual((altered.what, altered.value), ("attribute displayname", _SHOWN))
        self.assertEqual(altered.xml.replace(altered.marker, _SHOWN), xml)
        built = sw.arrangements(xml, altered.xml, assertion_facts(xml))
        self.assertEqual(set(built), {"altered_first", "altered_last", "signed_inside_altered"})
        for name, wrapped in built.items():
            with self.subTest(name=name):
                self.assertEqual(wrapped.count(altered.marker), 1)
                self.assertEqual(wrapped.count(_SHOWN), 1)
                self.assertEqual(len(_SIG_RE.findall(wrapped)), 1)
                self.assertEqual(len(re.findall(r'ID="_a-1"', wrapped)), 1)
                self.assertEqual(wrapped.count(">staff<"), 2)
                self.assertEqual(decode_saml_message(base64.b64encode(wrapped.encode()).decode()), wrapped)

    def test_an_attribute_that_says_who_or_what_is_never_changed(self):
        for name in ("role", "uid", "mail", "name", "groups", "username", "userDisplayId", "urn:oid:0.9.2342.19200300.100.1.1"):
            with self.subTest(name=name):
                self.assertIsNone(self.altered(message(attribute=name)))
        self.assertIsNotNone(self.altered(message(attribute="urn:oid:2.16.840.1.113730.3.1.241")))
        self.assertIsNone(sw.shown_attribute(message(), {_SHOWN.lower()}, lambda v: True))
        self.assertIsNone(sw.shown_attribute(message(), {_ANN}, lambda v: False))       # no page shows it

    def test_a_response_signature_that_no_longer_fits_is_dropped(self):
        xml = message(sign="both")
        built = sw.arrangements(xml, self.altered(xml).xml, assertion_facts(xml))
        self.assertEqual(len(_SIG_RE.findall(built["altered_first"])), 1)

    def test_an_arrangement_that_names_another_account_is_left_out(self):
        xml = message()
        other = self.altered(xml).xml.replace(_ANN, "bob@example.test")
        self.assertEqual(sw.arrangements(xml, other, assertion_facts(xml)), {})

    def test_the_number_of_posts(self):
        self.assertEqual((leg.POSTS_NEEDED, leg.WRAPPING_POSTS_NEEDED), (4, 9))


if __name__ == "__main__":
    unittest.main()
