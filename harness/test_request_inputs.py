"""Nested JSON, GraphQL variables and multipart fields are injected; what cannot be is said to
be untested. The checks run through the real dispatcher."""
from __future__ import annotations

import json
import re
import unittest

from harness.models import HttpExchange
from harness.testing_fixtures.dispatch import DispatchCase
from harness.validators.injection_targets import BODY, mutate, param_targets, select_targets
from harness.validators.request_inputs import body_value, leaf_name, untested_inputs

_B = "----form7"
_MULTIPART = (f"--{_B}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n"
              f"--{_B}\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"\r\n"
              f"Content-Type: text/plain\r\n\r\nFILE\r\n\r\nBODY\r\n--{_B}--\r\n")
_FORM_DATA = {"Content-Type": f"multipart/form-data; boundary={_B}"}
_GRAPHQL = json.dumps({"operationName": "Find", "query": "query Find($f: F) { items(filter: $f) { id } }",
                       "variables": {"f": {"name": "hello"}}})
_PRODUCT = re.compile(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}")


def _exchange(body, headers=None, method="POST"):
    return HttpExchange(url="http://a.test/x", method=method, request_body=body,
                        response_status=200,
                        request_headers={"Content-Type": "application/json"} if headers is None else headers)


def _names(body, headers=None):
    return [name for _loc, name in param_targets(_exchange(body, headers))]


class EnumerationTests(unittest.TestCase):
    def test_names(self):
        for body, headers, names in (
                ('{"a": 1, "b": true, "c": {"d": "x", "e": [{"id": 1}, {"id": 2}], "f/g": 2}}', None,
                 ["a", "/c/d", "/c/f~1g", "/c/e/0/id"]),
                ('[{"id": 1}, {"id": 2, "n": "x"}]', None, ["/0/id", "/1/n"]),
                (_GRAPHQL, None, ["/variables/f/name"]),
                ("[" + _GRAPHQL + "]", None, ["/0/variables/f/name"]),
                ('{"query": "widgets", "page": 2}', None, ["query", "page"]),       # a search, not GraphQL
                (_MULTIPART, _FORM_DATA, ["title"]),
                ("a=1&b=2", {"Content-Type": "application/x-www-form-urlencoded"}, ["a", "b"]),
                ("a=1&b=2", {}, ["a", "b"]),
                ("<r a='1'>x</r>", {"Content-Type": "application/xml"}, [])):
            with self.subTest(body):
                self.assertEqual(_names(body, headers), names)

    def test_every_name_can_be_read_and_replaced(self):
        for body, headers in (('{"a": 1, "c": {"d": "x", "e": [{"id": 1}], "f/g": 2}}', None), ('[{"id": 1}]', None),
                              (_GRAPHQL, None), (_MULTIPART, _FORM_DATA), ("a=1&b=2", {})):
            exchange = _exchange(body, headers)
            for name in _names(body, headers):
                with self.subTest(name):
                    self.assertIsNotNone(body_value(exchange, name))
                    _url, changed = mutate(exchange, BODY, name, "N&\"W")
                    self.assertEqual(body_value(_exchange(changed, headers), name), "N&\"W")
                    others = [n for n in _names(body, headers) if n != name]
                    self.assertEqual([body_value(_exchange(changed, headers), n) for n in others],
                                     [body_value(exchange, n) for n in others])

    def test_a_multipart_body_keeps_its_file(self):
        _url, body = mutate(_exchange(_MULTIPART, _FORM_DATA), BODY, "title", "new")
        self.assertEqual(body, _MULTIPART.replace("hello", "new"))
        self.assertEqual(leaf_name("/items/0/id"), "id")

    def test_what_cannot_be_injected_is_listed(self):
        for text, literal in (("{ user(id: 7) { id } }", True), ('query Q($a: F) { x(f: $a, n: "y") { id } }', True),
                              ("{ x(ids: [1, 2]) { id } }", True), ("query Q($a: Int = 5) { b: x(f: $a) { id } }", False),
                              ("mutation M($n: [ID!]!) { rename(name: $n, sort: ASC) { id } }", False)):
            with self.subTest(text):
                self.assertEqual(bool(untested_inputs(_exchange(json.dumps({"query": text})))), literal)
        inline = json.dumps({"query": '{ user(id: "7") { name } }'})
        deep = "x"
        for _ in range(12):
            deep = {"d": deep}
        for body, headers, said in ((inline, None, "GraphQL document"), (json.dumps(deep), None, "past the limit"),
                                    ("<r>1</r>", {"Content-Type": "text/xml"}, "XML"),
                                    (_MULTIPART, {"Content-Type": "multipart/form-data"}, "multipart"),
                                    ('{"a": ', None, "unreadable"),
                                    ("\x08\x01", {"Content-Type": "application/x-protobuf"}, "protobuf")):
            with self.subTest(said):
                exchange = _exchange(body, headers)
                self.assertIn(said, " ".join(untested_inputs(exchange)))
                from harness.models import Finding
                claim = Finding(vulnerability_class="ssti", confidence=0.5, summary="s", evidence="e",
                                suggested_test="t", basis="derived")
                self.assertEqual(select_targets(claim, param_targets(exchange), 6, exchange=exchange)[1],
                                 "partial_coverage")
        for body, headers in ((_GRAPHQL, None), (_MULTIPART, _FORM_DATA), ('{"a": {"b": 1}}', None)):
            self.assertEqual(untested_inputs(_exchange(body, headers)), [])
        self.assertEqual(untested_inputs(_exchange(inline, method="GET")), [])


class TemplateCallerTests(DispatchCase, unittest.TestCase):
    """A template injection behind each kind of input, and the same page printing it as text."""
    KINDS = {"nested": ('{"filter": {"name": "hello", "size": 3}}', None, "/filter/name"),
             "graphql": (_GRAPHQL, None, "/variables/f/name"),
             "multipart": (_MULTIPART, _FORM_DATA, "title")}

    def run_leg(self, kind, evaluates, body="", **finding):
        text, headers, name = self.KINDS[kind]

        def handler(method, path, sent_headers, sent):
            value = str(body_value(_exchange(sent, headers or dict(sent_headers)), name) or "")
            if evaluates:
                value = _PRODUCT.sub(lambda m: str(int(m[1]) * int(m[2])), value)
            return 200, {}, f"<p>{value}</p>"
        self.start(handler)
        exchange = self.capture("/render", "POST", body or text, headers)
        (report,) = self.dispatch(exchange, "ssti", ["ssti"], settings={"mutating_ceiling_by_check": {"ssti": 20}},
                                  **finding)
        return report

    def test_an_evaluated_input_confirms(self):
        for kind in self.KINDS:
            with self.subTest(kind):
                self.assertEqual(self.run_leg(kind, True).status, "confirmed")

    def test_the_same_page_that_prints_it_does_not(self):
        for kind in self.KINDS:
            with self.subTest(kind):
                report = self.run_leg(kind, False)
                self.assertEqual((report.status, report.control_outcome), ("not_confirmed", ""))
                self.assertLessEqual(len(self.app.sent), 20)

    def test_the_input_a_finding_names_is_found_by_path_or_last_key(self):
        many = json.dumps({**{f"k{i}": "x" for i in range(14)}, "filter": {"name": "hello"}})
        for named in ("filter.name", "/filter/name", "name", "filter[name]"):
            with self.subTest(named):
                report = self.run_leg("nested", True, many, parameter_name=named, parameter_location="body")
                self.assertEqual(report.status, "confirmed", report.summary)
        report = self.run_leg("nested", False, many)
        self.assertNotEqual((report.status, report.control_outcome), ("not_confirmed", ""))

    def test_a_graphql_document_with_inline_arguments_is_not_called_clean(self):
        body = json.dumps({"query": 'mutation M($n: String) { rename(id: 7, name: $n) { id } }',
                           "variables": {"f": {"name": "hello"}}})
        report = self.run_leg("graphql", False, body)
        self.assertEqual((report.status, report.control_outcome), ("not_confirmed", "partial_coverage"))
        self.assertIn("GraphQL document", report.summary + report.evidence)


class StoredWriteTests(DispatchCase, unittest.TestCase):
    def test_no_operator_goes_into_a_nested_id_of_a_put_or_patch(self):
        captured = {"id": 7, "city": "Rome", "owner": {"id": 5}, "lines": [{"productId": 3}]}
        for method in ("PUT", "PATCH"):
            for named in ({}, {"parameter_name": "owner.id", "parameter_location": "body"},
                          {"parameter_name": "/lines/0/productId", "parameter_location": "body"}):
                with self.subTest(method, **named):
                    self.start(lambda *_a: (200, {"Content-Type": "application/json"}, '{"modified": 1}'))
                    exchange = self.capture("/api/items", method, json.dumps(captured))
                    self.dispatch(exchange, "nosql", ["nosql"],
                                  settings={"mutating_ceiling_by_check": {"nosql": 12}}, **named)
                    bodies = [json.loads(body) for sent, _p, body in self.app.sent if sent == method]
                    self.assertTrue(any(isinstance(b["id"], dict) for b in bodies), "the check never ran")
                    for body in bodies:
                        self.assertEqual((body["owner"], body["lines"]), (captured["owner"], captured["lines"]))


if __name__ == "__main__":
    unittest.main()
