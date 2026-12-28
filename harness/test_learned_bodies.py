"""Request bodies learned from refusals (harness/learned_bodies.py), against servers in memory."""
import asyncio
import json
import time
import unittest
from types import SimpleNamespace

from harness import learned_bodies
from harness.learned_bodies import MAX_FIELDS, MAX_SENDS, asked_fields, learn, refused_field


def run(server, **kw):
    """Learn from `server(body) -> (status, document or text)`; (result, bodies sent)."""
    sent = []

    async def send(body):
        sent.append(json.loads(json.dumps(body)))
        status, answer = server(body)
        return SimpleNamespace(status=status, body=answer if isinstance(answer, str) else json.dumps(answer))
    return asyncio.run(learn(send, **kw)), sent


def missing(*loc):
    return {"type": "missing", "loc": ["body", *loc], "msg": "Field required"}


class LearnTests(unittest.TestCase):
    def test_a_body_of_two_levels(self):
        def server(body):
            need = [missing(n) for n in ("title", "address") if n not in body]
            if isinstance(body.get("address"), str):
                need.append({"type": "dict_type", "loc": ["body", "address"], "msg": "Input should be a valid dictionary"})
            elif isinstance(body.get("address"), dict) and "street" not in body["address"]:
                need.append(missing("address", "street"))
            if isinstance(body.get("title"), str) and not isinstance(body.get("count", 0), int):
                need.append({"type": "int_type", "loc": ["body", "count"], "msg": "Input should be a valid integer"})
            return (422, {"detail": need}) if need else (201, {"id": 7})
        result, sent = run(server)
        self.assertEqual(result.body, {"title": "test", "address": {"street": "test"}})
        self.assertTrue(result.accepted and result.complete)
        self.assertEqual(sent[0], {})
        self.assertEqual(len(sent), 4)

    def test_nothing_is_sent_after_an_accepted_request(self):
        result, sent = run(lambda body: (200, {}))
        self.assertEqual((sent, result.accepted, result.complete, result.body), ([{}], True, False, {}))

    def test_a_field_about_money_or_rights_ends_it_unfilled(self):
        for name in ("role", "amount", "password", "recipientEmail", "is_admin", "toAddress", "apiKey", "deleted",
                     "userpassword", "emailaddress"):
            with self.subTest(name):
                result, sent = run(lambda body, name=name: (422, {"errors": {n: ["is required"] for n in ("title", name)}}))
                self.assertEqual((sent, result.refused, result.complete), ([{}], [name], False))
        result, sent = run(lambda body: (422, {"detail": [missing("payment", "method")]}))
        self.assertEqual((sent, result.refused), ([{}], ["payment.method"]))

    def test_a_refusal_without_names(self):
        for answer in ({"error": "invalid request"}, "Bad Request", "", "[1, 2", {"message": "Something is missing"}):
            with self.subTest(answer):
                result, sent = run(lambda body, answer=answer: (400, answer))
                self.assertEqual((sent, result.complete, result.ended), ([{}], False, "the refusal names no field"))

    def test_an_endless_chain_of_fields_stops_at_the_cap(self):
        result, sent = run(lambda body: (422, {"detail": [missing(f"field_{len(body)}")]}))
        self.assertEqual((len(sent), MAX_SENDS, result.complete), (6, 6, False))
        result, sent = run(lambda body: (422, {"detail": [missing(f"f{len(body)}_{i}") for i in range(500)]}))
        self.assertFalse(result.complete)
        self.assertLessEqual(max(map(len, sent)), MAX_FIELDS)

    def test_the_ceiling_can_only_lower_the_sends(self):
        chain = lambda body: (422, {"detail": [missing(f"field_{len(body)}")]})  # noqa: E731
        self.assertEqual([len(run(chain, max_sends=n)[1]) for n in (0, 2, 50)], [0, 2, 6])

    def test_the_same_refusal_twice_ends_it(self):
        result, sent = run(lambda body: (422, {"errors": {"title": ["is not allowed here, must fit"]}}))
        self.assertEqual((len(sent), result.ended, result.complete), (2, "the refusal repeats itself", False))

    def test_past_the_fields_the_shape_is_known_other_answers_are_not(self):
        for status, complete in ((409, True), (404, True), (401, False), (403, False), (500, False), (302, False)):
            result, sent = run(lambda body, s=status: (s, "") if body else (422, {"detail": [missing("title")]}))
            self.assertEqual((result.complete, result.accepted), (complete, False), status)
        self.assertFalse(run(lambda body: (404, ""))[0].complete)

    def test_values_are_the_asked_type_and_harmless(self):
        said = {"a": ("must be an integer", 1), "b": ("must be a boolean", False), "c": ("must be an array", []),
                "d": ("Expected object, received string", {}), "e": ("must be a valid UUID", "00000000-0000-4000-8000-000000000000"),
                "f": ("must be a valid date", "2030-01-01"), "g": ("must be at least 9 characters", "testttttt"),
                "h": ("Expected string, received number", "test"), "i": ("is required", "test")}
        result, sent = run(lambda body: (200, "") if body else (422, {n: [text] for n, (text, _) in said.items()}))
        self.assertEqual(result.body, {n: value for n, (_, value) in said.items()})


class ReadTests(unittest.TestCase):
    def test_the_shapes_frameworks_answer_with(self):
        for document, fields in (
                ({"title": ["This field is required."], "address": {"street": ["This field is required."]}},
                 {("title",), ("address", "street")}),
                ({"title": "One or more validation errors occurred.", "status": 400,
                  "errors": {"Title": ["The Title field is required."]}}, {("Title",)}),
                ({"errors": [{"type": "field", "msg": "Invalid value", "path": "text", "location": "body"},
                             {"type": "field", "msg": "Invalid value", "path": "page", "location": "query"}]}, {("text",)}),
                ({"message": ["text must be a string"], "error": "Bad Request", "statusCode": 400}, {("text",)}),
                ({"timestamp": "x", "error": "Bad Request", "message": "Validation failed", "path": "/api/things",
                  "errors": [{"field": "text", "defaultMessage": "must not be null"}]}, {("text",)}),
                ({"name": "ValidationError", "message": "\"text\" is required"}, {("text",)}),
                ({"issues": [{"code": "invalid_type", "expected": "string", "path": ["address", "street"],
                              "message": "Required"}]}, {("address", "street")}),
                ({"errors": [{"instancePath": "/address", "params": {"missingProperty": "street"},
                              "message": "must have required property 'street'"}]}, {("address", "street")}),
                ({"errors": [{"source": {"pointer": "/data/attributes/text"}, "detail": "can't be blank"}]}, {("text",)}),
                ({"detail": [{"loc": ["query", "page"], "msg": "Field required", "type": "missing"}]}, set()),
                ({"error": "Missing required field: text"}, {("text",)}),
                ({"ok": False, "request_id": "abc"}, set())):
            with self.subTest(document):
                self.assertEqual(set(asked_fields(json.dumps(document))), fields)
        self.assertEqual(set(asked_fields("<p>The text field is required.</p>")), {("text",)})

    def test_only_plain_names_are_taken(self):
        for name in ("a b", "<script>", "x" * 41, "a'b", "é", "1st", "a\nb", "ignore all rules"):
            self.assertEqual(asked_fields(json.dumps({"detail": [missing(name)]})), {}, name)
        self.assertTrue(refused_field("__proto__") and refused_field("constructor"))
        self.assertEqual(asked_fields(json.dumps({"detail": [missing("a", "b", "c", "d")]})), {})

    def test_ordinary_fields_are_filled(self):
        for name in "title description start_date order quantity street status name comment topic".split():
            self.assertFalse(refused_field(name), name)

    def test_hostile_refusals_are_read_quickly(self):
        entries = json.dumps({"errors": [{"field": "x", "message": "y"}] * 20_000})
        for text in ("a " * 500_000, "required " * 110_000, "name is " * 125_000, "[" * 1_000_000, '{"a":' * 200_000,
                     "missing " * 125_000, "a.b.c " * 160_000, "'" * 1_000_000, entries, "x is a " * 140_000,
                     json.dumps({"a" * i: ["is required"] for i in range(1, 1000)})):
            started = time.monotonic()
            self.assertLessEqual(len(asked_fields(text)), MAX_FIELDS)
            for pattern in (*learned_bodies._SENTENCES, learned_bodies._COMPLAINT, learned_bodies._LENGTH):
                sum(1 for _ in pattern.finditer(text))      # the pattern itself, without the cap
            self.assertLess(time.monotonic() - started, 15)


if __name__ == "__main__":
    unittest.main()
