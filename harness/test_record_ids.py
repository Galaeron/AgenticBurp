"""Record ids stay readable by format and place, and a secret's place never gets the benefit
(harness/record_ids.py). Ids are generated; each rule has its control."""
from __future__ import annotations

import base64
import json
import random
import time
import unittest
from unittest.mock import patch

from harness import cloud_redaction, record_ids
from harness.testing_fixtures import machine_speed, secret_sample as sample
from harness.testing_fixtures.machine_speed import allowance


def clean(text: str) -> str:
    return cloud_redaction.redact_pair("", text, known=[])[1]


def made(kind: str = "ObjectId", at: int = 0, seed: int = 1) -> str:
    return sample.record_id(kind, random.Random(f"{kind}{seed}"), at)


IDS = {kind: made(kind) for kind in sample.ID_KINDS}
MASK = "[REDACTED-RANDOM-1]"


class FormatTests(unittest.TestCase):
    def test_each_format_and_its_time_range(self):
        for kind in sample.ID_KINDS:
            for at, held in ((1_230_768_000, True), (1_230_767_990, False), (2_240_611_190, True),
                             (2_240_611_201, False)):
                if kind == "KSUID" and at < 1_400_000_000:
                    continue            # its own epoch starts in 2014
                with self.subTest(kind=kind, at=at):
                    self.assertEqual(record_ids.has_format(made(kind, at)), held)

    def test_look_alikes(self):
        for value in (IDS["ObjectId"][:-1], IDS["ObjectId"] + "0", IDS["ObjectId"][:23] + "G",
                      "4F" + IDS["ObjectId"][2:-1] + "a", IDS["ULID"][:-1] + "U",
                      "8" + IDS["ULID"][1:], "d" + IDS["CUID"][1:], "z" * 27):
            with self.subTest(value=value):
                self.assertFalse(record_ids.has_format(value))


class PlaceTests(unittest.TestCase):
    KEPT = ("GET /orders/{}/items HTTP/1.1", "http://a.test/api/v1/orders/{}?x=1", "/orders/{}", '"url": "/users/{}"',
            "?order_id={}&page=2", "a=1&userId={}", "id={}", '{{"_id": "{}"}}', '{{"_id": {{"$oid": "{}"}}}}',
            '{{"orderId":"{}"}}', "{{\\\"order_id\\\": \\\"{}\\\"}}", '{{"uuid": "{}"}}', '{{"customerRef": "{}"}}',
            '{{"ORDER_ID": "{}"}}', '{{"orderid": "{}"}}', "var o = {{authorId: '{}'}};", '{{"orderIds": ["{}"]}}')
    MASKED = ("the code is {} today", "/files/{}.pdf", "/orders/x-{}", "http://{}/", "?q={}", "?valid={}", "href='{}'",
              '{{"note": "{}"}}', '{{"paid": "{}"}}', '{{"names": ["{}"]}}', '{{"orderId": ["{}"]}}', "X-Order: {}",
              '{{"orderId": "{} and more"}}', "?order_id={}.x", '{{"orderIdx": ["{}"]}}', '{{"orderIds": ["{} and more"]}}',
              # The name, or the segment before, speaks of a secret.
              '{{"session_id": "{}"}}', '{{"sessionId": "{}"}}', '{{"sid": "{}"}}', "?jsessionid={}", "?auth_id={}",
              "?api_id={}", '{{"keyId": "{}"}}', '{{"tokenIds": ["{}"]}}', '{{"secretRef": "{}"}}', "?resetId={}",
              '{{"verificationId": "{}"}}', '{{"inviteId": "{}"}}', "?confirmation_id={}", "?magicId={}",
              "?activationId={}", "?unsubscribe_id={}", "/reset-password/{}", "/verify/{}", "/session/{}", "/sessions/{}",
              "/tokens/{}", "/api/{}", "/invites/{}/accept", "/magic-link/{}", "/auth/{}", "/authorize/{}",
              "/keys/{}", "/activate/{}", "/unsubscribe/{}", "/sess/{}", "/confirm/{}", "/secrets/{}")

    def test_every_format_in_every_place(self):
        for kind, value in IDS.items():
            for place in self.KEPT:
                with self.subTest(kind=kind, place=place):
                    self.assertEqual(clean(place.format(value)), place.format(value))
            for place in self.MASKED:
                with self.subTest(kind=kind, place=place):
                    self.assertNotIn(value, clean(place.format(value)))

    def test_the_place_alone_keeps_nothing(self):
        for value in (made(at=1_100_000_000), sample.secrets_of("hex", 1, held=False, low=32, high=32)[0]):
            for place in self.KEPT:
                self.assertNotIn(value, clean(place.format(value)))

    def test_words_that_only_contain_a_secret_word(self):
        for place in ("/monkeys/{}", "/authors/{}", "/presets/{}", "/capitals/{}", "/authorities/{}",
                      '{{"residentId": "{}"}}', '{{"monkeyId": "{}"}}'):
            text = place.format(IDS["ObjectId"])
            self.assertEqual(clean(text), text)

    def test_an_array_is_followed_to_its_end_and_no_further(self):
        ids = [made(seed=n) for n in range(300)]
        for separators in ((",", ":"), (", ", ": ")):
            text = json.dumps({"orderIds": ids, "note": ids[0][::-1] + "f", "codes": [ids[1]]}, separators=separators)
            out = json.loads(clean(text))
            self.assertEqual(out["orderIds"], ids)
            self.assertNotEqual(out["codes"], [ids[1]])
        text = json.dumps(json.dumps({"orderIds": ids[:3]}))
        self.assertEqual(clean(text), text)
        mixed = clean(json.dumps({"tokens": ids[:3], "orderIds": ids[3:5]}))
        self.assertTrue(all(v not in mixed for v in ids[:3]) and all(v in mixed for v in ids[3:5]))

    def test_inside_encoded_json(self):
        text = base64.b64encode(json.dumps({"orderId": IDS["ObjectId"], "k": "v"}).encode()).decode()
        self.assertEqual(clean(text), text)

    def test_the_switch_to_a_secret_is_one_name_away(self):
        value = IDS["ObjectId"]
        self.assertEqual(clean(f"/orders/{value}/reset/{value}"), f"/orders/{value}/reset/{MASK}")

    def test_how_many_random_secrets_pass_is_what_the_manual_says(self):
        manual = (sample.ROOT / "docs/USER_MANUAL.md").read_text(encoding="utf-8")
        self.assertIn("about 24 in 100 random 24-digit hex secrets", " ".join(manual.split()))
        for name, place, left, total in sample.id_report(1500):
            most = 0 if place == "anywhere else" else {"24 hex digits": .30, "27 letters and digits (KSUID)": .14}.get(
                name, .02)
            with self.subTest(name=name, place=place):
                self.assertLessEqual(left / total, most)

    def test_a_megabyte_of_ids(self):
        ids = [made(seed=n) for n in range(2000)]
        for text in (json.dumps({"orderIds": ids * 18}), "".join(f"/orders/{i}" for i in ids * 15),
                     '"orderIds": ["' * 70_000):
            best = 9.0
            for _ in range(3):
                started = time.process_time()
                clean(text[:1_000_000])
                best = min(best, time.process_time() - started)
            self.assertLess(best, allowance(1.0))


class AllowanceTests(unittest.TestCase):
    def test_a_limit_is_stretched_for_a_slow_machine_and_only_so_far(self):
        for took, allowed in ((0.01, 1.0), (machine_speed.REFERENCE_SECONDS * 2, 2.0), (60.0, machine_speed.MOST)):
            with self.subTest(took=took), patch.object(machine_speed, "_work", lambda took=took: took):
                self.assertAlmostEqual(allowance(1.0), allowed)


if __name__ == "__main__":
    unittest.main()
