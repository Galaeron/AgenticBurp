"""Hidden parameters: the search and its proof against pages in memory (harness/hidden_params.py).

One page reads one of 200 names and it is found; every page that only looks as if it did
finds nothing. The proof is also run against pages that know nothing but try to pass it:
the order of the requests is secret and random, so none does better than chance.
"""
import asyncio
import itertools
import random
import re
import time
import unittest
from unittest import mock
from urllib.parse import parse_qsl, urlsplit

from harness import answer_difference, hidden_names, hidden_params
from harness.answer_difference import CHANCE, TESTS, Answer, Reference, describe, prove, shuffled
from harness.hidden_names import WORDS, held, json_names, near_miss, random_like, random_value
from harness.hidden_params import MAX_FOUND, Stop, search

HTML = {"content-type": "text/html"}
NAMES = [n for n in WORDS if not held(n)]


def look(page, names=NAMES, limit=400, known=()):
    """Search `page(query dict) -> text | (status, text[, headers])`; (job, why, urls)."""
    urls = []

    async def ask(url, sent, values):
        urls.append(url)
        got = page(dict(parse_qsl(urlsplit(url).query, keep_blank_values=True)))
        if isinstance(got, Exception):
            raise got
        got = (200, got) if isinstance(got, str) else got
        return Answer(got[0], got[1], {**HTML, **(got[2] if len(got) > 2 else {})}, sent, values)
    job, why, _ = asyncio.run(search("http://t.example/p?sort=a", list(names), ask=ask, limit=limit, known=known))
    return job, why, urls


def names_of(job):
    return [f.name for f in job.found]


class FoundTests(unittest.TestCase):
    def one(self, page, name, **kw):
        job, why, urls = look(page, **kw)
        self.assertEqual(names_of(job), [name], why)
        return job.found[0], urls

    def test_one_name_among_two_hundred_that_adds_text(self):
        self.assertGreater(len(NAMES), 150)
        found, urls = self.one(lambda q: "<p>Shop</p>" + ("<p>draft</p>" if "preview" in q else ""), "preview")
        self.assertEqual(found.proof(), {
            "parameter": "preview", "changed": "the answer gained the text 'draft'", "with_name": 12,
            "with_random_names": 12, "chance": "1 in 2704156"})
        self.assertLess(len(urls), 80)
        self.assertTrue(all(u.startswith("http://t.example/p?sort=a") for u in urls))

    def test_each_kind_of_change(self):
        for page, said in (
                (lambda q: (400, "bad limit") if "limit" in q else "ok", "status became 400"),
                (lambda q: (200, "ok", {"content-type": "application/json"}) if "limit" in q else "ok", "type became"),
                (lambda q: (200, "ok", {"location": "/x"}) if "limit" in q else "ok", "redirected to /x"),
                (lambda q: "<i>a</i>" if "limit" in q else "<i>a</i><i>b</i>", "lost the text 'b'"),
                (lambda q: f"<i>{q.get('limit', '')}</i>", "its value came back")):
            with self.subTest(said):
                self.assertIn(said, self.one(page, "limit")[0].proof()["changed"])

    def test_found_on_a_page_that_also_varies_and_repeats_every_name(self):
        def page(q):
            rows = "".join(f"<li>{k} {v}</li><li>{k[:4]}</li>" for k, v in q.items())
            return f"<p>{random.random()}</p>{rows}" + ("<p>draft</p>" if "preview" in q else "")
        # Any name leaves text of its own here, so new text is no evidence; a new status is.
        self.assertEqual(names_of(look(page)[0]), [])
        self.one(lambda q: (400 if "preview" in q else 200, page(q)), "preview", names=NAMES[:20] + ["preview"])

    def test_two_parameters_one_of_which_hides_the_other(self):
        def page(q):
            return (400, "bad") if "limit" in q else "ok" + ("<b>x</b>" if "offset" in q else "")
        self.assertEqual(sorted(names_of(look(page)[0])), ["limit", "offset"])

    def test_a_page_with_a_low_parameter_limit_is_asked_in_small_groups(self):
        def page(q):
            return (400, "too many") if len(q) > 6 else "ok" + ("<b>x</b>" if "preview" in q else "")
        self.one(page, "preview")

    def test_at_most_five_names(self):
        job, _, _ = look(lambda q: "".join(f"<b>{NAMES.index(k) * 7}</b>" for k in q if k in NAMES[:40]), limit=3000)
        self.assertEqual(len(job.found), MAX_FOUND)


class NothingFoundTests(unittest.TestCase):
    """Pages that look as if they read a name."""

    def quiet(self, page, **kw):
        job, why, urls = look(page, **kw)
        self.assertEqual(names_of(job), [], why)
        return why, urls

    def test_repeats_every_name(self):
        self.quiet(lambda q: "".join(f"<li>{k}={v}</li>" for k, v in q.items()))
        self.quiet(lambda q: (302, "", {"location": "/next?" + "&".join(f"{k}={v}" for k, v in q.items())}))

    def test_repeats_every_name_in_another_form(self):
        for shown in (lambda k: k.replace("_", " ").title(), lambda k: k[:3], lambda k: str(hash(k)),
                      lambda k: k[0], lambda k: k[-1], lambda k: str(len(k) * 7 + ord(k[0]))):
            self.quiet(lambda q, shown=shown: "".join(f"<li>{shown(k)}</li>" for k in q))

    def test_remembers_a_page_per_set_of_names(self):
        kept = {}
        self.quiet(lambda q: f"<p>{kept.setdefault(tuple(q), len(kept))}</p>")

    def test_remembers_a_page_per_name_of_one_letter(self):
        # Few one-letter names exist: the random ones must still differ from each other.
        for _ in range(500):
            kept = {}
            self.quiet(lambda q, kept=kept: f"<p>{kept.setdefault(tuple(q), len(kept))}</p>", names=["q"])

    def test_different_each_time(self):
        self.quiet(lambda q: f"<p>{random.random()}</p>")

    def test_one_of_two_pages_by_chance(self):
        for share in (0.5, 0.2, 0.05):
            for _ in range(20):
                self.quiet(lambda q, share=share: "<p>a</p>" if random.random() < share else "<p>b</p>")

    def test_two_servers_taking_turns(self):
        for cycle in ((0, 1), (0, 0, 1), (0, 1, 1), (0, 1, 0, 0, 1)):
            turn = itertools.cycle(cycle)
            self.quiet(lambda q, turn=turn: f"<p>server {next(turn)}</p>")

    def test_refuses_more_than_a_few(self):
        self.quiet(lambda q: (400, "too many") if len(q) > 6 else "ok")
        self.assertEqual(self.quiet(lambda q: (400, "too many") if len(q) > 2 else "ok")[0],
                         "refuses several names at once")

    def test_refuses_any_unknown_name(self):
        why, urls = self.quiet(lambda q: (400, "unknown " + list(q)[1]) if len(q) > 1 else "ok")
        self.assertEqual(why, "refuses every unknown name")
        self.assertLessEqual(len(urls), 5)

    def test_random_names_refused_as_well_end_it_at_once(self):
        count = itertools.count()
        why, urls = self.quiet(lambda q: (403, "no") if next(count) >= 8 else "ok")
        self.assertEqual((why, len(urls)), ("the endpoint began to refuse", 10))

    def test_starts_refusing_half_way(self):
        for after in range(1, 40, 3):
            for status in (403, 503):
                count = itertools.count()
                self.quiet(lambda q, count=count, after=after, status=status:
                           (status, "no") if next(count) >= after else "ok" + str(random.random() < 0.3))

    def test_changes_for_good_half_way(self):
        for after in range(1, 40):
            count = itertools.count()
            self.quiet(lambda q, count=count, after=after: "<p>new</p>" if next(count) >= after else "<p>old</p>")

    def test_a_part_of_the_name_is_no_evidence_even_when_random_names_show_nothing(self):
        """The names with one letter changed catch it on their own."""
        async def none(*_, **__):
            return set()
        with mock.patch.object(hidden_params, "any_name_marks", new=none):
            for shown in (lambda k: k[:3], lambda k: k[-3:], lambda k: k[0]):
                for _ in range(5):
                    self.quiet(lambda q, shown=shown: "".join(f"<li>{shown(k)}</li>" for k in q), limit=3000)

    def test_three_failed_proofs_end_the_endpoint(self):
        async def fails(*_, **__):
            return None
        with mock.patch.object(hidden_params, "prove", new=fails):
            job, why, _ = look(lambda q: "".join(f"<b>{NAMES.index(k) * 7}</b>" for k in q if k in NAMES), limit=3000)
        self.assertEqual((job.misses, why), (3, "the endpoint changes by itself"))

    def test_a_filter_that_refuses_a_word_is_not_a_parameter(self):
        job, _, _ = look(lambda q: (403, "blocked") if "debug" in q else "ok")
        self.assertEqual((names_of(job), job.blocked), ([], ["debug"]))

    def test_a_page_without_an_ordinary_answer_is_left_alone(self):
        for status in (401, 403, 404, 500):
            why, urls = self.quiet(lambda q, status=status: (status, "no"))
            self.assertEqual(len(urls), 1, why)

    def test_the_limit_binds_and_keeps_no_half_proof(self):
        for limit in (1, 5, 20, 35):
            why, urls = self.quiet(lambda q: "ok" + ("<b>x</b>" if "preview" in q else ""), limit=limit)
            self.assertLessEqual(len(urls), limit)
            self.assertIn("limit", why)
        begun = []

        async def begins(*_, **__):
            begun.append(True)
        for limit in range(20, 90):     # a proof begins only when it can be paid for
            begun.clear()
            with mock.patch.object(hidden_params, "prove", new=begins):
                job, why, urls = look(lambda q: "ok" + ("<b>x</b>" if "q" in q else ""), names=["q"], limit=limit)
            self.assertEqual(bool(begun), limit - 16 >= 24, (limit, len(urls)))

    def test_a_stop_ends_the_search_and_keeps_what_was_proved(self):
        first, last = NAMES[0], NAMES[-1]
        page = lambda q: Stop("slow") if last in q else "ok" + ("<b>x</b>" if first in q else "")  # noqa: E731
        job, why, _ = look(page)
        self.assertEqual((names_of(job), why), ([first], "slow"))


class ProofTests(unittest.TestCase):
    FACT = ("text", "b")

    def tries(self, page, count):
        """How often `page(turn)` passes the proof, out of `count`."""
        passed = 0
        for _ in range(count):
            turn = itertools.count()

            async def send(turn=turn):
                return Answer(200, page(next(turn)))
            passed += asyncio.run(prove(self.FACT, test=send, control=send)) is not None
        return passed

    def test_the_chance_is_that_of_guessing_the_order(self):
        self.assertEqual((TESTS, CHANCE), (12, 2_704_156))

    def test_orders_are_fair_and_never_put_every_test_together(self):
        orders = [shuffled() for _ in range(3000)]
        self.assertGreater(len({tuple(o) for o in orders}), 2900)
        for order in orders:
            self.assertEqual(sum(order), TESTS)
            text = "".join("10"[not named] for named in order)
            self.assertNotIn("1" * TESTS, text)
        for place in range(2 * TESTS):
            self.assertAlmostEqual(sum(o[place] for o in orders) / 3000, 0.5, delta=0.06)

    def test_an_order_with_every_test_together_is_drawn_again(self):
        together, mixed = [False] * 5 + [True] * TESTS + [False] * 7, [True, False] * TESTS
        with mock.patch.object(answer_difference, "_rng") as rng:
            draws = iter([together, mixed])
            rng.shuffle.side_effect = lambda order: order.__setitem__(slice(None), next(draws))
            self.assertEqual(shuffled(), mixed)

    def test_no_page_that_ignores_the_name_passes(self):
        for page in (lambda t: "ab"[t % 2], lambda t: "ab"[t < 12], lambda t: random.choice("ab"),
                     lambda t: "ab"[t % 3 == 0], lambda t: "b", lambda t: "a"):
            self.assertEqual(self.tries(page, 400), 0)

    def test_with_two_tests_a_page_by_chance_would_pass(self):
        """The defect control: the bound comes from the number of requests."""
        with mock.patch.object(answer_difference, "TESTS", 2):
            self.assertGreater(self.tries(lambda t: random.choice("ab"), 1000), 20)

    def test_every_answer_must_fit(self):
        async def run(wrong):
            turn = itertools.count()

            async def test():
                return Answer(200, "a" if next(turn) == wrong else "b")

            async def control():
                return Answer(200, "a")
            return await prove(self.FACT, test=test, control=control)
        self.assertIsNotNone(asyncio.run(run(-1)))
        for wrong in range(TESTS):
            self.assertIsNone(asyncio.run(run(wrong)))


class AnswerTests(unittest.TestCase):
    def test_a_name_that_is_an_ordinary_word_of_the_page_is_no_difference(self):
        """`id` stands on the page by chance; taking the name out must not make it news."""
        reference = Reference()
        reference.add(Answer(200, "<p>other</p>", HTML).about_too(("id",)))
        fact = next(f for f in reference.differences(Answer(200, "<p>the id</p>", HTML, ("id",), ("x1",)))
                    if f[0] == "text")
        self.assertTrue(Answer(200, "<p>the id</p>", HTML, ("zz",), ("y1",)).about_too(("id",)).shows(fact))

    def test_a_repeated_name_and_value_are_no_difference(self):
        def page(name, value):
            return Answer(200, f"<p>no filter {name} ({value})</p>", HTML, (name,), (value,))
        reference = Reference()
        reference.add(page("bcdfg", "k1"))
        reference.add(page("qrstv", "k2"))
        self.assertEqual({f[0] for f in reference.differences(page("limit", "z9"))}, set())

    def test_a_short_word_of_the_page_is_not_taken_for_a_longer_name(self):
        """A random one-letter name equals the tag `p` now and then; `draft` stays news."""
        control = Answer(200, "<p>shop</p>", HTML, ("p",), ("x1",)).about_too(("draft",))
        named = Answer(200, "<p>shop</p><p>draft</p>", HTML, ("draft",), ("y1",))
        reference = Reference()
        reference.add(Answer(200, "<p>shop</p>", HTML))
        fact, = reference.differences(named)
        self.assertFalse(control.shows(fact))

    def test_target_text_in_a_proof_is_short_and_printable(self):
        said = describe(("text", "\x1b[31m\u202e" + "x" * 500))
        self.assertLess(len(said), 130)
        self.assertTrue(said.isascii() and said.isprintable())

    def test_large_and_hostile_answers_are_read_quickly(self):
        for text in ("<" * 1_000_000, "a_" * 500_000, "x " * 500_000, "\n" * 1_000_000, "<p>q</p>" * 125_000,
                     "bcdfg" * 200_000, "[" * 1_000_000):
            started = time.monotonic()
            one = Answer(200, text, HTML, ("a_", "x", "q"), ("bcdfgbcdfg",) * 32)
            reference = Reference()
            reference.add(one)
            reference.differences(one)
            self.assertLess(time.monotonic() - started, 5)


class NameTests(unittest.TestCase):
    def test_the_list_is_ours_short_and_plain(self):
        self.assertLessEqual(len(WORDS), 200)
        self.assertEqual(len(set(WORDS)), len(WORDS))
        self.assertTrue(all(hidden_names.NAME.fullmatch(w) for w in WORDS))

    def test_names_that_act_are_held(self):
        for name in ("delete disable logout reset confirm pay cancel purge approve do_delete isDeleted "
                     "resetPassword signOut publish").split():
            self.assertTrue(held(name), name)
        for name in "q limit debug payment_method order status user_id preview".split():
            self.assertFalse(held(name), name)

    def test_the_operators_switch_admits_acts_but_never_a_delete_or_a_logout(self):
        self.assertFalse(held("approve", allow_actions=True))
        self.assertTrue(held("delete", allow_actions=True))
        self.assertTrue(held("logout", allow_actions=True))

    def test_random_names_keep_the_shape_and_spell_nothing(self):
        for name in ("user_Id2", "a-b", "page", "X"):
            for _ in range(200):
                made = random_like(name, WORDS)
                self.assertTrue(re.fullmatch(re.sub("[a-z]", "[a-z]", re.sub("[A-Z]", "#", re.sub(
                    r"\d", "~", name))).replace("#", "[A-Z]").replace("~", r"\\d".replace("\\\\", "\\")), made), made)
                self.assertFalse(held(made), made)
        self.assertEqual(len({random_value() for _ in range(2000)}), 2000)

    def test_a_near_miss_changes_one_letter_and_never_acts(self):
        for name in ("day", "preview", "user_id"):
            made = [near_miss(name, turn, WORDS) for turn in range(400)]
            self.assertFalse([m for m in made if m == name or held(m) or len(m) != len(name)])
            self.assertEqual({m[1:] for m in made[2::4]}, {name[1:]})
            self.assertEqual({m[:-1] for m in made[3::4]}, {name[:-1]})
            self.assertGreater(len(set(made[0::4])), 90)

    def test_names_come_from_json_forms_and_scripts(self):
        self.assertEqual(list(json_names('{"a": {"b": [{"c": 1}]}, "d": 2}')), ["a", "d", "b", "c"])
        text = "<input type=text name='first'><select id=x name=\"second\"> p.searchParams.get('third')"
        self.assertEqual(list(hidden_names._of_text(text)), ["first", "second", "third"])

    def test_hostile_sources_are_read_quickly(self):
        for text in ("<input " * 140_000, "<input name " * 90_000, "params.get( " * 90_000, "[" * 1_000_000,
                     '{"a":' * 200_000, "URLSearchParams(" * 66_000, "<input " + " name =" * 140_000):
            started = time.monotonic()
            list(hidden_names._of_text(text))
            list(json_names(text))
            for pattern in (hidden_names._FORM_NAME, hidden_names._SCRIPT_READ):
                sum(1 for _ in pattern.finditer(text))      # the pattern itself, without the cap
            self.assertLess(time.monotonic() - started, 10)


if __name__ == "__main__":
    unittest.main()
