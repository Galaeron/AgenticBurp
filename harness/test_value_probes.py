"""code_eval, argument_option and page_directives: what confirms, what stays unconfirmed, what is sent.

The pages run on the tiny interpreters of testing_fixtures/value_engines.py. Pages that answer by
chance or by turns are driven several hundred times, without a wire and without waiting.
"""
import asyncio
import html
import itertools
import json
import random
import re
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, parse_qsl, urlsplit

import httpx

from harness.models import Finding, HttpExchange
from harness.testing_fixtures import value_engines as engines
from harness.testing_fixtures.fake_run import bind_run
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import argument_option_validator as av
from harness.validators import call_proof
from harness.validators import code_eval_validator as cv
from harness.validators import page_directives_validator as pv
from harness.validators import random_order
from harness.validators import value_probe as vp


setUpModule, tearDownModule = module_temp_store()

LEGS = {"code_eval": cv.CodeEvalValidator, "argument_option": av.ArgumentOptionValidator,
        "page_directives": pv.PageDirectivesValidator}
FETCHED = "HTTP/1.1 200 OK\nfeed"
LOG = "commit 1f0c9d2e4b7a68350c1d9e8f7a6b5c4d3e2f1a0b\nAuthor: Ann <ann@shop.invalid>"


class Listener:
    """The collaborator's calls, answered at once. `fetch` is what a page calls it with."""
    advertise_host = "127.0.0.1"

    def __init__(self):
        self.hits, self.made = set(), itertools.count()

    def token(self):
        return f"oob{next(self.made)}x"

    def url(self, token):
        return f"http://127.0.0.1:9/{token}"

    def fetch(self, url):
        self.hits.add(url.rsplit("/", 1)[-1])
        return "ok"

    def was_hit(self, token):
        return token in self.hits

    async def wait_for_any(self, tokens, timeout=0):
        return next((t for t in tokens if t in self.hits), None)


def finding(label, **kw):
    return Finding(vulnerability_class=label, confidence=0.5, severity="high", summary="s", evidence="e",
                   suggested_test="t", basis="derived", finding_id="f", **kw)


def capture(param="name", value="ann", method="GET", answer="", content="text/html", body=""):
    path = "/page" if method != "GET" else f"/page?{param}={value}"
    return HttpExchange(url="http://127.0.0.1" + path, method=method, request_body=body,
                        request_headers={"Content-Type": "application/x-www-form-urlencoded"} if body else {},
                        response_status=200, response_headers={"Content-Type": content}, response_body=answer)


def build(name, listener=None, **kw):
    return LEGS[name](allowed_hosts=["127.0.0.1"], timeout=0, collaborator=listener,
                      oob_callbacks_enabled=listener is not None, **kw)


CAPTURES = {"code_eval": {}, "page_directives": {},
            "argument_option": {"param": "url", "value": "http://shop.invalid/", "answer": FETCHED}}


def drive(name, page, listener=None, **kw):
    """(result, values sent) of one input whose answers are `page(value)`: a text or (status, text)."""
    leg, sent = build(name, listener), []
    leg.run_context = SimpleNamespace(probed_inputs={}, gate=None, sessions=SimpleNamespace(
        bind_headers=lambda headers: (None, headers)))
    exchange = capture(**{**CAPTURES[name], **kw})

    async def send(probe, url, body, restore_ref=""):
        value = parse_qs(urlsplit(url).query, keep_blank_values=True)[exchange.url.split("?")[1].split("=")[0]][0]
        probe.sent += 1
        sent.append(value)
        answer = page(value)
        status, text = answer if isinstance(answer, tuple) else (200, answer)
        return SimpleNamespace(status=status, body=text, artifact_id=f"a{len(sent)}", ok=True, executed=True)
    with patch.object(vp.Probe, "_send", send):
        return asyncio.run(leg.validate(finding(leg.mechanism_class), exchange)), sent


def evaluated(language, source, **kw):
    """A page that puts the value into `source` ({}) and evaluates the whole."""
    def page(value):
        try:
            return f"<p>{engines.evaluate(language, source.format(value), **kw)}</p>"
        except engines.BadSource:
            return 500, "error"
    return page


class CodeEvalTests(unittest.TestCase):
    def test_every_language_and_place_is_confirmed(self):
        for language, named in (("js", "JavaScript"), ("python", "Python"), ("ruby", "Ruby"), ("php", "PHP")):
            joint = "." if language == "php" else "+"
            for source, place in (("{}", "as a whole"), ("'Hi '" + joint + "'{}'", "inside a single"),
                                  ('"Hi "' + joint + '"{}"', "inside a double")):
                with self.subTest(language=language, place=place):
                    result, sent = drive("code_eval", evaluated(language, source))
                    self.assertEqual(result.status, "confirmed", result.summary)
                    named = named if source == "{}" or language in ("js", "php") else "Python or Ruby"
                    self.assertIn(f"{named} expression {place}", result.summary)
                    self.assertEqual("no closed formula language" in result.evidence, source == "{}")
                    self.assertEqual(result.mechanism_classes, ("code_eval",))
                    self.assertEqual(result.impact_facts, {"code_execution": True})
                    self.assertEqual(sent[-1], "ann")
                    self.assertLessEqual(len(sent), 12 + 16 + 1)
                    self.assertTrue(result.baseline_artifact_id and result.attack_artifact_id
                                    and result.control_artifact_ids)

    def test_the_request_never_holds_the_product_and_no_function_is_called(self):
        for form in cv.FORMS:
            for op in "*:":
                sent = cv.expression(form, op)
                x, y = map(int, sent.literal.split(op))
                self.assertNotIn(str(x * y), sent.value)
                self.assertIsNone(re.search(r"[A-Za-z]\s*\(", sent.value), sent.value)
                self.assertEqual(len(sent.value), len(cv.expression(form).value))

    def test_a_closed_formula_language_is_a_lead_as_a_whole_value_only(self):
        """As jexl and simpleeval do: joins text and numbers, knows none of the language's names."""
        for language in ("js", "python", "php"):
            result, sent = drive("code_eval", evaluated(language, "{}", closed=True))
            self.assertEqual(result.status, "not_confirmed", result.summary)
            self.assertIn("a field for formulas", result.summary)
            self.assertLessEqual(len(sent), 12)
            self.assertEqual(drive("code_eval", evaluated(language, "'{}'", closed=True))[0].status, "confirmed")

    def test_the_repeats_read_the_languages_own_name_too(self):
        for language in ("js", "python", "ruby", "php"):
            page = evaluated(language, "{}")
            examined = len(drive("code_eval", page)[1]) - 2 * vp.READ_REPEATS - 1
            result, _sent = drive("code_eval", changing(page, evaluated(language, "{}", closed=True), examined))
            self.assertIn("not every time", result.summary)

    def test_look_alikes_stay_unconfirmed(self):
        pages = {"echo": lambda v: v, "encoded echo": html.escape,
                 "echo without signs": lambda v: re.sub(r"\W", "", v),
                 "echo without the star": lambda v: v.replace("*", ""),
                 "today": lambda v: v + time.strftime(" %d %B %Y")}
        for name, page in pages.items():
            with self.subTest(name):
                result, sent = drive("code_eval", page)
                self.assertEqual(result.status, "not_confirmed", result.summary)
                self.assertNotIn("LEAD", result.summary)
                self.assertEqual(len(sent), 10)

    def test_a_calculator_is_a_lead(self):
        def page(value):
            return f"= {engines.evaluate('js', value)}" if re.fullmatch(r"[\d+*() ]+", value) else "numbers only"
        result, _sent = drive("code_eval", page)
        self.assertEqual(result.status, "not_confirmed")
        self.assertIn("LEAD", result.summary)
        self.assertIn("calculator", result.manual_verification)

    def test_a_page_that_works_out_any_pair_of_numbers_is_refuted_by_the_twin(self):
        def page(value):
            found = re.search(r"([a-z]{8})\D+(\d{3})\D(\d{3})\D+([a-z]{8})", value)
            return f"{found[1]}{int(found[2]) * int(found[3])}{found[4]}" if found else ""
        result, sent = drive("code_eval", page)
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertIn("which no evaluator computes", result.summary)
        self.assertLess(len(sent), 12)

    def test_a_product_beside_the_literal_is_a_lead(self):
        page = evaluated("js", "'{}'")
        for shown in (str, html.escape, json.dumps, lambda v: v.replace("*", "%2A")):
            result, _sent = drive("code_eval", lambda v, shown=shown: f"{page(v)} for {shown(v)}")
            self.assertEqual(result.status, "not_confirmed")
            self.assertIn("LEAD", result.summary)

    def test_a_template_that_computes_stays_ssti(self):
        for language, delimiters in (("js", ("{{", "}}")), ("js", ("${", "}")), ("js", ("<%=", "%>")),
                                     ("python", ("{{", "}}")), ("python", ("<%=", "%>")), ("php", ("{{", "}}"))):
            for quote in ("", "'", '"'):
                with self.subTest(language=language, delimiters=delimiters, quote=quote):
                    def page(value, language=language, delimiters=delimiters, quote=quote):
                        try:
                            return engines.template(language, f"Hi {delimiters[0]}{quote}{value}{quote}{delimiters[1]}",
                                                    delimiters)
                        except engines.BadSource:
                            return 500, "error"
                    result, sent = drive("code_eval", page)
                    self.assertEqual(result.status, "not_confirmed", result.summary)
                    self.assertIn("(ssti)", result.summary)
                    self.assertLessEqual(len(sent), 12)

    def test_plain_template_text_gives_nothing(self):
        def page(value):
            try:
                return engines.template("js", f"<p>{value}</p>")
            except engines.BadSource:
                return 500, "error"
        self.assertNotIn("LEAD", drive("code_eval", page)[0].summary)


class ArgumentOptionTests(unittest.TestCase):
    def test_a_program_that_reads_the_value_is_confirmed(self):
        result, sent = drive("argument_option", lambda v: engines.curl([v], lambda u: ""))
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("curl", result.summary)
        self.assertEqual(result.mechanism_classes, ("argument_injection",))
        self.assertLessEqual(len(sent), 12 + 16 + 1)
        result, _sent = drive("argument_option", lambda v: engines.git_log([v]), param="branch", value="main", answer=LOG)
        self.assertEqual(result.status, "confirmed", result.summary)

    def test_no_value_names_a_file_runs_a_program_or_loads_a_configuration(self):
        allowed = {"--version", "-version", "-V", "-v", "-h"}
        self.assertEqual({a for asks in av.ASKS.values() for a in asks} | set(av._ANY), allowed)
        for program in av.PROGRAMS:
            self.assertLessEqual(program.asks, allowed)
            self.assertTrue(program.asks & set(av.ASKS[program.kind]), program.name)

    def test_the_real_texts_of_programs_match_and_no_other_programs_do(self):
        real = {
            "curl": (engines.CURL, "curl: option --{o}: is unknown"),
            "wget": ("GNU Wget 1.21.4 built on linux-gnu.", "wget: unrecognized option '--{o}'"),
            "tar": ("tar (GNU tar) 1.35", "tar: unrecognized option '--{o}'"),
            "git": (engines.GIT_USAGE, "fatal: unrecognized argument: --{o}"),
            "ImageMagick": ("Version: ImageMagick 6.9.12-98 Q16 x86_64",
                            "convert-im6.q16: unrecognized option `-{o}' @ error/convert.c/ConvertImageCommand/3258."),
            "ffmpeg": ("ffmpeg version 6.1.1 Copyright (c) 2000-2023 the FFmpeg developers\nbuilt with gcc 13", "Unrecognized option '-{o}'.\nError splitting the argument list: Option not found"),
            "pandoc": ("pandoc 3.1.3\nFeatures: +server", "Unknown option --{o}.\nTry pandoc --help for more information."),
            "dig": ("DiG 9.18.28", "Invalid option: --{o}\nUsage:  dig [@global-server] [domain]"),
            "ping": ("ping from iputils 20240117", "ping: invalid option -- '-'")}
        programs = {p.name: p for p in av.PROGRAMS}
        for name, (text, error) in real.items():
            for shown in (text, html.escape(text), json.dumps(text)):
                out = SimpleNamespace(body=shown)
                self.assertEqual([p.name for p in av.PROGRAMS if p.says(out)], [name])
            self.assertTrue(programs[name].refuses("--qwx", SimpleNamespace(body=error.format(o="qwx"))), name)
            for other in ("No result for --qwx", "Unknown option: --qwx", "Unknown option --qwx", "Invalid option: --qwx",
                          "Unrecognized option '--qwx'", "unrecognized option --qwx"):
                self.assertFalse(programs[name].refuses("--qwx", SimpleNamespace(body=other)), (name, other))

    def test_only_a_program_whose_options_are_whole_words_gets_one_dash(self):
        self.assertEqual([p.name for p in av.PROGRAMS if p.dash != "--"], ["ImageMagick"])

        def convert(value):
            if value == "-version":
                return "Version: ImageMagick 6.9.12-98 Q16 x86_64\nLicense: free"
            what = "unrecognized option" if re.match(r"-\w", value) else "unable to open image"
            return f"convert-im6.q16: {what} `{value}' @ error/convert.c"
        result, _sent = drive("argument_option", convert, param="format", value="png", content="image/png")
        self.assertEqual(result.status, "confirmed", result.summary)

    def test_a_banner_that_comes_with_every_run_is_no_version_text(self):
        for text in ("ffmpeg version 6.1.1 Copyright (c) 2000-2023 the FFmpeg developers\n  built with gcc 13\nx: No such file",
                     "Version: ImageMagick 6.9.12-98 Q16 x86_64\nCopyright: (C) 1999\nUsage: convert [options ...] file"):
            self.assertEqual([p.name for p in av.PROGRAMS if p.says(SimpleNamespace(body=text))], [])

    def test_look_alikes_stay_unconfirmed(self):
        manual = f"No such word. {engines.GIT_USAGE}\ngit version 2.43.0\n{engines.CURL}"
        pages = {"always a version": lambda v: f"{FETCHED} {engines.CURL}",
                 "help for unknown words": lambda v: manual,
                 "echo": lambda v: v, "echo beside the manual": lambda v: f"{v} {manual}",
                 "manual found by the word with its dash": lambda v: manual if v.startswith("-") else "nothing"}
        for name, page in pages.items():
            with self.subTest(name):
                self.assertEqual(drive("argument_option", page)[0].status, "not_confirmed")

    def test_an_option_that_comes_back_or_an_error_that_is_missing_is_a_lead(self):
        for page in (lambda v: f"{v}: {engines.curl([v], lambda u: '')}",
                     lambda v: engines.CURL if v in ("--version", "-V") else "no"):
            result, _sent = drive("argument_option", page)
            self.assertEqual(result.status, "not_confirmed")
            self.assertIn("LEAD", result.summary)
        result, _sent = drive("argument_option", lambda v: engines.CURL)
        self.assertIn("which is no option", result.summary)

    def test_a_shell_stays_command_injection(self):
        for listener in (None, Listener()):
            get = listener.fetch if listener else (lambda u: "")
            result, _sent = drive("argument_option", lambda v: engines.through_a_shell(
                lambda words: engines.curl(words, get), v), listener)
            self.assertEqual(result.status, "not_confirmed", result.summary)
            self.assertIn("(command_injection)", result.summary)

    def test_a_blind_fetch_tool_is_confirmed_by_the_listener(self):
        listener = Listener()

        def page(value):
            engines.curl([value], listener.fetch)
            return "queued"
        result, sent = drive("argument_option", page, listener)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("--url", result.summary)
        self.assertLessEqual(len(sent), 12 + 16 + 1)

    def test_a_call_beside_the_option_as_text_is_a_lead(self):
        for name, sign in (("argument_option", "--url="), ("page_directives", "<esi:")):
            listener = Listener()

            def page(value, listener=listener, sign=sign):
                if sign in value and "http" in value:
                    listener.fetch(re.search(r"http://[\w.:/]+", value)[0])
                return html.escape(value)
            result, _sent = drive(name, page, listener)
            self.assertEqual(result.status, "not_confirmed")
            self.assertIn("came back as text too", result.summary)

    def test_a_blind_shell_stays_command_injection(self):
        listener = Listener()

        def page(value):
            engines.through_a_shell(lambda words: engines.curl(words, listener.fetch), value)
            return "queued"
        self.assertIn("(command_injection)", drive("argument_option", page, listener)[0].summary)

    def test_a_link_preview_is_a_lead_for_ssrf(self):
        for name in ("argument_option", "page_directives"):
            listener = Listener()

            def page(value, listener=listener):
                for url in re.findall(r"http://[\w.:/-]+", value):
                    listener.fetch(url)
                return "previewed"
            with self.subTest(name):
                result, _sent = drive(name, page, listener)
                self.assertEqual(result.status, "not_confirmed", result.summary)
                self.assertIn("(ssrf)", result.summary)

    def test_only_an_input_with_evidence_is_asked(self):
        def takes(exchange, found=None):
            return av.ArgumentOptionValidator.candidates(exchange, found)
        self.assertEqual(takes(capture("url", "http://a.invalid", answer="<p>card</p>")), [])
        self.assertEqual(takes(capture("colour", "red", answer=FETCHED)), [])
        self.assertEqual(takes(capture("url", "http://a.invalid", answer=FETCHED)), [("query", "url")])
        self.assertEqual(takes(capture("format", "png", content="image/png")), [("query", "format")])
        named = finding("command_injection", parameter_name="colour", parameter_location="query")
        self.assertEqual(takes(capture("colour", "red"), named), [("query", "colour")])
        # The coverage drive names every input in turn: no evidence.
        self.assertEqual(takes(capture("colour", "red"), named.model_copy(update={"parameter_only": True})), [])
        self.assertEqual(takes(capture("colour", "red"), finding("xss", parameter_name="colour")), [])
        result, sent = drive("argument_option", lambda v: "", param="colour", answer="<p>card</p>")
        self.assertEqual((result.status, sent), ("skipped", []))

    def test_the_listener_is_for_a_fetch_tool_only(self):
        listener = Listener()
        _result, sent = drive("argument_option", lambda v: "", listener, param="branch", value="main", answer=LOG)
        self.assertFalse([v for v in sent if "http" in v])


class PageDirectiveTests(unittest.TestCase):
    def test_a_server_that_reads_includes_is_confirmed(self):
        only_dates = re.compile(r"<!--#(?:if|else|endif).*?-->")
        no_dates = re.compile(r"<!--#(?:config|echo).*?-->")
        for name, page, shown in (
                ("dates", lambda v: engines.includes(only_dates.sub("", v)), "prints the date"),
                ("conditions", lambda v: engines.includes(no_dates.sub("", v)), "condition"),
                ("edge", lambda v: engines.edge_includes(v, lambda u: ""), "edge-side include elements")):
            with self.subTest(name):
                for _ in range(5):
                    result, sent = drive("page_directives", page)
                    self.assertEqual(result.status, "confirmed", result.summary)
                    self.assertIn(shown, result.summary)
                    self.assertEqual(result.mechanism_classes, ("page_directive_injection",))
                    self.assertLessEqual(len(sent), 12 + 16 + 1)

    def test_an_include_of_our_listener_is_confirmed(self):
        listener = Listener()

        def page(value):
            for url in re.findall(r'<esi:include src="([^"]*)"/>', value):
                listener.fetch(url)
            return "saved"
        result, sent = drive("page_directives", page, listener)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("listener", result.summary)
        self.assertLessEqual(len(sent), 12 + 16 + 1)

    def test_no_directive_runs_a_program_or_includes_a_file_and_no_alt_is_set(self):
        values = [make(twin=twin).value for _what, make in pv._READERS for twin in (False, True)]
        values += [pv.include("http://127.0.0.1:9/oob1x"), pv.include("http://127.0.0.1:9/oob1x", twin=True)]
        for value in values:
            self.assertIsNone(re.search(r"exec|cmd|virtual|file=|alt", re.sub(r"[a-z]{8}", "", value)), value)
        for _what, make in pv._READERS:
            self.assertEqual(len(make().value), len(make(twin=True).value))
        self.assertNotIn(time.strftime("%Y"), pv.date().value)

    def test_look_alikes_stay_unconfirmed(self):
        unknown = re.compile(r"<([\w:]+)[^>]*>.*?</\1>|<[^>]*>", re.S)
        pages = {"echo": lambda v: v, "encoded echo": html.escape,
                 "echo without brackets": lambda v: re.sub(r"[<>!#-]", "", v),
                 "tags dropped, text kept": lambda v: re.sub(r"<[^>]*>", "", v),
                 "comments dropped": lambda v: re.sub(r"<!--.*?-->", "", v),
                 "unknown elements dropped": lambda v: unknown.sub("", re.sub(r"<!--.*?-->", "", v)),
                 "today": lambda v: html.escape(v) + time.strftime(" %Y"),
                 "any date form is filled in": lambda v: time.strftime(v),
                 "any date form is filled in, comments dropped":
                     lambda v: re.sub(r'<!--.*?="|" -->.*', "", time.strftime(v))}
        for name, page in pages.items():
            with self.subTest(name):
                result, _sent = drive("page_directives", page)
                self.assertEqual(result.status, "not_confirmed", result.summary)
                self.assertNotIn("LEAD", result.summary)

    def test_elements_that_only_vanish_are_a_lead(self):
        result, _sent = drive("page_directives", lambda v: re.sub(r"<esi:remove>.*?</esi:remove>|<!--esi.*?-->", "", v))
        self.assertEqual(result.status, "not_confirmed")
        self.assertIn("LEAD", result.summary)
        self.assertIn("vanish", result.summary)

    def test_a_processed_directive_beside_its_text_is_a_lead(self):
        result, _sent = drive("page_directives", lambda v: engines.includes(v) + html.escape(v))
        self.assertEqual(result.status, "not_confirmed")
        self.assertIn("LEAD", result.summary)

    def test_without_a_listener_the_result_says_what_was_not_tested(self):
        result, _sent = drive("page_directives", html.escape)
        self.assertIn("calls to our listener", result.limitation)
        self.assertEqual(result.control_outcome, "partial_coverage")
        self.assertEqual(drive("page_directives", html.escape, Listener())[0].control_outcome, "")


RUNS = 400


def by_chance(rng, vulnerable, share):
    """The vulnerable page's answer in `share` of the requests, else a plain one."""
    return lambda value: vulnerable(value) if rng.random() < share else "Come back later."


class ChanceTests(unittest.TestCase):
    """Pages that would confirm if they answered so every time. The order of the repeats comes from a
    fixed seed, so no run differs from the last."""

    def setUp(self):
        rng = random.Random(20261228)
        for module in (random_order, call_proof):
            order = patch.object(module, "secrets", SimpleNamespace(SystemRandom=lambda: rng))
            order.start()
            self.addCleanup(order.stop)

    def confirmed(self, name, make, runs=RUNS, **kw):
        return sum(drive(name, make(), **kw)[0].status == "confirmed" for _ in range(runs))

    def test_a_page_that_processes_the_value_by_chance_or_by_turns(self):
        pages = {"code_eval": evaluated("js", "{}"), "argument_option": lambda v: engines.curl([v], lambda u: ""),
                 "page_directives": engines.includes}
        rng = random.Random(13)
        for name, page in pages.items():
            with self.subTest(name, page="by chance"):
                # It has the flaw, half of the time: 2 ** -8 after a first hit, so 1.6 of 400 at most on
                # average, and more than 10 once in a million runs of this test.
                self.assertLessEqual(self.confirmed(name, lambda p=page: by_chance(rng, p, 0.5)), 10)
            with self.subTest(name, page="by turns"):
                def turns(p=page):
                    turn = itertools.count()
                    return lambda value: p(value) if next(turn) % 2 else "Come back later."
                # One order in 12,870 fits the turns (random_order): two of them in 400 runs is 1 in 2,000.
                self.assertLessEqual(self.confirmed(name, turns), 1)

    def test_a_page_that_shows_known_texts_by_chance(self):
        rng = random.Random(14)

        def page():
            return lambda v: rng.choice([engines.CURL, engines.curl([v if v.startswith("-") else "--" + v]), FETCHED])
        self.assertEqual(self.confirmed("argument_option", page), 0)

    def test_a_page_that_works_out_whatever_it_finds_by_chance(self):
        rng = random.Random(15)

        def both(value):
            words, numbers = re.findall(r"[a-z]{8}", value), re.findall(r"\d{3}", value)
            return f"{words[0]}{int(numbers[0]) * int(numbers[1])}{words[1]}" if len(words) == len(numbers) == 2 else ""
        for share in (0.5, 0.75):
            self.assertEqual(self.confirmed("code_eval", lambda s=share: by_chance(rng, both, s)), 0)

        def dates(value):
            found = re.search(r"([a-z]{8})%Y([a-z]{8})", value)
            return f"{found[1]}{time.strftime('%Y')}{found[2]}" if found else ""
        for share in (0.5, 0.75):
            self.assertEqual(self.confirmed("page_directives", lambda s=share: by_chance(rng, dates, s)), 0)

    def test_a_preview_that_calls_by_chance_or_by_turns(self):
        rng = random.Random(16)
        for name in ("argument_option", "page_directives"):
            for how in ("chance", "turns"):
                confirmed = 0
                for _ in range(RUNS):
                    listener, turn = Listener(), itertools.count()

                    def page(value, listener=listener, turn=turn, how=how):
                        if rng.random() < 0.5 if how == "chance" else next(turn) % 2:
                            for url in re.findall(r"http://[\w.:/-]+", value):
                                listener.fetch(url)
                        return "previewed"
                    confirmed += drive(name, page, listener)[0].status == "confirmed"
                with self.subTest(name, how=how):
                    self.assertLessEqual(confirmed, 1)      # as above, for a page that takes turns

    def test_the_real_flaw_is_confirmed_every_time(self):
        for _ in range(60):
            self.assertEqual(drive("code_eval", evaluated("php", "'{}'"))[0].status, "confirmed")
            self.assertEqual(drive("argument_option", lambda v: engines.curl([v], lambda u: ""))[0].status, "confirmed")
            self.assertEqual(drive("page_directives", engines.includes)[0].status, "confirmed")


def changing(first, later, after):
    """`first` for the first `after` requests, then `later`."""
    count = itertools.count()
    return lambda value: (first if next(count) < after else later)(value)


class ClosingRepeatsTests(unittest.TestCase):
    """Pages that pass the examination and then answer otherwise: each condition of the closing
    repeats holds for every request."""

    def unconfirmed(self, name, first, later, listener=None, **kw):
        for _ in range(5):
            result, sent = drive(name, first, listener, **kw)
            self.assertEqual(result.status, "confirmed", result.summary)
            examined = len(sent) - 2 * vp.READ_REPEATS - 1
            result, sent = drive(name, changing(first, later, examined), listener, **kw)
            self.assertEqual(result.status, "not_confirmed", result.summary)
            self.assertRegex(result.summary, r"not every time|\(ssrf\)")
            self.assertGreater(len(sent), examined)

    def test_the_text_we_sent_comes_back_later(self):
        code = evaluated("js", "{}")
        self.unconfirmed("code_eval", code, lambda v: f"{code(v)} {html.escape(v)}")
        self.unconfirmed("page_directives", engines.includes, lambda v: engines.includes(v) + html.escape(v))

        def curl(value):
            return engines.curl([value], lambda u: "")
        self.unconfirmed("argument_option", curl, lambda v: curl(v) + (f" {v}" if v == "--version" else ""))

    def test_an_unsteady_page_gets_no_second_directive(self):
        for _ in range(5):
            result, sent = drive("page_directives", changing(engines.includes, lambda v: "", 2))
            self.assertIn("not every time", result.summary)
            self.assertFalse([v for v in sent if "timefmt" not in v and v != "ann"])

    def test_the_twin_does_it_too_later(self):
        code = evaluated("js", "{}")
        self.unconfirmed("code_eval", code, lambda v: code(v.replace(":", "*")))
        self.unconfirmed("page_directives", engines.includes, lambda v: engines.includes(v.replace("<!-- ", "<!--#")))

        def curl(value):
            return engines.curl([value], lambda u: "")
        self.unconfirmed("argument_option", curl, lambda v: engines.CURL if v == "version" else curl(v))
        self.unconfirmed("argument_option", curl, lambda v: "" if len(v) == 10 else curl(v))

    def test_calls_that_change_later(self):
        for name, letter in (("argument_option", "--url="), ("page_directives", "<esi:")):
            listener = Listener()

            def call(value, listener=listener):
                listener.fetch(re.search(r"http://[\w.:/]+", value)[0])

            def first(value, letter=letter, call=call):
                if letter in value and "http" in value:
                    call(value)
                return "saved"

            def all_called(value, call=call):
                call(value)
                return "saved"

            def comes_back(value, first=first):
                return first(value) + value

            seldom = itertools.count()

            def some(value, first=first, seldom=seldom, letter=letter):
                return "saved" if letter in value and next(seldom) % 5 == 0 else first(value)
            for later in (all_called, comes_back, some):
                with self.subTest(name, later=later.__name__):
                    self.unconfirmed(name, first, later, listener)
            examined = len(drive(name, first, listener)[1]) - 2 * vp.READ_REPEATS - 1
            self.assertIn("(ssrf)", drive(name, changing(first, all_called, examined), listener)[0].summary)


class SendingTests(unittest.TestCase):
    """Over the run's own transport: limits, writes, refusals."""

    def leg(self, name, page, *, listener=None, gate=None, **kw):
        leg, self.sent = build(name, listener, **kw), []

        def handler(request):
            body = request.content.decode()
            fields = dict(parse_qsl(body or request.url.query.decode(), keep_blank_values=True))
            self.sent.append((request.method, fields))
            answer = page(fields)
            status, text = answer if isinstance(answer, tuple) else (200, answer)
            return httpx.Response(status, text=text)
        bind_run(self, leg, ["127.0.0.1"], handler=handler, **({"gate_config": gate} if gate else {}))
        return leg

    def validate(self, leg, exchange, label=None, **kw):
        return asyncio.run(leg.validate(finding(label or leg.mechanism_class, **kw), exchange))

    ALLOWED = {"active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {n: 20 for n in LEGS}}

    def test_a_put_is_confirmed_within_its_ceiling_and_put_back(self):
        page = evaluated("js", "'{}'")
        leg = self.leg("code_eval", lambda f: page(f["name"]), gate=self.ALLOWED)
        result = self.validate(leg, capture(method="PUT", body="name=ann"))
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertLessEqual(len(self.sent), vp.WRITES_NEEDED)
        self.assertEqual(self.sent[-1], ("PUT", {"name": "ann"}))
        self.assertIn("captured value was sent again", result.summary)
        entries = leg.run_context.change_log.entries()
        self.assertEqual({e["restore_status"] for e in entries}, {"restored", "restore_send"})

    def test_an_unconfirmed_put_is_put_back_and_a_failed_restore_is_said(self):
        for back, words in ((200, "captured value was sent again"), (500, "LEFT CHANGED")):
            leg = self.leg("code_eval", lambda f, back=back: (back if f["name"] == "ann" else 200, "ok"), gate=self.ALLOWED)
            result = self.validate(leg, capture(method="PUT", body="name=ann"))
            self.assertEqual(result.status, "not_confirmed")
            self.assertEqual(self.sent[-1], ("PUT", {"name": "ann"}))
            self.assertIn(words, result.summary)

    def test_a_post_says_what_it_left(self):
        leg = self.leg("page_directives", lambda f: "ok", gate=self.ALLOWED)
        result = self.validate(leg, capture(method="POST", body="name=ann"))
        self.assertIn(f"LEFT CHANGED: {len(self.sent)} POST(s)", result.summary)

    def test_a_write_without_its_gates_sends_nothing(self):
        for gate, code in (({"active_enabled": True}, "mutating_replay_off"),
                           ({"active_enabled": True, "allow_mutating_replay": True}, "ceiling_missing"),
                           ({"active_enabled": True, "allow_mutating_replay": True,
                             "max_mutating_requests_per_finding": 20}, "ceiling_missing"),
                           ({**self.ALLOWED, "mutating_ceiling_by_check": {"code_eval": 18}}, "ceiling_too_low")):
            with self.subTest(code):
                leg = self.leg("code_eval", lambda f: "ok", gate=gate)
                result = self.validate(leg, capture(method="POST", body="name=ann"))
                self.assertEqual((result.status, self.sent), ("skipped", []))
                self.assertEqual(result.guardrail["code"], code)

    def test_a_method_that_is_not_replayed_sends_nothing(self):
        for method in ("DELETE", "HEAD"):
            leg = self.leg("code_eval", lambda f: "ok", gate=self.ALLOWED)
            exchange = capture().model_copy(update={"method": method})
            self.assertEqual((self.validate(leg, exchange).status, self.sent), ("skipped", []))

    def test_the_limits_of_an_input_and_of_a_run(self):
        self.assertEqual((vp.MAX_REQUESTS, vp.MAX_INPUTS), (12, 20))
        leg = self.leg("code_eval", lambda f: "ok", max_requests_per_input=4)
        result = self.validate(leg, capture())
        self.assertEqual((result.status, len(self.sent)), ("inconclusive", 4))
        self.assertIn("limit of 4 requests", result.limitation)
        self.assertEqual(build("code_eval", max_requests_per_input=99).max_requests, 12)
        leg = self.leg("code_eval", lambda f: "ok", max_inputs=2)
        exchange = capture().model_copy(update={"url": "http://127.0.0.1/page?a=1&b=2&c=3"})
        result = self.validate(leg, exchange)
        self.assertEqual({k for _m, f in self.sent for k, v in f.items() if v not in "123"}, {"a", "b"})
        self.assertIn("limit of 2 inputs", result.limitation)
        self.assertEqual(result.control_outcome, "partial_coverage")
        before = len(self.sent)
        self.validate(leg, exchange)        # asked before in this run: the answers stand
        self.assertEqual(len(self.sent), before)

    def test_a_target_that_asks_to_wait_ends_the_check(self):
        for status in (429, 503):
            leg = self.leg("page_directives", lambda f, status=status: (status, "slow down"))
            exchange = capture().model_copy(update={"url": "http://127.0.0.1/page?a=1&b=2"})
            result = self.validate(leg, exchange)
            self.assertEqual(result.status, "inconclusive")
            self.assertIn(str(status), result.limitation)
            self.assertFalse([f for _m, f in self.sent if f["b"] != "2"])

    def test_out_of_scope_sends_nothing(self):
        leg = self.leg("code_eval", lambda f: "ok")
        exchange = capture().model_copy(update={"url": "http://elsewhere.invalid/page?name=ann"})
        self.assertEqual((self.validate(leg, exchange).status, self.sent), ("skipped", []))

    def test_labels(self):
        exchange = capture("url", "http://a.invalid", answer=FETCHED)
        code, option, directive = (build(n) for n in LEGS)
        for leg, asked in ((code, ("Code Injection", "RCE", "eval injection")),
                           (option, ("OS Command Injection", "argument injection")),
                           (directive, ("SSI injection", "ESI Injection", "server-side include injection"))):
            for label in asked:
                self.assertTrue(leg.applies(finding(label), exchange), label)
            self.assertFalse(leg.applies(finding("ssti"), exchange))
        # Asked for the command class, but never its proof.
        self.assertFalse(code.claims_class(finding("Code Injection"), exchange))
        self.assertFalse(option.claims_class(finding("command_injection"), exchange))
        self.assertTrue(option.claims_class(finding("argument_injection"), exchange))


class OffTests(unittest.TestCase):
    """Off: not registered, and an analysis sends what it sent without them."""

    def test_the_shipped_configuration(self):
        from harness.validators.registry import ValidatorRegistry
        registry = ValidatorRegistry({"validators": {"active_enabled": True}})
        for name in LEGS:
            self.assertNotIn(name, registry.validators)
            section = getattr(registry.factory.validators, name)
            self.assertIs(section.enabled, False)
            self.assertEqual((section.max_requests_per_input, section.max_inputs), (12, 20))

    def test_an_analysis_sends_the_same_requests(self):
        from harness.testing_fixtures import clean_twin_run
        from harness.validators import factory
        names = ["formula", "remote-log"]

        def sent(off):
            """(method, path without random parts) of every request of one analysis."""
            seen = []
            original, config_of = clean_twin_run._analyse, clean_twin_run.twin_config

            async def analyse(orch, twin, *args, **kw):
                await original(orch, twin, *args, **kw)
                seen.extend(re.sub(r"=[^&\s]*", "=", str(line)) for line in twin.sent)

            def config(*args, **kw):
                made = config_of(*args, **kw)
                for name in LEGS:
                    made["validators"][name]["enabled"] = False
                    if off == "absent":
                        del made["validators"][name]
                return made
            specs = {k: v for k, v in factory.SPECS.items() if off != "absent" or k not in LEGS}
            with patch.object(clean_twin_run, "_analyse", analyse), patch.object(clean_twin_run, "twin_config", config), \
                    patch.object(factory, "SPECS", specs):
                clean_twin_run.run_twin(self, names, legs=("ssti", "command_injection", *LEGS) if off != "absent"
                                        else ("ssti", "command_injection"))
            return sorted(seen)
        self.assertEqual(sent("off"), sent("absent"))
        self.assertTrue(sent("off"))


if __name__ == "__main__":
    unittest.main()
