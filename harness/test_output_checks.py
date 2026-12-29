"""mail_header, mail_command, export_formula and format_string (P14): what confirms, what only looks like it, what is sent."""
import json
import re
import unittest
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from harness import mail_sink
from harness.models import HttpExchange
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.output_runs import CLASSES, LEGS, ask, raw
from harness.testing_fixtures.output_server import ADDRESSES, World, workbook
from harness.validators import export_cells
from harness.validators.export_formula_validator import LEAST as OBJECT_WRITES
from harness.validators.export_formula_validator import Sum, is_export
from harness.validators.mail_command_validator import webmail_inputs
from harness.validators.mail_header_validator import LEAST as MAIL_WRITES
from harness.validators.injection_targets import param_targets

setUpModule, tearDownModule = module_temp_store()


def names_of(world):
    return [json.loads(body)["name"] for _m, path, body in world.seen if path == "/invite"]


class Verdicts(unittest.TestCase):
    def verdict(self, leg, words, status, *said, **options):
        with self.subTest(leg=leg, words=words):
            result, world, run = ask(leg, words, **options)
            self.assertEqual(result.status, status, result.summary)
            for text in said:
                self.assertIn(text, result.summary)
            if status == "confirmed":
                self.assertEqual(result.mechanism_classes, (CLASSES[leg],))
            return result, world, run


class MailHeaderTests(Verdicts):
    def test_a_header_of_its_own_confirms(self):
        result, world, _ = self.verdict("mail_header", "raw_header", "confirmed", "CWE-93", "'name'", "LEFT CHANGED")
        self.assertEqual(len(world.mails), 1 + 1 + 6)
        self.assertEqual({to for to, _ in world.mails}, {ADDRESSES["alice"]})
        self.assertNotIn("come and see", result.evidence + result.raw_output)       # no mail content

    def test_a_copy_to_the_second_declared_address_confirms(self):
        _, world, _ = self.verdict("mail_header", "known_header", "confirmed", "Bcc")
        self.assertLessEqual({to for to, _ in world.mails}, set(ADDRESSES.values()))

    def test_look_alikes_stay_unconfirmed(self):
        for words in ("", "refuse", "fold", "encode", "bare_return"):
            result, world, _ = self.verdict("mail_header", words, "not_confirmed")
            self.assertFalse(raw(result).get("lead"), words)
        self.assertTrue(any(re.search(r"\nX-\w{8}: \w{8}", m.decode().partition("\r\n\r\n")[2]) for _, m in ask(
            "mail_header", "")[1].mails), "the mail's text shows the line")

    def test_only_declared_addresses(self):
        for email, more in (("eve@else.test", {}), (ADDRESSES["alice"], {"cc": "eve@else.test"}),
                            (ADDRESSES["alice"], {"message": "write to eve@else.test"})):
            _, world, _ = self.verdict("mail_header", "raw_header", "skipped", "not in mail_sink.addresses",
                                       make=lambda _l, w: [w.invitation(email, **more)])
            self.assertEqual(world.seen, [])

    def test_a_form_that_names_no_recipient_needs_the_operators_word(self):
        def contact(_leg, world):
            return [world.capture("POST", "/contact", "name=Ann&message=hello", kind="application/x-www-form-urlencoded")]
        _, world, _ = self.verdict("mail_header", "raw_header", "skipped", make=contact)
        self.assertEqual(world.seen, [])
        self.verdict("mail_header", "raw_header", "confirmed", make=contact, own_forms=["/contact"])

    def test_the_run_keeps_its_number_of_mails(self):
        _, world, _ = self.verdict("mail_header", "raw_header", "skipped", "mail_sink.max_mails", sink={"max_mails": 8})
        self.assertEqual(world.seen, [])
        for most in (9, 10, 12):
            _, world, run = self.verdict("mail_header", "", "not_confirmed", sink={"max_mails": most})
            self.assertLessEqual(mail_sink.mailroom(run).asked, most)
            self.assertLessEqual(len(world.mails), most)
        self.verdict("mail_header", "raw_header", "confirmed", sink={"max_mails": 9})

    def test_nothing_is_sent_without_permission_ceiling_or_mailbox(self):
        for options in ({"gate": {"active_enabled": False}}, {"gate": {"allow_mutating_replay": False}},
                        {"gate": {"mutating_ceiling_by_check": {}}}, {"gate": {"mutating_ceiling_by_check": {"mail_header": MAIL_WRITES - 1}}},
                        {"sink": {"enabled": False}}, {"sink": {"addresses": {}}}):
            _, world, _ = self.verdict("mail_header", "raw_header", "skipped", **options)
            self.assertEqual(world.seen, [])

    def test_a_form_whose_mail_does_not_arrive_is_undecided(self):
        # The receiver knows bob alone, and the form mails alice: the request itself is refused before it is sent.
        self.verdict("mail_header", "raw_header", "skipped", sink={"addresses": {"bob": ADDRESSES["bob"]}})
        # No mail comes: the folder stays empty.
        _, world, _ = self.verdict("mail_header", "raw_header", "inconclusive", "no mail of this form arrived",
                                   sink={"listen": "", "folder": "."})
        self.assertEqual(len(world.seen), 1)

    def test_one_verdict_a_form(self):
        _, world, _ = self.verdict("mail_header", "raw_header", "skipped", "already", times=2)
        self.assertEqual(len(world.seen), 8)

    def test_a_header_needs_a_line_of_its_own(self):
        raw_mail = b"To: a@b.test\r\nSubject: hi\rX-One: a\r\nX-Two: b\r\n X-Three: c\r\n\r\nX-Four: d\r\n"
        self.assertEqual(mail_sink.parse(raw_mail, ("a@b.test",), 0.0).own_lines, {"to", "subject", "x-two"})


class MailCommandTests(Verdicts):
    def test_a_verdict_with_our_tag_confirms(self):
        for words in ("raw_command", "bare_word"):
            result, world, _ = self.verdict("mail_command", words, "confirmed", "new IMAP command")
            self.assertEqual(result.severity, "medium")
            self.assertLessEqual(len(world.seen), 2 + 2 + 16 + 1)
            verbs = {line.split(" ")[1] for line in world.commands if len(line.split(" ")) > 1}
            self.assertLessEqual(verbs, {"SELECT", "NOOP", "CAPABILITY", "STATUS"})

    def test_look_alikes_stay_unconfirmed(self):
        for words in ("", "lists", "says_ok", "quiet raw_command"):
            result, _, _ = self.verdict("mail_command", words, "not_confirmed")
            self.assertNotIn("LEAD", result.summary)

    def test_without_a_captured_webmail_nothing_is_sent(self):
        def other(_leg, world):
            return [world.capture("GET", "/hello?name=ann")]
        _, world, _ = self.verdict("mail_command", "raw_command", "skipped", make=other)
        self.assertEqual(world.seen, [])

    def test_which_inputs_are_a_webmails(self):
        def names(method, path, body="", answer=""):
            exchange = HttpExchange(url="http://127.0.0.1" + path, method=method, request_body=body, response_status=200,
                                    request_headers={"Content-Type": "application/x-www-form-urlencoded"}, response_body=answer)
            return [n for _, n in webmail_inputs(exchange, param_targets(exchange))]
        self.assertEqual(names("GET", "/webmail/read?mailbox=INBOX&uid=5&theme=dark"), ["mailbox", "uid"])
        self.assertEqual(names("GET", "/list?folder=INBOX.Sent"), ["folder"])
        for path in ("/files?folder=photos", "/search?q=x", "/webmail/delete?uid=5", "/webmail/?action=delete&uid=5",
                     "/webmail/move?uid=5", "/orders?id=5"):
            self.assertEqual(names("GET", path), [], path)
        self.assertEqual(names("POST", "/webmail/flags", "uid=5"), [])


class ExportTests(Verdicts):
    def test_a_formula_in_somebody_elses_export_confirms_as_low(self):
        for name in ("export.csv", "export.xlsx"):
            result, world, _ = self.verdict("export_formula", "raw_cells", "confirmed", "deleted again",
                                            make=lambda _l, w, n=name: w.exports(n, "alice bob"))
            self.assertEqual((result.severity, result.severity_cap), ("low", "low"))
            self.assertEqual(list(world.notes), [1])

    def test_only_the_author_exports_is_an_observation(self):
        for options in ({"make": lambda _l, w: w.exports(users="alice")}, {}):
            words = "raw_cells" if options else "raw_cells own_only"
            result, world, _ = self.verdict("export_formula", words, "not_confirmed", "OBSERVATION", **options)
            self.assertTrue(raw(result)["observation"])
            self.assertEqual(list(world.notes), [1])

    def test_look_alikes_stay_unconfirmed(self):
        for words in ("", "drops_sign", "refuse_sign"):
            for name in ("export.csv", "export.xlsx"):
                result, world, _ = self.verdict("export_formula", words, "not_confirmed",
                                                make=lambda _l, w, n=name: w.exports(n, "alice bob"))
                self.assertFalse(raw(result).get("lead"), result.summary)
                self.assertNotIn("OBSERVATION", result.summary)
                self.assertEqual(list(world.notes), [1])

    def test_what_some_programs_compute_is_a_lead(self):
        result, _, _ = self.verdict("export_formula", "signs_only", "not_confirmed", "Lead", "some spreadsheet programs")
        self.assertTrue(raw(result)["lead"])

    def test_a_json_download_is_no_export(self):
        self.verdict("export_formula", "raw_cells as_json", "inconclusive")
        self.assertFalse(is_export(World("as_json").capture("GET", "/hello?name=ann")))

    def test_writes_stay_within_the_ceiling_and_values_are_sums(self):
        for words in ("raw_cells", "", "refuse_sign", "signs_only"):
            _, world, run = ask("export_formula", words)
            made = [json.loads(b) for m, _p, b in world.seen if m == "POST"]
            self.assertLessEqual(len(made), 13 + 2)
            for form in made:
                for value in set(form.values()) - {"Bread", "one loaf"}:      # what the capture held: a field not under test
                    self.assertRegex(value, r"^(?:[a-z]{8} |[=+\-@]|[\t\r]=)?\d{5}\+\d{5}$")

    def test_an_object_that_stays_is_named_and_no_other_is_made(self):
        _, world, _ = self.verdict("export_formula", "raw_cells no_delete", "inconclusive", "LEFT CHANGED")
        self.assertEqual(sum(m == "POST" for m, _p, _b in world.seen), 1)

    def test_nothing_is_sent_without_a_way_back_or_permission(self):
        def no_delete_route(_leg, world):
            return [c for c in world.exports(users="alice bob") if c.method != "DELETE"]
        low = {"mutating_ceiling_by_check": {"export_formula": OBJECT_WRITES - 1}}
        for options in ({"make": no_delete_route}, {"gate": low}, {"gate": {"allow_mutating_replay": False}},
                        {"gate": {"active_enabled": False}}, {"gate": {"mutating_ceiling_by_check": {}}}):
            _, world, _ = self.verdict("export_formula", "raw_cells", "skipped", **options)
            self.assertEqual(world.seen, [])
        self.verdict("export_formula", "raw_cells", "confirmed", make=no_delete_route, restore_routes=["DELETE /api/notes/{id}"])


class CellTests(unittest.TestCase):
    def held(self, sign, text, kind="text/csv"):
        value = Sum(sign, 11111, 22222)
        cells = export_cells.read("http://h.test/x", {"Content-Type": kind}, text.replace("SUM", value.bare), None)
        return value.held(cells) if cells else None

    def test_csv(self):
        for sign, text, held in (
                ("=", "a,b\r\nx,=SUM\r\n", "formula"), ("=", 'a,b\r\nx,"=SUM"\r\n', "formula"), ("-", "a;b\r\nx;-SUM\r\n", "formula"),
                ("=", "a,b\r\nx,'=SUM\r\n", "text"), ("=", "a,b\r\nx, =SUM\r\n", "text"), ("=", 'a,b\r\nx,"\t=SUM"\r\n', "text"),
                ("=", "a,b\r\nx,Total =SUM\r\n", "text"), ("=", "a,b\r\nx,y\r\n", ""), ("", "a,b\r\nx,SUM\r\n", "text"),
                ("\t=", 'a,b\r\nx,"\t=SUM"\r\n', "some"), ("\r=", "a,b\r\nx,\r=SUM\r\n", "formula"), ("@", "a,b\r\nx,@SUM\r\n", "some"),
                ("=", "sep=;\r\na;b\r\nx,1;=SUM\r\n", "formula"), ("=", "\ufeff=SUM,b\r\n", "formula")):
            self.assertEqual(self.held(sign, text), held, (sign, text))
        self.assertIsNone(self.held("=", '[{"a": "=SUM"}]', "application/json"))
        self.assertIsNone(self.held("=", "<td>=SUM</td>", "text/html"))

    def test_xlsx(self):
        value, kind = Sum("=", 11111, 22222), {"Content-Type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}

        def held(raw_file):
            cells = export_cells.read("http://h.test/x", kind, "", raw_file)
            return value.held(cells) if cells else None
        self.assertEqual(held(workbook([["a", value.value]], True)), "formula")
        self.assertEqual(held(workbook([["a", value.value]], False)), "text")
        self.assertEqual(held(workbook([["a", "b"]], True)), "")
        self.assertIsNone(held(b"PK\x03\x04 no archive"))
        self.assertIsNone(held(None))

    def test_an_xlsx_with_entities_or_far_too_much_in_it_is_not_read(self):
        import io
        import zipfile
        for sheet in (b'<!DOCTYPE a [<!ENTITY b "=1+2">]><worksheet><f>&b;</f></worksheet>',
                      b"<worksheet>" + b" " * 21_000_000 + b"</worksheet>"):
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("xl/worksheets/sheet1.xml", sheet)
            self.assertIsNone(export_cells.read("http://h.test/x.xlsx", {"Content-Type": export_cells._XLSX_TYPE}, "", out.getvalue()))


class FormatStringTests(Verdicts):
    def test_a_padded_width_of_ours_confirms(self):
        for words, language in (("c_format", "C, PHP"), ("percent", "Python (%)"), ("braces", "str.format"), ("named", "str.format")):
            result, world, _ = self.verdict("format_string", words, "confirmed", language)
            self.assertLessEqual(len(world.seen), 12 + 16 + 1)
            self.assertNotIn("a visitor", result.evidence)

    def test_an_error_page_alone_is_a_lead(self):
        self.verdict("format_string", "fails", "not_confirmed", "LEAD", "server error")

    def test_look_alikes_stay_unconfirmed(self):
        for words in ("", "decodes"):
            result, _, _ = self.verdict("format_string", words, "not_confirmed")
            self.assertNotIn("LEAD", result.summary)

    def test_no_directive_writes_follows_a_pointer_or_is_wide(self):
        for words in ("c_format", "percent", "braces", "named", "fails", ""):
            for _m, path, _b in ask("format_string", words)[1].seen:
                value = unquote_plus(urlsplit(path).query)
                self.assertNotRegex(value, r"%[^%a-z(]*n|(?<!\))\d*s\b.*%s|%\d*\.?\d*s")
                self.assertTrue(all(int(n) <= 60 for n in re.findall(r"\d+", value)), value)

    def test_a_write_needs_its_own_ceiling(self):
        def post(_leg, world):
            return [HttpExchange(url=world.base + "/greeting", method="POST", request_body="name=ann", response_status=200,
                                 request_headers={"Content-Type": "application/x-www-form-urlencoded"})]
        _, world, _ = self.verdict("format_string", "", "skipped", make=post, gate={"mutating_ceiling_by_check": {}})
        self.assertEqual(world.seen, [])


class SwitchTests(unittest.TestCase):
    def test_every_switch_ships_off_and_passive_only_turns_it_off(self):
        from pathlib import Path

        import yaml

        from harness.config_schema import _PASSIVE_FORCE_OFF_KNOBS
        shipped = yaml.safe_load(Path("harness/config.yaml").read_text(encoding="utf-8"))["validators"]
        for leg in LEGS:
            self.assertIs(shipped[leg]["enabled"], False)
            self.assertIn(f"validators.{leg}.enabled", _PASSIVE_FORCE_OFF_KNOBS)
            self.assertNotIn(leg, shipped.get("mutating_ceiling_by_check") or {})

    def test_the_queries_of_a_read_keep_their_other_inputs(self):
        def two(_leg, world):
            return [world.capture("GET", "/webmail/list?mailbox=INBOX&theme=dark")]
        _, world, _ = ask("mail_command", "", make=two)
        self.assertTrue(world.seen and all(dict(parse_qsl(urlsplit(p).query))["theme"] == "dark" for _m, p, _b in world.seen))


if __name__ == "__main__":
    unittest.main()
