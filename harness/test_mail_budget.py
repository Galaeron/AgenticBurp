"""The shipped number of mails of a run (mail_sink.max_mails): the reset flow's five classes and the mail header check
fit in one run, two applications on 127.0.0.1 and one mailbox; the pause and what a check may write are as before."""
import asyncio
import unittest

from harness import config_model
from harness.mail_sink import Settings, mailroom
from harness.run_context import RunContext
from harness.testing_fixtures import output_runs, output_server, reset_runs, reset_server
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators.mail_header_validator import LEAST, MailHeaderValidator
from harness.validators.reset_flow import CASES, LEG

setUpModule, tearDownModule = module_temp_store()
SHIPPED = config_model.shipped_config()["mail_sink"]


def one_run(reset_words: str, form_words: str, *, header_first: bool = False, mails: int = SHIPPED["max_mails"]):
    """(the results, the mails asked for) with the shipped number of mails, both checks in one run."""
    accounts, forms = reset_server.World(reset_words), output_server.World(form_words)

    async def go():
        run = RunContext.create(
            allowed_hosts=["127.0.0.1"], max_requests=5000,
            gate_config={**reset_runs.GATE, "mutating_ceiling_by_check": {LEG: 20, "mail_header": 20}},
            config={"mail_sink": {**reset_runs.SINK, "max_mails": mails, "wait_seconds": 0.5}})
        for user in ("alice", "bob"):
            run.sessions.register(f"identity:{user}", user, {"Authorization": f"Bearer {reset_server.TOKENS[user]}"},
                                  allowed_origins=[accounts.base], name=user)
            run.sessions.set_login(f"identity:{user}", accounts.login(user), accounts.base)
        run.experiment_context = {"captured": accounts.captures()}
        found = {}
        async with run:
            room = mailroom(run)
            assert await room.ready() == ""
            accounts.deliver = forms.deliver = reset_server.smtp_to(room.reader.port)

            async def header():
                found["mail_header"] = await MailHeaderValidator(allowed_hosts=["127.0.0.1"], run_context=run).validate(
                    output_runs.finding("mail_header"), forms.invitation())
            if header_first:
                await header()
            found.update(await reset_runs.ask(run, CASES))
            if not header_first:
                await header()
        return found, room.asked
    with LoopbackApp(accounts) as one, LoopbackApp(forms) as two:
        accounts.base, forms.base = one.base, two.base
        return asyncio.run(go())


class BudgetTests(unittest.TestCase):
    def test_what_ships(self):
        self.assertEqual((SHIPPED["max_mails"], Settings().max_mails), (34, 34))
        self.assertEqual((SHIPPED["seconds_between_mails"], Settings().seconds_between_mails), (3.0, 3.0))
        self.assertEqual(LEAST, 9)
        ceilings = config_model.shipped_config()["validators"].get("mutating_ceiling_by_check") or {}
        self.assertFalse({LEG, "mail_header"} & set(ceilings))

    def test_a_sound_application_is_judged_in_full_in_either_order(self):
        for first in (False, True):
            with self.subTest(header_first=first):
                found, asked = one_run("", "", header_first=first)
                self.assertEqual({k: r.status for k, r in found.items()}, dict.fromkeys((*CASES, "mail_header"), "not_confirmed"))
                self.assertFalse([r.summary for r in found.values() if "max_mails" in r.summary + (r.raw_output or "")])
                self.assertLessEqual(asked, 34)

    def test_every_flaw_at_once_is_proven_in_either_order(self):
        for first in (False, True):
            with self.subTest(header_first=first):
                found, asked = one_run(" ".join(reset_server.CASE_WORDS.values()), "raw_header", header_first=first)
                self.assertEqual({k: r.status for k, r in found.items()}, dict.fromkeys((*CASES, "mail_header"), "confirmed"))
                self.assertLessEqual(asked, 34)

    def test_what_does_not_fit_is_named_and_not_sent(self):
        found, asked = one_run(" ".join(reset_server.CASE_WORDS.values()), "raw_header", mails=25)
        self.assertEqual({found[c].status for c in CASES}, {"confirmed"})
        self.assertEqual(found["mail_header"].status, "skipped")
        self.assertIn("mail_sink.max_mails", found["mail_header"].summary)
        self.assertLessEqual(asked, 25)


if __name__ == "__main__":
    unittest.main()
