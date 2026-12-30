"""P14's checks on servers that answer by turns or by chance, several hundred times each with fixed seeds, without sockets."""
import asyncio
import random
import re
import unittest
from unittest import mock

from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.output_runs import in_process
from harness.testing_fixtures.output_server import World
from harness.validators import random_order

setUpModule, tearDownModule = module_temp_store()


class Seeded:
    """The secret order from a fixed seed."""

    def __init__(self, seed):
        self.random = random.Random(seed)

    def SystemRandom(self):
        return self.random


def verdicts(leg, words, count, world=None):
    async def go():
        kinds = {}
        for seed in range(count):
            with mock.patch.object(random_order, "secrets", Seeded(seed)):
                result = await in_process(leg, words, seed, world(seed) if world else None)
            kinds[result.status] = kinds.get(result.status, 0) + 1
        return kinds
    return asyncio.run(go())


class Padded(World):
    """A page that pads what stands in the middle of the value to a width of its own choice, by chance."""

    def greet(self, name, words):
        width = self.random.randrange(21, 61)
        return 200, {}, f"<p>Hello {name[:8]}{'0' * width}{name[-8:]}</p>"


class Verdicts(World):
    """A webmail that gives one of two verdicts to any word, by chance."""

    def webmail(self, folder, words):
        return 200, {}, "\n".join(f"{w} {self.random.choice(('OK', 'NO'))}" for w in folder.split())


class Obliging(World):
    """Pages that do what the value names wherever it stands: a run as wide as any number in it, and a verdict for any word
    before a command. The twins of the same shape get the same."""

    def greet(self, name, words):
        width = next((int(n) for n in re.findall(r"[1-9]\d", name)), 0)
        return 200, {}, f"<p>Hello {name[:8]}{'0' * width}{name[-8:]}</p>"

    def webmail(self, folder, words):
        told = folder.split()
        return 200, {}, "\n".join(f"{a} {'OK' if b == 'NOOP' else 'NO'}" for a, b in zip(told, told[1:]) if b in ("NOOP", "STATUS"))


class ChanceTests(unittest.TestCase):
    COUNT = 300

    def test_a_server_that_reads_formats_every_second_time_is_not_confirmed(self):
        self.assertNotIn("confirmed", verdicts("format_string", "c_format turns", self.COUNT))

    def test_a_form_or_an_export_with_the_flaw_every_second_time_is_not_confirmed(self):
        self.assertNotIn("confirmed", verdicts("mail_header", "raw_header turns", self.COUNT))
        self.assertNotIn("confirmed", verdicts("export_formula", "raw_cells turns", self.COUNT))

    def test_a_webmail_that_ends_the_command_every_second_time_is_not_confirmed(self):
        self.assertNotIn("confirmed", verdicts("mail_command", "raw_command turns", self.COUNT))

    def test_a_page_that_pads_by_chance_is_not_confirmed(self):
        self.assertNotIn("confirmed", verdicts("format_string", "", self.COUNT, lambda s: Padded(
            "", seed=s, base="http://127.0.0.1:9")))

    def test_a_webmail_with_verdicts_by_chance_is_not_confirmed(self):
        self.assertNotIn("confirmed", verdicts("mail_command", "", self.COUNT, lambda s: Verdicts(
            "", seed=s, base="http://127.0.0.1:9")))

    def test_a_page_that_obliges_the_twin_as_well_is_not_confirmed(self):
        for leg in ("format_string", "mail_command"):
            self.assertEqual(verdicts(leg, "", 40, lambda s: Obliging("", seed=s, base="http://127.0.0.1:9")), {"not_confirmed": 40})

    def test_the_steady_flaw_is_confirmed_each_time(self):
        for leg, words in (("mail_header", "raw_header"), ("mail_command", "raw_command"), ("export_formula", "raw_cells"),
                           ("format_string", "c_format")):
            self.assertEqual(verdicts(leg, words, 20), {"confirmed": 20}, leg)

    def test_a_sound_application_is_never_confirmed(self):
        for leg in ("mail_header", "mail_command", "export_formula", "format_string"):
            self.assertNotIn("confirmed", verdicts(leg, "", 60), leg)


if __name__ == "__main__":
    unittest.main()
