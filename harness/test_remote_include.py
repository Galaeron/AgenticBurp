"""remote_include: a page the server includes from our listener. Practice targets only, reads only."""
import unittest
from unittest import mock

from harness.collaborator import Collaborator
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.upload_runs import ask, writes
from harness.validators import remote_include_validator, value_probe
from harness.validators.remote_include_validator import RemoteIncludeValidator

setUpModule, tearDownModule = module_temp_store()
LEG = "remote_include"


class IncludeTests(unittest.TestCase):
    def setUp(self):
        self.listener = Collaborator()
        self.addCleanup(self.listener.stop)

    def ask(self, words, **more):
        return ask(LEG, words, options={"collaborator": self.listener}, **more)

    def test_a_page_that_is_included_and_run_is_confirmed_by_reads_alone(self):
        for words, requests in (("includes", 18), ("includes adds_ending", 19)):
            with self.subTest(words=words):
                result, world, _ = self.ask(words)
                self.assertEqual(result.status, "confirmed", result.summary)
                self.assertEqual((writes(world), len(world.log)), ([], requests))

    def test_look_alikes(self):
        for words, requests in (("", 2), ("shows", 2), ("sums", 2)):
            with self.subTest(words=words):
                result, world, _ = self.ask(words)
                self.assertEqual(result.status, "not_confirmed", result.summary)
                self.assertGreaterEqual(len(world.log), requests)
                self.assertLess(len(world.log), 18)

    def test_the_bare_numbers_decide(self):
        async def always(*_):
            return True
        with mock.patch.object(value_probe.Probe, "proves", always):
            self.assertEqual(self.ask("sums")[0].status, "confirmed")       # without the control it would be

    def test_what_is_not_asked(self):
        result, world, _ = self.ask("includes", practice=())
        self.assertEqual((result.status, world.log), ("skipped", []))
        self.assertIn("practice target", result.summary)
        with mock.patch.object(remote_include_validator, "page_language", return_value="jsp"):
            result, world, _ = self.ask("includes")
        self.assertEqual((result.status, world.log), ("skipped", []))

    def test_only_a_parameter_that_names_a_page(self):
        world = ask(LEG, "")[1]
        for query, wanted in (("page=home", ["page"]), ("x=home.php&id=4", ["x"]), ("id=4&q=red", []), ("url=http://a.test/", [])):
            capture = world.capture("GET", f"/index.php?{query}")
            self.assertEqual([name for _, name in RemoteIncludeValidator.candidates(capture)], wanted, query)


if __name__ == "__main__":
    unittest.main()
