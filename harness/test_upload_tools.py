"""upload_tools: a picture tool that fetches an address. Practice targets only; the listener is the harness's own."""
import asyncio
import random
import unittest
from unittest import mock

from harness.collaborator import Collaborator
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.upload_runs import Listener, ask, in_process, writes
from harness.validators import call_proof, upload_tools_validator
from harness.validators.upload_leg import UploadSettings

setUpModule, tearDownModule = module_temp_store()
LEG = "upload_tools"
QUICK = UploadSettings(callback_timeout=0.2)


class ToolTests(unittest.TestCase):
    def setUp(self):
        self.listener = Collaborator()
        self.addCleanup(self.listener.stop)

    def ask(self, words, **more):
        return ask(LEG, words, options={"collaborator": self.listener, "settings": QUICK}, **more)

    def test_a_tool_that_fetches_is_confirmed_and_every_file_removed(self):
        result, world, run = self.ask("renders")
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(sorted(writes(world)), ["DELETE"] * 10 + ["POST"] * 10)
        self.assertEqual(sorted(world.files), [1])
        self.assertEqual(run.gate.mutating_headroom(f"f-{LEG}", LEG)[1], 20)

    def test_look_alikes(self):
        for words, uploads in (("", 1), ("refuses", 1), ("previews", 2)):
            with self.subTest(words=words):
                result, world, _ = self.ask(words)
                self.assertEqual(result.status, "not_confirmed", result.summary)
                self.assertNotIn("Lead", result.summary)
                self.assertEqual(writes(world).count("POST"), uploads)
                self.assertEqual(sorted(world.files), [1])

    def test_with_less_room_it_is_a_lead(self):
        few = {"mutating_ceiling_by_check": {LEG: 19}}
        for more in ({"gate": few}, {"options": {"collaborator": self.listener, "settings": UploadSettings(max_files=9, callback_timeout=0.2)}}):
            with self.subTest(more=sorted(more)):
                result, world, _ = ask(LEG, "renders", **{"options": {"collaborator": self.listener, "settings": QUICK}, **more})
                self.assertEqual(result.status, "not_confirmed")
                self.assertIn("Lead", result.summary)
                self.assertEqual((writes(world).count("POST"), sorted(world.files)), (2, [1]))

    def test_no_listener_or_no_practice_target_uploads_nothing(self):
        result, world, _ = ask(LEG, "renders", options={"oob_callbacks_enabled": False})
        self.assertEqual((result.status, world.log), ("inconclusive", []))
        result, world, _ = self.ask("renders", practice=())
        self.assertEqual((result.status, world.log), ("skipped", []))

    def test_a_server_that_fetches_by_chance_is_not_confirmed(self):
        def confirmed(seeds, words="by_chance"):
            async def go():
                return [seed for seed in range(seeds) if (await in_process(
                    LEG, words, seed, {"collaborator": Listener(), "settings": QUICK})).status == "confirmed"]
            with mock.patch.object(call_proof.secrets, "SystemRandom", lambda: random.Random(7)):
                return asyncio.run(go())
        self.assertEqual(len(confirmed(5, "renders")), 5)
        self.assertLessEqual(len(confirmed(300)), 2)        # 0.7 ** 5 * 0.3 ** 5: about once in 2,450

        async def always(*_, **__):
            return call_proof.CallProof(call_proof.PROVEN)
        with mock.patch.object(upload_tools_validator, "closing_calls", always):
            self.assertGreater(len(confirmed(100)), 5)


if __name__ == "__main__":
    unittest.main()
