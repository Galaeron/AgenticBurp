"""The Unsafe agent page's server limits (harness/ui/unsafe_limits.js), driven under node by
testing_fixtures/ui_unsafe_agent_page.js against a fake server.

The page shows GET /settings' effective limits, configured values and change log; Apply
posts only the changed limits to POST /settings (any value above 0, whole for counts, no
upper bound) and shows the server's refusal as sent; the start form refills from the new
values. Offline, or without the server's block, it says so and shows no number."""
import unittest

from harness import server_routes_admin as admin
from harness.test_ui_unsafe_agent_page import HOSTILE, NODE, drive

LIMITS = ("40", "400000", "60", "1800", "12")


def writes(report: dict) -> list:
    return [(r["path"], r["body"]) for r in report["requests"] if r["method"] == "POST"]


@unittest.skipUnless(NODE, "node is not installed")
class UnsafeLimitsPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.limits = drive("limits")

    def test_the_card_shows_effective_configured_and_the_change_log(self):
        text = self.limits["steps"]["render"]["text"]
        self.assertIn("Server limits (the next run starts with these)", text)
        self.assertIn("Sends60 (config: 500)", text)
        self.assertIn("Turns40", text)
        self.assertNotIn("Turns40 (config", text)
        self.assertIn("settings " + HOSTILE, text)   # the change log's source, as text
        self.assertEqual(self.limits["serverFields"], {"Turns (max_turns)": "40", "Sends (max_sends)": "60"})
        self.assertIn(("GET", "/settings"), [(r["method"], r["path"]) for r in self.limits["requests"]])

    def test_apply_posts_only_the_changed_limits_with_no_upper_bound(self):
        steps = self.limits["steps"]
        render = steps["render"]["requests"]
        # A fraction for a count and an unchanged value send nothing.
        self.assertIn("limit max_sends must be a whole number", steps["fraction"]["text"])
        self.assertIn("Nothing changed", steps["unchanged"]["text"])
        self.assertEqual(steps["unchanged"]["requests"], render)
        # Apply asks first, listing each change as old -> new; declining sends nothing.
        self.assertIn("Change the server's unsafe agent limits?", self.limits["declineModal"])
        self.assertIn("Turns (max_turns)40 -> 9", self.limits["declineModal"])
        self.assertIn("Not applied", steps["declined"]["text"])
        self.assertEqual(steps["declined"]["requests"], render)
        self.assertIn("Sends (max_sends)60 -> 1000000000000", self.limits["applyModal"])
        self.assertNotIn("Turns", self.limits["applyModal"])   # only changed values are listed
        settings = [b for p, b in writes(self.limits) if p == "/settings"]
        self.assertEqual(settings, [{"unsafe_agent": {"limits": {"max_turns": 7}}},
                                    {"unsafe_agent": {"limits": {"max_sends": 1000000000000}}}])
        for body in settings:   # each body is one the real route model accepts
            admin.SettingsRequest.model_validate(body)
        # The server's 422 is shown as it sent it.
        self.assertIn('Refused (422): [{"loc":["body","unsafe_agent","limits","max_turns"],"msg":"refused '
                      + HOSTILE + '"}]', steps["server-422"]["text"])
        # After the change: re-read, the log grew, both forms show the new value.
        self.assertIn("Sends1000000000000 (config: 500)", steps["applied"]["text"])
        self.assertIn('{"max_sends":1000000000000}', steps["applied"]["text"])
        self.assertEqual(self.limits["serverFieldsAfter"]["Sends (max_sends)"], "1000000000000")
        self.assertEqual(self.limits["runFieldsAfter"]["max_sends"], "1000000000000")
        # The start form's untouched prefilled values are the server's: no per-run override sent.
        start = [b for p, b in writes(self.limits) if p == "/unsafe-agent/runs"]
        self.assertEqual(len(start), 1)
        self.assertNotIn("limits", start[0])

    def test_offline_or_no_block_says_so_and_shows_no_numbers(self):
        for scenario, reason in (("offline", "Failed to fetch"), ("no-block", "the server sent no unsafe agent limits")):
            with self.subTest(scenario=scenario):
                report = drive(scenario)
                render = report["steps"]["render"]
                self.assertIn("Server limits unavailable: " + reason + "; no values shown.", render["text"])
                text = render["text"]
                card = text[:text.index("Start an unsafe agent run")]
                limits_part = text[text.index("Limits for this run"):]
                for number in LIMITS:
                    self.assertNotIn(number, card + limits_part)
                self.assertEqual(set(report["runFields"].values()), {""})
                self.assertEqual(report["serverFields"], {"Turns (max_turns)": None, "Sends (max_sends)": None})
                self.assertNotIn("Apply server limits", [b for b, _ in render["buttons"]])
                # The run can still start; blank limits keep the server's.
                start = [b for p, b in writes(report) if p == "/unsafe-agent/runs"]
                self.assertEqual(len(start), 1)
                self.assertNotIn("limits", start[0])
        # Control: with the block the numbers are shown.
        self.assertIn("Turns40", self.limits["steps"]["render"]["text"])

    def test_the_script_sets_text_only(self):
        from harness import server_routes_ui
        script = (server_routes_ui.UI_DIR / "unsafe_limits.js").read_text(encoding="utf-8")
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(sink, script)
        self.assertLess(len(script.splitlines()), 350)


if __name__ == "__main__":
    unittest.main()
