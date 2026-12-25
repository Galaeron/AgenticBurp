"""The web UI's Unsafe agent page (harness/ui/unsafe_agent.js), driven under node with a
minimal DOM and a fake server behind fetch (testing_fixtures/ui_unsafe_agent_page.js).

The page refuses with the server's reason and offers nothing to start while unsafe mode is
off or its acknowledgement is not valid; the full flow (start, status, approve, deny,
steer, pause, resume, cancel) reaches the /unsafe-agent routes with bodies the real route
models accept; no request carries an actor (the server takes it from the token); every
server string is shown as text. No network: the fake server is a JS function."""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

from pydantic import ValidationError

from harness import server_routes_ui, server_routes_unsafe_agent as routes

FIXTURE = Path(__file__).parent / "testing_fixtures" / "ui_unsafe_agent_page.js"
HOSTILE = "<img src=x onerror=alert(1)>"
NODE = shutil.which("node")
RUN = "/unsafe-agent/runs/run28"


def drive(scenario: str) -> dict:
    out = subprocess.run([NODE, str(FIXTURE), str(server_routes_ui.UI_DIR), scenario],
                         capture_output=True, text=True, encoding="utf-8", timeout=60, check=False)
    report = json.loads(out.stdout or "{}")
    if out.returncode or "error" in report:
        raise AssertionError(f"page run failed: {report.get('error')} {out.stderr}")
    return report


def keys_in(value) -> set:
    if isinstance(value, dict):
        return set(value) | {k for v in value.values() for k in keys_in(v)}
    if isinstance(value, list):
        return {k for v in value for k in keys_in(v)}
    return set()


@unittest.skipUnless(NODE, "node is not installed")
class UnsafeAgentPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.flow = drive("flow")

    def test_refused_page_shows_the_reason_and_nothing_to_start(self):
        for scenario, reason in (("refused", "off: set it in config.local.yaml " + HOSTILE),
                                 ("ack-invalid", "acknowledgement is not valid now " + HOSTILE)):
            with self.subTest(scenario=scenario):
                report = drive(scenario)
                render = report["steps"]["render"]
                self.assertIn(reason, render["text"])
                self.assertIn("only in config.local.yaml", render["text"])
                # Nothing to start or enable: no input, no button, and only the overview read.
                self.assertEqual((report["inputs"], render["buttons"]), (0, []))
                self.assertEqual([(r["method"], r["path"]) for r in report["requests"]],
                                 [("GET", "/ui/api/overview")])
        self.assertIn("acknowledgement has expired " + HOSTILE, drive("ack-invalid")["steps"]["render"]["text"])
        # Control: with a valid acknowledgement the same page offers the start form.
        self.assertIn(["Start unsafe agent run", False], self.flow["steps"]["render"]["buttons"])

    def test_the_flow_drives_every_route_in_order(self):
        writes = [(r["method"], r["path"], r["body"]) for r in self.flow["requests"] if r["method"] == "POST"]
        start = {"target_url": "https://captured.example/", "mode": "single", "limits": {"max_turns": 5000},
                 "exchanges": [{"method": "GET", "url": "https://captured.example/a"}]}
        self.assertEqual(writes, [
            ("POST", "/unsafe-agent/runs", start),          # refused once (403), then started
            ("POST", "/unsafe-agent/runs", start),
            ("POST", RUN + "/approvals/7", {"approved": True}),
            ("POST", RUN + "/approvals/8", {"approved": False}),
            ("POST", RUN + "/approvals/9", {"approved": True}),     # the proof replay, after one decline
            ("POST", RUN + "/steer", {"note": "focus on /api/orders"}),
            ("POST", RUN + "/pause", None),
            ("POST", RUN + "/resume", None),
            ("POST", RUN + "/cancel", None)])
        # The live view polls the run and its approvals.
        reads = {r["path"] for r in self.flow["requests"] if r["method"] == "GET"}
        self.assertTrue({RUN, RUN + "/approvals"} <= reads)
        steps = self.flow["steps"]
        self.assertIn("Refused (403): refused: target host 'x' is not the acknowledged target " + HOSTILE,
                      steps["start-refused"]["text"])
        self.assertIn("Pause causeoperator_paused: " + HOSTILE, steps["paused"]["text"])
        self.assertIn("turns3 / 40", steps["started"]["text"])
        self.assertIn("Phaserecon " + HOSTILE, steps["started"]["text"])
        self.assertIn("Approved request 7 as api:operator-token:0123456789ab (Op)", steps["approved"]["text"])
        self.assertIn("Denied request 8 as", steps["denied"]["text"])
        buttons = {name: dict(steps[name]["buttons"]) for name in ("started", "paused", "cancelled")}
        self.assertEqual((buttons["started"]["Pause"], buttons["started"]["Resume"]), (False, True))
        self.assertEqual((buttons["paused"]["Pause"], buttons["paused"]["Resume"]), (True, False))
        self.assertTrue(all(buttons["cancelled"][b] for b in ("Pause", "Resume", "Cancel run", "Send note")))

    def test_auto_mode_starts_without_a_capture_and_lists_its_agents(self):
        report = drive("crawl")
        self.assertIn("None: the agent crawls the target itself", report["sources"])
        self.assertIn("pasted exchanges are not JSON", report["steps"]["no-paste"]["text"])
        posts = [r["body"] for r in report["requests"] if r["method"] == "POST"]
        self.assertEqual(posts, [{"target_url": "https://captured.example/", "mode": "auto"}])
        self.assertEqual(server_routes_ui.unsafe_agent_view(None, {})["modes"], ["single", "wave", "parallel", "auto"])
        self.assertIn("Sub-agents (1)", report["steps"]["started"]["text"])
        self.assertIn("test /item " + HOSTILE, report["steps"]["started"]["text"])

    def test_the_supervisors_reviews_show_reason_advice_and_next_step_as_text(self):
        text = self.flow["steps"]["started"]["text"]
        for part in ("Supervisor reviews (2 of at most 3)", "Model review-model; 2 turns and 70 tokens",
                     "6 steps in a row brought nothing new", "Probe: crawl /admin " + HOSTILE,
                     "What would tell: a page", "crawl {}", "the call failed"):
            self.assertIn(part, text)

    def test_the_target_is_read_only_and_run_limits_start_as_the_servers_with_no_cap(self):
        self.assertEqual(self.flow["target"], {"value": "https://captured.example/", "readonly": True})
        # Prefilled from GET /settings' effective limits (sends changed at run time: 60, not the
        # configured 500); no upper bound on the field, and 5000 turns (over the old 40 cap) is sent.
        self.assertEqual(self.flow["runFields"], {"max_turns": "40", "max_tokens": "400000", "max_sends": "60",
                                                  "wall_clock_seconds": "1800", "recon_steps": "12"})
        self.assertIsNone(self.flow["limitMax"])
        bad = self.flow["steps"]["not-positive"]
        self.assertEqual(bad["requests"], self.flow["steps"]["render"]["requests"])   # nothing sent
        self.assertIn("limit max_turns must be a number above 0", bad["text"])
        # A live run shows the server limit changes made while it ran.
        self.assertIn("Server limit changes while running (this run keeps its own)", self.flow["steps"]["started"]["text"])
        self.assertIn("Targetcaptured.exampleOperatorOp " + HOSTILE, self.flow["startModal"])

    def test_approvals_show_each_request_in_full_and_cancel_asks_first(self):
        self.assertEqual(self.flow["approveButtons"], 3)
        self.assertIn("request_id7agentagent-1toolhttp_sendsummaryhttp_send POST /api/" + HOSTILE,
                      self.flow["steps"]["started"]["text"])
        self.assertIn("summaryhttp_send POST /api/" + HOSTILE, self.flow["approveModal"])
        self.assertFalse(self.flow["denyOpenedModal"])
        for step in self.flow["steps"].values():
            self.assertFalse([b for b, _ in step["buttons"] if "all" in b.lower()], "no approve-all control")
        # Declining the cancel question sends nothing; confirming sends the cancel.
        self.assertIn("Cancel unsafe agent run run28?", self.flow["cancelModal"])
        sent_after = [r["path"] for r in self.flow["requests"][self.flow["requestsAfterDecline"]:]]
        self.assertEqual(sent_after[0], RUN + "/cancel")
        self.assertNotIn(RUN + "/cancel", [r["path"] for r in self.flow["requests"][:self.flow["requestsAfterDecline"]]])

    def test_a_request_shows_what_a_yes_lets_out_and_can_be_read_whole(self):
        shown, whole = (self.flow["steps"][s]["text"] for s in ("started", "whole"))
        self.assertIn("What Approve lets out:DELETE https://captured.example/api/x?all=1\n  body: cut " + HOSTILE,
                      shown)
        self.assertNotIn("body_omitted", shown)     # the fields the text repeats are not listed again
        self.assertIn("the whole body " + HOSTILE, whole)
        self.assertNotIn("body: cut", whole)
        # Only the request that was cut short offers it.
        self.assertEqual([b for b, _ in self.flow["steps"]["started"]["buttons"]].count("Show it whole"), 1)

    def test_a_proof_replay_approval_is_its_own_kind_with_the_lead_details(self):
        text = self.flow["steps"]["started"]["text"]
        # The agent's own requests and the harness proof replay carry different labels.
        self.assertEqual(text.count("Agent tool call"), 2)
        self.assertEqual(text.count("Harness proof replay"), 1)
        proof = text[text.index("Harness proof replay"):]
        self.assertIn("LeadL-3 " + HOSTILE + "MethodPOSTURLhttps://captured.example/api/basketWriting sends (at most)6", proof)
        self.assertIn("nothing is replayed and the lead stays a lead", proof)
        agent = text[text.index("Agent tool call"):text.index("Harness proof replay")]
        self.assertNotIn("Writing sends", agent)   # control: an agent request has no proof fields
        # Approve asks first with the proof's details; declining sends nothing.
        for shown in (self.flow["proofDeclineModal"], self.flow["proofModal"]):
            self.assertIn("Approve this harness proof replay (up to 6 writing sends)?", shown)
            self.assertIn("URLhttps://captured.example/api/basket", shown)
        posts = [r for r in self.flow["requests"] if r["method"] == "POST"]
        self.assertNotIn(RUN + "/approvals/9", [r["path"] for r in posts[:self.flow["requestsAfterProofDecline"]]])
        self.assertIn("Approved request 9 as", self.flow["steps"]["proof-approved"]["text"])

    def test_shell_tools_status_shows_the_first_unmet_condition(self):
        text = self.flow["steps"]["render"]["text"]
        self.assertIn("Sandbox bash and browser tools off", text)
        self.assertIn("Off: refused: no live egress proof is recorded on this machine " + HOSTILE, text)
        self.assertIn("`python tools/egress_proxy_live_proof.py --build`", text)
        self.assertIn("Checked for http://captured.example/ now", text)
        on = drive("limits")["steps"]["render"]["text"]
        self.assertIn("Sandbox bash and browser tools on", on)
        self.assertNotIn("Off: ", on)
        # Read-only: the card offers nothing to press, and without the field there is no card.
        card = text[text.index("Sandbox bash and browser tools"):text.index("This page cannot turn them on.")]
        self.assertNotIn("Sandbox bash", drive("offline")["steps"]["render"]["text"])
        self.assertFalse([b for b, _ in self.flow["steps"]["render"]["buttons"] if b in card])

    def test_the_actor_is_never_taken_from_the_page(self):
        for r in self.flow["requests"]:
            with self.subTest(path=r["path"]):
                self.assertLessEqual(set(r["headers"]), {"Accept", "Authorization", "Content-Type"})
                self.assertEqual(r["headers"]["Authorization"], "Bearer synthetic-ui-token")
                self.assertFalse(keys_in(r["body"]) & {"actor", "host", "scope", "phase", "operator"})
        # Every body is one the real route models accept (they refuse unknown keys) ...
        model_of = {"/unsafe-agent/runs": routes.UnsafeAgentStartRequest, RUN + "/steer": routes.UnsafeAgentSteer}
        for r in self.flow["requests"]:
            if r["body"] is not None:
                model = model_of.get(r["path"], routes.UnsafeAgentAnswer)
                model.model_validate(r["body"])
        # ... and an actor in the answer body is refused (control).
        with self.assertRaises(ValidationError):
            routes.UnsafeAgentAnswer.model_validate({"approved": True, "actor": "someone-else"})

    def test_server_strings_render_as_text(self):
        created = set(self.flow["created"]) | set(drive("ack-invalid")["created"])
        self.assertFalse(created & {"img", "script", "iframe", "object", "a"})
        self.assertIn("Targethttps://captured.example/" + HOSTILE, self.flow["steps"]["started"]["text"])
        # Leads in report order, unsafe-reproduced below confirmed with its own label, unknown verbatim last.
        text = self.flow["steps"]["started"]["text"]
        tiers = text[text.index("Leads by tier"):]
        self.assertLess(tiers.index("CONFIRMED1"), tiers.index("UNSAFE-REPRODUCED (below confirmed)1"))
        self.assertLess(tiers.index("UNSAFE-REPRODUCED (below confirmed)1"), tiers.index("LEAD2"))
        self.assertLess(tiers.index("LEAD2"), tiers.index(HOSTILE + "1"))
        self.assertIn("not a confirmation", tiers)
        script = (server_routes_ui.UI_DIR / "unsafe_agent.js").read_text(encoding="utf-8")
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(sink, script)
        self.assertNotIn('"actor"', script)


if __name__ == "__main__":
    unittest.main()
