"""USER_MANUAL "Rules of engagement": the example is a valid configuration, and each thing the
table says a setting stops, or does not stop, is what the code does with that example."""
import datetime as dt
import re
import unittest
from pathlib import Path

import yaml

from harness import config_model
from harness.engagement_terms import EngagementTerms
from harness.ffuf_runner import run_sync as ffuf_run
from harness.run_context import RunContext
from harness.target_request_policy import TargetRequestPolicy
from harness.testing_fixtures.fake_store import module_temp_store
from harness.tool_runner import ToolRefusedByTerms, run_process
from harness import engagement_terms

setUpModule, tearDownModule = module_temp_store()

ROOT = Path(__file__).resolve().parent.parent
SECTION = re.search(r"^### Rules of engagement\n(.*?)^## ", (ROOT / "docs/USER_MANUAL.md").read_text(encoding="utf-8"),
                    flags=re.S | re.M)[1]
EXAMPLE = yaml.safe_load(re.search(r"```yaml\n(.*?)```", SECTION, flags=re.S)[1])
INSIDE = dt.datetime.fromisoformat("2027-01-22T17:59:00+01:00")
ACTIVE = {"validators": {"active_enabled": True, "allow_mutating_replay": True}}


def policy(**sections) -> TargetRequestPolicy:
    return TargetRequestPolicy.from_config(config_model.build_config(sections))


def gate(sections: dict):
    config = {**ACTIVE, **sections}
    return RunContext.create(allowed_hosts=["app.example.com"], config=config,
                             gate_config=config["validators"]).gate


def allowed(checked, method: str, path: str) -> bool:
    return checked.authorize(validator_name="t", method=method, url="https://app.example.com" + path).allowed


class ExampleTests(unittest.TestCase):
    def setUp(self):
        self.terms = EngagementTerms.from_mapping(EXAMPLE["engagement_terms"])

    def test_the_example_is_accepted_and_shipped_values_are_empty(self):
        config_model.build_config(EXAMPLE)
        self.assertFalse(policy().restricts)
        self.assertTrue(policy(**EXAMPLE).restricts)

    def test_the_commented_entries_of_config_yaml_are_valid_too(self):
        text = (ROOT / "harness/config.yaml").read_text(encoding="utf-8")
        block = text[text.index("# engagement_terms:\n"):text.index("# TargetTransport verifies")]
        entries = yaml.safe_load(re.sub(r"^# ?", "", block, flags=re.M))
        self.assertEqual(set(entries), {"engagement_terms", "transport"})
        self.assertLessEqual(set(entries["engagement_terms"]), set(EXAMPLE["engagement_terms"]))
        config_model.build_config(entries)

    def test_every_setting_of_the_example_has_a_row(self):
        for key in (set(EXAMPLE["engagement_terms"]) - {"timezone"}) | {"excluded_path_prefixes", "captured_only"}:
            self.assertRegex(SECTION, rf"(?m)^\|[^|]*`{key}`")

    def test_the_window(self):
        url = "https://app.example.com/"
        self.assertEqual(self.terms.send_denial(url, now=INSIDE), "")   # the last day still counts
        for outside in ("2027-01-10T12:00:00+01:00", "2027-01-23T12:00:00+01:00", "2027-01-15T07:59:00+01:00",
                        "2027-01-15T18:00:00+01:00"):
            now = dt.datetime.fromisoformat(outside)
            self.assertTrue(self.terms.send_denial(url, now=now), outside)
            self.assertTrue(self.terms.tool_denial(category="content_discovery", now=now), outside)

    def test_a_clean_up_after_the_end_is_refused(self):
        import asyncio
        from harness.run_context import TypedRequest
        config = {**ACTIVE, "engagement_terms": {"end": "2020-01-01"}}

        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=config,
                                         gate_config=config["validators"]) as run:
                return await run.target_transport().execute(TypedRequest("GET", "http://127.0.0.1:9/"), capability="t",
                                                            allow_cancelled_cleanup=True)
        self.assertEqual(asyncio.run(go()).outcome, "blocked")

    def test_excluded_hosts(self):
        for host, refused in (("pay.example.com", True), ("a.partner.example.com", True),
                              ("partner.example.com", True), ("app.example.com", False)):
            self.assertEqual(bool(self.terms.send_denial(f"https://{host}/", now=INSIDE)), refused, host)
        network = EngagementTerms.from_mapping({"excluded_hosts": ["10.0.0.0/8"]})
        self.assertTrue(network.send_denial("http://10.1.2.3/"))

    def test_forbidden_tools_are_not_launched(self):
        for category, launch in (("sql_injection", lambda: run_process(["sqlmap"], timeout=5, category="sql_injection")),):
            token = engagement_terms.bind(EngagementTerms.from_mapping({"forbidden_tool_categories": [category]}))
            try:
                self.assertRaises(ToolRefusedByTerms, launch)
            finally:
                engagement_terms.unbind(token)
        token = engagement_terms.bind(EngagementTerms.from_mapping({"forbidden_tool_categories": ["content_discovery"]}))
        try:
            self.assertIn("forbidden by the engagement terms", ffuf_run("http://127.0.0.1:9", state_changing=True).error)
        finally:
            engagement_terms.unbind(token)

    def test_the_phases(self):
        for phase, reads, writes, scanner, sqlmap in (("recon", False, False, False, False),
                                                      ("scanning", True, False, True, False),
                                                      ("exploitation", True, True, True, True)):
            with self.subTest(phase=phase):
                checked = gate({"engagement_terms": {"max_phase": phase}})
                terms = EngagementTerms.from_mapping({"max_phase": phase})
                self.assertEqual((allowed(checked, "GET", "/?q=%27"), allowed(checked, "POST", "/x")), (reads, writes))
                self.assertEqual(terms.tool_denial(category="content_discovery", phase="scanning") == "", scanner)
                self.assertEqual(terms.tool_denial(category="sql_injection", phase="exploitation") == "", sqlmap)

    def test_excluded_paths(self):
        checked = gate({"transport": {"excluded_path_prefixes": EXAMPLE["transport"]["excluded_path_prefixes"]}})
        for path in ("/logout", "/logout/x", "/%6cogout", "/Logout", "/logout.", "/logout;x=1", "/admin/delete?id=1"):
            self.assertFalse(allowed(checked, "GET", path), path)
        for path in ("/logout-help", "/logout.html", "/?do=logout", "/admin"):
            self.assertTrue(allowed(checked, "GET", path), path)

    def test_captured_only(self):
        self.assertFalse(allowed(gate({"transport": {"captured_only": True}}), "GET", "/"))

    def test_terms_that_cannot_be_read_stop_the_start(self):
        for terms in ({"end": "next week"}, {"max_phase": "all"}):
            with self.assertRaises(config_model.ConfigError):
                config_model.build_config({"engagement_terms": terms})


class SenderTableTests(unittest.TestCase):
    """The table of senders. test_target_policy_every_sender shows each one obeys."""

    def row(self, sender: str) -> str:
        return re.search(rf"^\|[^|]*{re.escape(sender)}[^|]*\|(.*)\|$", SECTION, flags=re.M)[1]

    def test_the_unsafe_agent_does_not_start(self):
        from harness.unsafe_agent import precondition
        text = self.row("unsafe agent")
        now = dt.datetime.now(dt.timezone.utc)
        base = {"target": "https://app.example.com", "operator": "Synthetic Operator",
                "start": (now - dt.timedelta(days=1)).isoformat(), "end": (now + dt.timedelta(days=9)).isoformat()}
        self.assertEqual(self.refused(precondition, base), "")
        for words, terms, sections in (("`captured_only`", {}, {"transport": {"captured_only": True}}),
                                       ("`passive-only`", {}, {"operating_profile": "passive-only"}),
                                       ("an excluded target", {"excluded_hosts": ["app.example.com"]}, {}),
                                       ('`max_phase: "recon"`', {"max_phase": "recon"}, {})):
            self.assertIn(words, text)
            self.assertIn("refused", self.refused(precondition, {**base, **terms}, **sections), words)

    @staticmethod
    def refused(precondition, terms, **sections) -> str:
        return precondition.start_refusal(config_model.build_config(
            {"unsafe_mode": {"enabled": True}, "engagement_terms": terms, **sections}), "https://app.example.com/")

    def test_scanning_turns_the_agents_shell_off(self):
        from harness.unsafe_agent import shell
        self.assertIn('`max_phase: "scanning"` turns the shell off', self.row("unsafe agent"))
        terms = EngagementTerms.from_mapping({"max_phase": "scanning"})
        self.assertTrue(terms.tool_denial(category=shell.TERMS_CATEGORY, phase="exploitation"))

    def test_what_burp_is_told_to_check(self):
        from harness import plane_limits
        text = self.row("test plan that Burp runs")
        limits = plane_limits.for_dispatch(policy(**EXAMPLE), "https://app.example.com/", now=INSIDE)
        for words, value in (("the time left", limits["window_seconds"] == 60),
                             ("the excluded paths", limits["excluded_path_prefixes"] == ["/admin/delete", "/logout"]),
                             ("the plan's own host", limits["only_host"] == "app.example.com")):
            self.assertIn(words, text)
            self.assertTrue(value, limits)

    def test_the_image_must_be_rebuilt_and_an_old_one_is_refused(self):
        from harness import egress_proxy, tool_runner_sandbox as sandbox
        self.assertIn(sandbox.PROOF_COMMAND, SECTION)
        self.assertIn(sandbox.PROOF_COMMAND, (ROOT / "docs/UNSAFE_MODE_GUIDE.md").read_text(encoding="utf-8"))
        net = sandbox.ProxyNetwork(docker="docker", destinations=[], run_id="r", tool_tag="t")
        net.ready = {"agent_policy": egress_proxy.AGENT_POLICY - 1}
        self.assertTrue(net.policy_problem())

    def test_what_still_does_not_hold_is_said(self):
        for words in ("what you send yourself", "Repeater", "model server", "public lookups"):
            self.assertIn(words, SECTION)
        limits = (ROOT / "docs/LIMITATIONS.md").read_text(encoding="utf-8")
        entry = limits[limits.index("The rules of engagement bind the harness, not you"):]
        for words in ("in a browser", "Burp's own tools", "older than the harness", "WebSocket"):
            self.assertIn(words, entry[:2200])


if __name__ == "__main__":
    unittest.main()
