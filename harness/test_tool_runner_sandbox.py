"""Container sandbox profiles and the egress-proxy launch path of tool_runner.run.

Docker never runs: the docker steps (`subprocess.run`) and the tool launch
(`run_process`) are faked, and the argv tool_runner builds is what is asserted."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from harness import tool_runner as tr
from harness import tool_runner_sandbox as sb
from harness.testing_fixtures.process_state import keep_sandbox_settings

_ALIAS = "host.docker.internal"


def _result(cmd, code=0):
    return tr.ProcessResult(args=cmd, returncode=code, stdout="ok", stderr="", outcome="exit",
                            cleanup="not_needed", containment="job", pid=1)


def _value(cmd: list[str], flag: str) -> list[str]:
    return [cmd[i + 1] for i, t in enumerate(cmd[:-1]) if t == flag]


class SandboxProfileTest(unittest.TestCase):
    def test_catalog_tools_run_read_only_non_root_with_measured_tmpfs(self):
        for image, category in (("harness/sqlmap:1.10.9", ""), ("harness/ffuf:2.1.0", ""),
                                ("harness/ffuf@sha256:" + "a" * 64, ""),
                                ("sha256:" + "b" * 64, "content_discovery"),
                                ("sha256:" + "c" * 64, "sql_injection")):
            with self.subTest(image=image):
                cmd = tr.docker_cmd(image, ["-u", "http://x/"], category=category)
                self.assertIn("--read-only", cmd)
                self.assertEqual(_value(cmd, "--user"), ["1000:1000"])
                tmpfs = _value(cmd, "--tmpfs")
                self.assertTrue(tmpfs[0].startswith("/home/runner:"), tmpfs)
                self.assertTrue(all("noexec" in t for t in tmpfs))
                # sqlmap also needs /tmp (Python tempfile), ffuf does not
                self.assertEqual(any(t.startswith("/tmp:") for t in tmpfs),
                                 "sqlmap" in image or category == "sql_injection")
                for flag in ("no-new-privileges", "ALL", "--pids-limit", "--memory"):
                    self.assertIn(flag, cmd)
                self.assertLess(cmd.index("--read-only"), cmd.index(image))

    def test_image_without_profile_keeps_todays_flags(self):
        for image, category in (("alpine:3", ""), ("sha256:" + "d" * 64, ""),
                                ("other/sqlmap:1", "")):
            with self.subTest(image=image):
                cmd = tr.docker_cmd(image, ["x"], category=category)
                self.assertNotIn("--read-only", cmd)
                self.assertNotIn("--user", cmd)
                self.assertIn("no-new-privileges", cmd)

    def test_harden_false_drops_profile_too(self):
        self.assertNotIn("--read-only", tr.docker_cmd("harness/sqlmap:1", ["x"], harden=False))


class NoHostAccessTest(unittest.TestCase):
    def test_built_argv_never_mounts_anything(self):
        for image in ("harness/sqlmap:1.10.9", "harness/ffuf:2.1.0", "alpine:3"):
            cmd = tr.docker_cmd(image, ["x"], egress=tr.EgressPolicy(allowed_hosts=(_ALIAS,)))
            joined = " ".join(cmd)
            self.assertNotIn("docker.sock", joined)
            for flag in ("-v", "--volume", "--mount", "--privileged", "--device"):
                self.assertNotIn(flag, cmd)

    def test_host_access_options_refused(self):
        for extra in (["-v", "/:/host"], ["-v/:/host"], ["--volume=/var/run/docker.sock:/s"],
                      ["--mount", "type=bind,src=/,dst=/h"], ["--privileged"],
                      ["--device", "/dev/sda"], ["-e", "X=/var/run/docker.sock"],
                      ["--user", "0"], ["--user=root:root"], ["-u", "0:0"], ["--cap-add", "NET_RAW"],
                      ["--pid", "host"]):
            with self.subTest(extra=extra):
                with self.assertRaises(tr.ForbiddenDockerOption):
                    tr.docker_cmd("harness/ffuf:2.1.0", ["x"], extra=extra)

    def test_narrowing_options_still_accepted(self):
        cmd = tr.docker_cmd("alpine:3", ["x"], extra=["--user", "1000:1000", "--read-only"])
        self.assertIn("--read-only", cmd)

    def test_proxy_container_mounts_nothing_and_network_is_internal(self):
        net = sb.ProxyNetwork(docker="docker", destinations=[(_ALIAS, 8080)], run_id="r",
                              tool_tag="t")
        cmds = net.commands()
        self.assertIn("--internal", cmds["network"])
        joined = " ".join(cmds["proxy"])
        self.assertNotIn("docker.sock", joined)
        for flag in ("-v", "--volume", "--mount", "--privileged"):
            self.assertNotIn(flag, cmds["proxy"])
        self.assertIn("--read-only", cmds["proxy"])
        self.assertEqual(_value(cmds["proxy"], "--user"), ["65534:65534"])
        config = json.loads(_value(cmds["proxy"], "-e")[0].split("=", 1)[1])
        self.assertEqual(config["destinations"], [[_ALIAS, 8080]])


class EnforcedPolicyTest(unittest.TestCase):
    def test_enforced_is_not_a_constructor_argument(self):
        with self.assertRaises(TypeError):
            tr.EgressPolicy(enforced=True)  # type: ignore[call-arg]

    def test_only_a_proxied_policy_claims_enforcement(self):
        plain = tr.EgressPolicy(allowed_hosts=(_ALIAS,))
        self.assertFalse(plain.confinement()["destinations_enforced"])
        proxied = plain.through_proxy("harness_egress_x", "http://egress-proxy:3128")
        conf = proxied.confinement()
        self.assertEqual((conf["mode"], conf["destinations_enforced"]), ("egress_proxy", True))
        flags = proxied.docker_flags()
        self.assertEqual(_value(flags, "--network"), ["harness_egress_x"])
        self.assertFalse([f for f in flags if f.startswith(("NO_PROXY", "no_proxy"))])

    def test_destinations_are_the_target_urls_on_allowed_hosts_only(self):
        args = ["-u", f"http://{_ALIAS}:41234/FUZZ", "-H", f"Referer: http://{_ALIAS}:11434/",
                f"--data=next=http://{_ALIAS}:5000/x", f"--url=https://{_ALIAS}/s",
                "-u", "http://evil.test/"]
        self.assertEqual(sb.destinations_from_args(args, (_ALIAS,)),
                         [(_ALIAS, 41234), (_ALIAS, 443)])
        self.assertEqual(sb.destinations_from_args(args, ()), [])


class _FakeDocker:
    """Answers the ProxyNetwork docker steps; records every step argv."""

    def __init__(self, fail_step: str = ""):
        self.steps: list[list[str]] = []
        self.fail_step = fail_step

    def __call__(self, argv, **kw):
        self.steps.append(list(argv))
        verb = argv[1:3]
        if self.fail_step and self.fail_step in " ".join(argv[1:3]):
            return subprocess.CompletedProcess(argv, 1, "", "no such image")
        if verb[0] == "logs":
            lines = [{"method": "START", "decision": "ready"},
                     {"method": "HTTP", "host": _ALIAS, "port": 41234, "decision": "allowed",
                      "reason": "in_scope", "address": "192.168.65.254", "run_id": "r",
                      "tool_tag": "t", "time": "x"},
                     {"method": "CONNECT", "host": "169.254.169.254", "port": 80,
                      "decision": "refused", "reason": "out_of_scope: metadata",
                      "address": "", "run_id": "r", "tool_tag": "t", "time": "x"}]
            return subprocess.CompletedProcess(
                argv, 0, "\n".join(json.dumps(x, separators=(", ", ": ")) for x in lines), "")
        return subprocess.CompletedProcess(argv, 0, "", "")


class ProxiedRunTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        keep_sandbox_settings(self)   # the settings this test found, restored at the end
        self.egress = tr.EgressPolicy(allowed_hosts=(_ALIAS,))
        self.args = ["-u", f"http://{_ALIAS}:41234/FUZZ"]

    def _run(self, docker: _FakeDocker, launched: list):
        def fake_launch(cmd, **kw):
            launched.append(cmd)
            return _result(cmd)
        receipt: dict = {}
        with patch.object(tr, "run_process", side_effect=fake_launch), \
                patch.object(sb.subprocess, "run", side_effect=docker), \
                patch.object(tr, "_force_remove", return_value=True):
            out = tr.run("harness/ffuf:2.1.0", self.args, timeout=5, egress=self.egress,
                         enforce_egress=True, receipt=receipt, category="content_discovery")
        return out, receipt

    def test_proxy_on_puts_tool_on_internal_network_behind_proxy(self):
        sb.configure(enabled=True, log_dir=self.tmp)
        docker, launched = _FakeDocker(), []
        out, receipt = self._run(docker, launched)
        self.assertEqual(out[0], 0)
        (cmd,) = launched
        network = _value(cmd, "--network")
        self.assertEqual(len(network), 1)
        self.assertTrue(network[0].startswith("harness_egress_"))
        self.assertIn("HTTP_PROXY=http://egress-proxy:3128", cmd)
        self.assertNotIn("--add-host", cmd)        # only the proxy resolves the host alias
        self.assertIn("--read-only", cmd)
        # ffuf ignores HTTP_PROXY, so it is given its own proxy option
        image_at = cmd.index("harness/ffuf:2.1.0")
        self.assertEqual(cmd[image_at + 1:image_at + 3], ["-x", "http://egress-proxy:3128"])
        self.assertTrue(receipt["egress_confinement"]["destinations_enforced"])
        self.assertEqual(receipt["egress_proxy"]["destinations"], [f"{_ALIAS}:41234"])
        self.assertEqual((receipt["egress_proxy"]["allowed"], receipt["egress_proxy"]["refused"]),
                         (1, 1))
        log = Path(receipt["egress_proxy"]["decision_log"])
        lines = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([x["decision"] for x in lines], ["allowed", "refused"])
        verbs = [" ".join(s[1:3]) for s in docker.steps]
        self.assertIn("network create", verbs)
        self.assertIn("rm -f", verbs)              # proxy removed
        self.assertIn("network rm", verbs)         # network removed

    def test_proxy_unavailable_fails_closed(self):
        sb.configure(enabled=True, log_dir=self.tmp)
        docker, launched = _FakeDocker(fail_step="run -d"), []
        with self.assertRaises(sb.EgressProxyUnavailable):
            self._run(docker, launched)
        self.assertEqual(launched, [])             # the tool never started
        self.assertIn("network rm", [" ".join(s[1:3]) for s in docker.steps])

    def test_proxy_off_is_todays_launch(self):
        sb.configure(enabled=False)
        docker, launched = _FakeDocker(), []
        _, receipt = self._run(docker, launched)
        (cmd,) = launched
        self.assertEqual(_value(cmd, "--network"), ["bridge"])
        self.assertIn("--add-host", cmd)
        self.assertFalse(receipt["egress_confinement"]["destinations_enforced"])
        self.assertNotIn("egress_proxy", receipt)
        self.assertEqual(docker.steps, [])

    def test_tool_proposed_host_does_not_widen_the_allowlist(self):
        # The policy names one host; an extra URL in the argv for another host (a
        # tool- or agent-proposed destination) never becomes a proxy destination.
        sb.configure(enabled=True, log_dir=self.tmp)
        self.args = self.args + ["-H", "X-Next: http://api.other.test:80/"]
        docker, launched = _FakeDocker(), []
        _, receipt = self._run(docker, launched)
        self.assertEqual(receipt["egress_proxy"]["destinations"], [f"{_ALIAS}:41234"])

    def test_replaced_entrypoint_gets_no_tool_proxy_option(self):
        sb.configure(enabled=True, log_dir=self.tmp)
        docker, launched = _FakeDocker(), []
        receipt: dict = {}
        with patch.object(tr, "run_process", side_effect=lambda cmd, **kw: (launched.append(cmd),
                                                                           _result(cmd))[1]), \
                patch.object(sb.subprocess, "run", side_effect=docker):
            tr.run("harness/sqlmap:1.10.9", ["-c", "pass", "-u", f"http://{_ALIAS}:1/"],
                   timeout=5, egress=self.egress, receipt=receipt, extra=["--entrypoint", "python"])
        self.assertNotIn("--proxy", launched[0])

    def test_network_none_is_not_proxied(self):
        sb.configure(enabled=True, log_dir=self.tmp)
        self.egress = tr.EgressPolicy(network="none")
        docker, launched = _FakeDocker(), []
        self._run(docker, launched)
        self.assertEqual(docker.steps, [])


if __name__ == "__main__":
    unittest.main()
