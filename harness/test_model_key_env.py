"""No process the harness starts inherits a model provider key (harness/model_key_env.py)."""
from __future__ import annotations

import ast
import asyncio
import json
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from harness import llm_provider, model_key_env, tool_runner, tool_runner_tags
from harness.ollama_client import OllamaClient

ROOT = Path(__file__).resolve().parent
OWN = "P02_OWN_MODEL_KEY"
KEYS = {"OPENAI_API_KEY": "key-openai-1", "ANTHROPIC_API_KEY": "key-anthropic-1", OWN: "key-own-1"}
# Developer commands: they start the tests or read git, never a tool against a target.
DEVELOPER = {"suite.py", "suite_parallel.py", "coverage_manifest.py", "verification_snapshot.py"}


class _Base(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {**KEYS, "P02_ORDINARY": "kept"})
        env.start()
        self.addCleanup(env.stop)
        configured = patch.object(model_key_env, "_CONFIGURED", set())
        configured.start()
        self.addCleanup(configured.stop)
        OllamaClient("http://127.0.0.1:1", access={"api_key_env": OWN})

    def none_inherited(self, env):
        self.assertEqual({k: env[k] for k in KEYS if k in env}, {})
        self.assertEqual(env["P02_ORDINARY"], "kept")       # control: nothing else is taken out
        self.assertIn("PATH", env)


class EnvironmentTests(_Base):
    def test_a_started_tool_sees_none_of_them(self):
        code = "import json, os; print(json.dumps(dict(os.environ)))"
        for env in (None, os.environ.copy()):       # sqlmap passes a copy of its own
            with patch.object(tool_runner, "_uncontained_launch", lambda argv: ""):
                done = tool_runner.run_process([sys.executable, "-c", code], timeout=30, env=env)
            self.none_inherited(json.loads(done.stdout))
        self.none_inherited(tool_runner_tags.child_env())

    def test_the_harness_still_has_them(self):
        model_key_env.without_model_keys()
        self.assertEqual({k: os.environ[k] for k in KEYS}, KEYS)

    def test_every_provider_variable_is_covered(self):
        self.assertLessEqual(set(llm_provider._API_KEY_ENV_VAR.values()), model_key_env.key_variables())

    def test_the_browser_is_started_without_them(self):
        from harness.browser_driver import PlaywrightDriver
        launch = AsyncMock()
        driver = SimpleNamespace(cdp_endpoint="")
        router = SimpleNamespace(launch_args=AsyncMock(return_value=[]))
        play = SimpleNamespace(chromium=SimpleNamespace(launch=launch))
        asyncio.run(PlaywrightDriver._open_browser(driver, play, router))
        self.none_inherited(launch.await_args.kwargs["env"])


def starts_without_env(source: str) -> list[int]:
    """Lines that start a process or a browser and do not say with which environment."""
    names = {"subprocess.run", "subprocess.Popen", "subprocess.check_output", "subprocess.call",
             "subprocess.check_call", "asyncio.create_subprocess_exec",
             "asyncio.create_subprocess_shell", "p.chromium.launch", "os.system", "os.popen"}
    return [n.lineno for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Call)
            and ast.unparse(n.func) in names and not any(k.arg == "env" for k in n.keywords)]


class CensusTests(unittest.TestCase):
    def test_every_start_names_its_environment(self):
        found = {}
        for path in ROOT.rglob("*.py"):
            if path.name.startswith("test_") or "testing_fixtures" in path.parts or path.name in DEVELOPER:
                continue
            lines = starts_without_env(path.read_text(encoding="utf-8-sig"))
            if lines:
                found[path.relative_to(ROOT).as_posix()] = lines
        self.assertEqual(found, {})

    def test_control_a_start_without_one_is_found(self):
        self.assertEqual(starts_without_env("import subprocess\nsubprocess.run(['x'])\n"
                                            "subprocess.run(['x'], env={})\n"), [2])


if __name__ == "__main__":
    unittest.main()
