"""Prompt text as data: the loader, the files, and the wheel.

The byte-identity of every rendered prompt is pinned by test_agent_prompt_golden. This
module covers the loader's contract and its negative controls (missing file, missing
section, unfilled placeholder, stray value), that every agent's text comes from its own
file, and that a real `build_py` ships every prompt file as package data.
"""
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import prompts
from harness.prompts import PromptFileError

REPO = Path(__file__).resolve().parents[1]
PROMPT_FILES = sorted(p.relative_to(REPO).as_posix() for p in prompts.PROMPT_DIR.rglob("*.md"))


class _TempPromptDir:
    """Point the loader at a scratch directory (and clear its cache) for one test."""

    def __init__(self, files: dict[str, bytes]):
        self.files = files

    def __enter__(self):
        self.tmp = Path(tempfile.mkdtemp())
        for rel, data in self.files.items():
            (self.tmp / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.tmp / rel).write_bytes(data)
        self.patch = mock.patch.object(prompts, "PROMPT_DIR", self.tmp)
        self.patch.start()
        prompts._sections.cache_clear()
        return self.tmp

    def __exit__(self, *exc):
        self.patch.stop()
        prompts._sections.cache_clear()
        shutil.rmtree(self.tmp, ignore_errors=True)


class LoaderTests(unittest.TestCase):
    def test_sections_are_verbatim_including_blank_lines_and_cr(self):
        data = (b"<!-- header for humans, never sent -->\n"
                b"<!-- prompt-section: a -->\n\nfirst\r\n\n"
                b"<!-- prompt-section: b -->\nsecond")
        with _TempPromptDir({"x.md": data}):
            self.assertEqual(prompts.section("x.md", "a"), "\nfirst\r\n\n")
            self.assertEqual(prompts.section("x.md", "b"), "second")

    def test_render_fills_once_and_never_rescans_values(self):
        out = prompts.render("<{{a}}|{{b}}|{{a}}>", a="{{b}}", b="x")
        self.assertEqual(out, "<{{b}}|x|{{b}}>")   # untrusted data may contain {{...}}

    # ---- negative controls ----
    def test_control_missing_file(self):
        with _TempPromptDir({}):
            with self.assertRaisesRegex(PromptFileError, "prompt file not found"):
                prompts.section("agents/nope.md", "specialty")
            with self.assertRaisesRegex(PromptFileError, "not found"):
                prompts.agent_prompt("nope", "specialty")

    def test_control_missing_section_and_markerless_file(self):
        with _TempPromptDir({"x.md": b"<!-- prompt-section: a -->\nA\n", "y.md": b"no markers\n"}):
            with self.assertRaisesRegex(PromptFileError, "section 'b' not found"):
                prompts.section("x.md", "b")
            with self.assertRaisesRegex(PromptFileError, "no '<!-- prompt-section"):
                prompts.section("y.md", "a")

    def test_control_duplicate_section(self):
        with _TempPromptDir({"x.md": b"<!-- prompt-section: a -->\n1\n<!-- prompt-section: a -->\n2\n"}):
            with self.assertRaisesRegex(PromptFileError, "appears twice"):
                prompts.section("x.md", "a")

    def test_control_unfilled_placeholder(self):
        with self.assertRaisesRegex(PromptFileError, r"left unfilled: \['b'\]"):
            prompts.render("{{a}} {{b}}", a="1")

    def test_control_value_for_no_placeholder(self):
        with self.assertRaisesRegex(PromptFileError, r"for no placeholder.*\['typo'\]"):
            prompts.render("{{a}}", a="1", typo="2")

    def test_control_real_user_prompt_template_needs_every_value(self):
        # The shipped framing template, rendered without one of its inputs, must fail
        # loudly instead of sending the model a literal "{{response_body}}".
        template = prompts.section("user_prompt.md", "framing")
        values = {k: "v" for k in prompts.placeholders(template)}
        self.assertIn("response_body", values)
        del values["response_body"]
        with self.assertRaisesRegex(PromptFileError, "response_body"):
            prompts.render(template, **values)


class AgentFilesTests(unittest.TestCase):
    def test_every_agent_text_comes_from_its_own_file(self):
        from harness.agents import get_all_agent_classes
        classes = get_all_agent_classes()
        on_disk = {p.stem for p in (prompts.PROMPT_DIR / "agents").glob("*.md")}
        self.assertEqual(on_disk, set(classes))
        for name, cls in classes.items():
            with self.subTest(agent=name):
                agent = cls(None, "m")
                self.assertEqual(agent.specialty_prompt, prompts.agent_prompt(name, "specialty"))
                self.assertEqual(agent.tactical_guide, prompts.agent_prompt(name, "tactical_guide"))
                self.assertTrue(agent.specialty_prompt.strip())

    def test_no_template_placeholder_left_in_static_text(self):
        # Agent text and the shared rules are sent as-is; a {{...}} there would reach
        # the model literally. Only the sections their callers fill through
        # prompts.render/render_section may hold placeholders.
        templates = {("coordinator.md", "routing_user"), ("coordinator.md", "routing_cloud_user"),
                     ("coordinator.md", "respin_user"), ("iterative_agent.md", "system"), ("source_fix.md", "user")}
        for rel in PROMPT_FILES:
            rel = rel.removeprefix("harness/prompts/")
            if rel in ("user_prompt.md", "family_prompt.md"):
                continue
            for name, text in prompts._sections(rel).items():
                if (rel, name) in templates:
                    continue
                with self.subTest(file=rel, section=name):
                    self.assertEqual(prompts.placeholders(text), set())

    def test_module_templates_name_exactly_what_their_callers_fill(self):
        expected = {
            ("coordinator.md", "routing_user"): {
                "available_agents", "method", "url", "request_headers", "request_body",
                "response_status", "response_headers", "response_block", "nonce"},
            ("coordinator.md", "routing_cloud_user"): {"available_agents", "projection"},
            ("coordinator.md", "respin_user"): {"available_agents", "already_tried", "projection"},
            ("iterative_agent.md", "system"): {"specialty", "fence_rule"},
            ("source_fix.md", "user"): {"kind", "input", "places", "source"},
        }
        for (rel, name), wanted in expected.items():
            with self.subTest(file=rel, section=name):
                self.assertEqual(prompts.placeholders(prompts.section(rel, name)), wanted)

    def test_control_golden_catches_a_one_byte_prompt_change(self):
        # The golden test must notice a change in a data file: alter one byte of one
        # agent's specialty through the loader and compare against the record.
        from harness import test_agent_prompt_golden as golden
        record = json.loads(golden.FIXTURE.read_text(encoding="utf-8"))
        real = prompts.agent_prompt("sqli", "specialty")
        from harness.agents.sqli_agent import SqliAgent
        with mock.patch.object(SqliAgent, "specialty_prompt", real.replace("SQL", "SQl", 1)):
            rendered = golden.render_all()
        changed = {k for k in record if rendered[k] != record[k]}
        self.assertIn("sqli/system", changed)
        self.assertIn("family/injection/system", changed)


class PackagingTests(unittest.TestCase):
    def test_build_py_ships_every_prompt_file(self):
        if importlib.util.find_spec("setuptools") is None:
            self.skipTest("setuptools not installed")
        self.assertGreaterEqual(len(PROMPT_FILES), 39)
        with tempfile.TemporaryDirectory() as tmp:
            build_lib = Path(tmp) / "lib"
            proc = subprocess.run(
                [sys.executable, "setup.py", "-q", "build_py", "--build-lib", str(build_lib), "--force"],
                cwd=REPO, capture_output=True, text=True, timeout=300)
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
            built = sorted(p.relative_to(build_lib).as_posix() for p in build_lib.rglob("*.md"))
            self.assertEqual(built, PROMPT_FILES)
            for rel in PROMPT_FILES:   # byte-for-byte, CR LF included
                self.assertEqual((build_lib / rel).read_bytes(), (REPO / rel).read_bytes(), rel)


if __name__ == "__main__":
    unittest.main()
