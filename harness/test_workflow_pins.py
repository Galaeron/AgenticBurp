"""Every GitHub Action is pinned to a commit and checkout keeps no Git credential.

A tag such as ``@v4`` can be moved to other code; a full commit SHA cannot. ``checkout``
stores the job's token in ``.git/config`` unless ``persist-credentials`` is false, where
any later step could read it; no job here pushes.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
_PINNED = re.compile(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}")


def workflow_problems(text: str) -> list[str]:
    problems = []
    for name, job in yaml.safe_load(text)["jobs"].items():
        for step in [job, *job.get("steps", [])]:
            uses = step.get("uses", "")
            if not uses or uses.startswith("./"):
                continue
            if not _PINNED.fullmatch(uses):
                problems.append(f"{name}: {uses} is not pinned to a commit")
            if (uses.startswith("actions/checkout@")
                    and (step.get("with") or {}).get("persist-credentials") is not False):
                problems.append(f"{name}: checkout keeps the Git credential")
    return problems


class WorkflowPinTests(unittest.TestCase):
    def test_the_committed_workflows_are_pinned(self):
        files = sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])
        self.assertTrue(files)
        for path in files:
            with self.subTest(path.name):
                self.assertEqual(workflow_problems(path.read_text(encoding="utf-8")), [])

    def test_a_tag_and_a_kept_credential_are_reported(self):
        sha = "a" * 40
        bad = ("jobs:\n  one:\n    steps:\n"
               "      - uses: actions/checkout@v4\n"
               f"      - uses: actions/checkout@{sha}\n        with:\n          persist-credentials: false\n"
               "      - run: echo ok\n")
        self.assertEqual(workflow_problems(bad), [
            "one: actions/checkout@v4 is not pinned to a commit",
            "one: checkout keeps the Git credential"])


if __name__ == "__main__":
    unittest.main()
