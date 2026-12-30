"""How the CI workflows are wired, read from the committed YAML (no CI run can be started here).

Each rule is a function from parsed workflows to a list of problems. The committed files must
give none; a copy with the rule taken out must give one, so a rule cannot stop checking unseen.
"""
from __future__ import annotations

import copy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

_WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
# Nightly, a part of the unit suite runs in one process and takes longer.
_UNIT_MINUTES, _OTHER_MINUTES = "${{ github.event_name == 'schedule' && 240 || 110 }}", 30


def _load(name: str) -> dict:
    return yaml.safe_load((_WORKFLOWS / name).read_text(encoding="utf-8"))


def _all_workflows() -> dict[str, dict]:
    return {p.name: _load(p.name) for p in sorted(_WORKFLOWS.iterdir()) if p.suffix in (".yml", ".yaml")}


def _triggers(workflow: dict) -> set[str]:
    on = workflow[True]      # YAML 1.1 reads the key `on` as true
    return {on} if isinstance(on, str) else set(on)


def _labels(job: dict) -> list:
    runs_on = job.get("runs-on", [])
    if isinstance(runs_on, dict):   # {group: ..., labels: ...}
        runs_on = [*([runs_on["group"]] if "group" in runs_on else []), *_labels({"runs-on": runs_on.get("labels", [])})]
    return runs_on if isinstance(runs_on, list) else [runs_on]


def _self_hosted(job: dict) -> bool:
    """Not provably a GitHub-hosted machine: any label that is not one of GitHub's own, an
    expression, or a called workflow that names its runner elsewhere."""
    labels = _labels(job)
    return not labels or any(not str(label).startswith(("ubuntu-", "windows-", "macos-")) for label in labels)


def self_hosted_problems(workflows: dict[str, dict]) -> list[str]:
    """A job on a self-hosted runner whose workflow anything but a person can start."""
    return [f"{name}: {job_name} can be started by {', '.join(sorted(others))}"
            for name, workflow in workflows.items() if (others := _triggers(workflow) - {"workflow_dispatch"})
            for job_name, job in workflow["jobs"].items() if _self_hosted(job)]


def time_limit_problems(workflows: dict[str, dict]) -> list[str]:
    return [f"{name}: {job_name} has timeout-minutes {job.get('timeout-minutes')}"
            for name, workflow in workflows.items() for job_name, job in workflow["jobs"].items()
            if job.get("timeout-minutes") != (_UNIT_MINUTES if (name, job_name) == ("ci.yml", "unit")
                                              else _OTHER_MINUTES)]


# What a failed unit test must not hide, by the command each step runs.
_AFTER_A_FAILURE = ("harness.suite native", "harness.coverage_manifest --check", "harness.suite evaluation")
_TESTS = ("harness.suite discover", "harness.suite unit", "harness.suite native", "harness.suite evaluation")


def _step(ci: dict, command: str) -> dict:
    return next((s for job in ("unit", "full") for s in ci["jobs"][job]["steps"] if command in s.get("run", "")), {})


def _linux_step(ci: dict) -> dict:
    return next(s for s in ci["jobs"]["linux-process-tests"]["steps"] if "harness.suite modules" in s.get("run", ""))


def hidden_result_problems(ci: dict) -> list[str]:
    problems = [f"`{command}` does not run after a failed step" for command in _AFTER_A_FAILURE
                if _step(ci, command).get("if") != "${{ !cancelled() }}"]
    # The other half: the job must stay red.
    return problems + [f"`{s.get('run', s.get('uses'))}` may fail unnoticed"
                       for job in ("unit", "full") for s in [ci["jobs"][job], *ci["jobs"][job]["steps"]] if "continue-on-error" in s]


def part_problems(ci: dict) -> list[str]:
    """Why the parts of the unit suite are not the whole of it, or a red one could stay unseen."""
    unit, full = ci["jobs"]["unit"], ci["jobs"]["full"]
    parts, problems = unit["strategy"]["matrix"]["part"], []
    if parts != [f"{k}/{len(parts)}" for k in range(1, len(parts) + 1)]:
        problems.append(f"the parts {parts} are not all of them")
    if unit["strategy"].get("fail-fast") is not False:
        problems.append("a red part stops the others")
    for command in ("harness.suite discover", "harness.suite unit"):
        if not _step(ci, command).get("run", "").endswith(" --part ${{ matrix.part }}"):
            problems.append(f"`{command}` does not run its part")
    last = full["steps"][-1]
    if (full.get("needs"), full.get("if"), last.get("if"), last.get("run")) != (
            "unit", "${{ !cancelled() }}", "${{ !cancelled() && needs.unit.result != 'success' }}", "exit 1"):
        problems.append("`full` is not red when a part is")
    return problems


def strict_skip_problems(ci: dict) -> list[str]:
    runs = {command: _step(ci, command) for command in _TESTS}
    runs["harness.suite modules"] = _linux_step(ci)
    return [f"`{command}` does not run with --strict-skips" for command, step in runs.items()
            if "--strict-skips" not in step.get("run", "")]


class WorkflowRuleTests(unittest.TestCase):
    def setUp(self):
        self.workflows = _all_workflows()
        self.broken = copy.deepcopy(self.workflows)

    def test_the_committed_workflows_keep_every_rule(self):
        self.assertLessEqual({"ci.yml", "scored.yml"}, set(self.workflows))
        self.assertEqual(self_hosted_problems(self.workflows), [])
        self.assertEqual(time_limit_problems(self.workflows), [])
        self.assertEqual(hidden_result_problems(self.workflows["ci.yml"]), [])
        self.assertEqual(strict_skip_problems(self.workflows["ci.yml"]), [])
        self.assertEqual(part_problems(self.workflows["ci.yml"]), [])

    def test_a_part_that_is_left_out_or_hidden_is_seen(self):
        def lost(ci): ci["jobs"]["unit"]["strategy"]["matrix"]["part"].pop()
        def fast(ci): del ci["jobs"]["unit"]["strategy"]["fail-fast"]
        def whole(ci): _step(ci, "harness.suite unit")["run"] = "python -m harness.suite unit --strict-skips"
        def green(ci): ci["jobs"]["full"]["steps"].pop()
        def alone(ci): del ci["jobs"]["full"]["needs"]
        for change in (lost, fast, whole, green, alone):
            with self.subTest(change=change.__name__):
                broken = copy.deepcopy(self.workflows["ci.yml"])
                change(broken)
                self.assertEqual(len(part_problems(broken)), 1)

    def test_a_self_hosted_job_starts_by_hand_only(self):
        self.assertTrue(_self_hosted(self.workflows["scored.yml"]["jobs"]["scored"]))   # the check sees it
        for trigger in ("pull_request", "pull_request_target", "schedule", "push", "workflow_run", "issue_comment"):
            with self.subTest(trigger=trigger):
                self.broken["scored.yml"][True] = {"workflow_dispatch": None, trigger: None}
                self.assertEqual(self_hosted_problems(self.broken), [f"scored.yml: scored can be started by {trigger}"])
        self.broken["scored.yml"][True] = "push"
        self.assertEqual(len(self_hosted_problems(self.broken)), 1)

    def test_a_self_hosted_job_in_another_workflow_is_seen(self):
        for runs_on in ("self-hosted", ["self-hosted", "gpu"], {"group": "mine"}, {"labels": ["gpu"]},
                        "${{ inputs.where }}", None):
            with self.subTest(runs_on=runs_on):
                job = {"uses": "./elsewhere.yml"} if runs_on is None else {"runs-on": runs_on}
                self.broken["ci.yml"]["jobs"] = {"new": job}
                self.assertEqual(len(self_hosted_problems(self.broken)), 1)

    def test_a_missing_or_other_time_limit_is_seen(self):
        for name, workflow in self.workflows.items():
            for job_name in workflow["jobs"]:
                with self.subTest(job=job_name):
                    broken = copy.deepcopy(self.workflows)
                    del broken[name]["jobs"][job_name]["timeout-minutes"]
                    self.assertEqual(time_limit_problems(broken), [f"{name}: {job_name} has timeout-minutes None"])

    def test_a_step_that_a_failure_hides_is_seen(self):
        for command in _AFTER_A_FAILURE:
            with self.subTest(command=command):
                broken = copy.deepcopy(self.workflows["ci.yml"])
                del _step(broken, command)["if"]
                self.assertEqual(hidden_result_problems(broken), [f"`{command}` does not run after a failed step"])
        _step(self.broken["ci.yml"], "harness.suite unit")["continue-on-error"] = True
        self.assertEqual(len(hidden_result_problems(self.broken["ci.yml"])), 1)

    def test_a_test_step_that_accepts_any_skip_is_seen(self):
        for command in (*_TESTS, "harness.suite modules"):
            with self.subTest(command=command):
                broken = copy.deepcopy(self.workflows["ci.yml"])
                step = _step(broken, command) or _linux_step(broken)
                step["run"] = step["run"].replace(" --strict-skips", "")
                self.assertEqual(strict_skip_problems(broken), [f"`{command}` does not run with --strict-skips"])


class ScoredTierTests(unittest.TestCase):
    def setUp(self):
        self.job = _load("scored.yml")["jobs"]["scored"]

    def test_it_is_the_only_job_and_names_its_files_before_it_installs_anything(self):
        self.assertEqual(list(_load("scored.yml")["jobs"]), ["scored"])
        runs = [s["run"] for s in self.job["steps"] if "run" in s]
        self.assertIn("The scored tier needs", runs[0])
        self.assertIn("score.py", runs[-1])

    def test_it_stops_in_one_line_when_a_file_is_missing(self):
        script = next(s for s in self.job["steps"] if "The scored tier needs" in s.get("run", ""))
        self.assertEqual(script["shell"], "python")
        files = ("testing/test-target/corpus/pixelmart_exchanges.json",
                 "testing/test-target/fixture/detection_fixture.json")
        with tempfile.TemporaryDirectory() as folder:
            for present in range(3):
                if present:
                    path = Path(folder) / files[present - 1]
                    path.parent.mkdir(parents=True)
                    path.write_text("{}", encoding="utf-8")
                done = subprocess.run([sys.executable, "-c", script["run"]], cwd=folder, capture_output=True,
                                      text=True, timeout=120)
                with self.subTest(present=present):
                    self.assertEqual(done.returncode, 0 if present == 2 else 1, done.stderr)
                    self.assertEqual(len(done.stdout.splitlines()), 1)
                    for name in files:
                        self.assertIn(name, done.stdout)
                    self.assertEqual(done.stdout.count(files[1]), 1 if present == 2 else 2)

    def test_the_files_are_the_ones_the_scorer_reads(self):
        fixture = (_WORKFLOWS.parent.parent / "testing/test-target/detection_fixture.py").read_text(encoding="utf-8")
        for name in ('"corpus" / "pixelmart_exchanges.json"', 'FIXTURE_DIR / "detection_fixture.json"',
                     'FIXTURE_DIR = HERE / "fixture"'):
            self.assertIn(name, fixture)


class OtherWiringTests(unittest.TestCase):
    def test_orphan_test_tripwire_still_collectable_by_full_suite(self):
        """test_no_orphan_test_files.py is an ordinary test module: it runs because `full`
        runs every harness module on every trigger."""
        self.assertTrue((Path(__file__).resolve().parent / "test_no_orphan_test_files.py").exists())
        self.assertIn("schedule", _step(_load("ci.yml"), "harness.suite discover")["if"])
        self.assertIn("schedule", _step(_load("ci.yml"), "harness.suite unit")["if"])

    def test_the_linux_process_job_runs_modules_that_exist(self):
        import re
        job = _load("ci.yml")["jobs"]["linux-process-tests"]
        self.assertEqual(_labels(job), ["ubuntu-latest"])
        modules = re.findall(r"harness\.(test_\w+)", " ".join(s.get("run", "") for s in job["steps"]))
        self.assertIn("test_tool_process_lifecycle", modules)
        self.assertEqual([m for m in modules if not (Path(__file__).parent / f"{m}.py").is_file()], [])

    def test_the_two_workflows_do_not_share_a_concurrency_group(self):
        groups = [_load(name)["concurrency"]["group"].split("-")[0] for name in ("ci.yml", "scored.yml")]
        self.assertEqual(groups, ["ci", "scored"])

    def test_no_workflow_token_can_write(self):
        for path in sorted(_WORKFLOWS.glob("*.yml")):
            with self.subTest(workflow=path.name):
                workflow = _load(path.name)
                self.assertEqual(workflow.get("permissions"), {"contents": "read"})
                self.assertEqual([n for n, job in workflow["jobs"].items() if "permissions" in job], [])


if __name__ == "__main__":
    unittest.main()
