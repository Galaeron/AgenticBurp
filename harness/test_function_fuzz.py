"""Fuzzing one pure function (P49): observations with their input, in a container without a network."""
import base64
import io
import json
import shutil
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from harness import function_fuzz, function_fuzz_driver as driver, tool_runner

SOURCE = """def parse(text, n):
    if len(text) > 4000:
        raise KeyError(text[:3])
    if text == "ß":
        raise ValueError("expected")
    return len(text)
"""


class FunctionFuzzTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="fuzz_"))
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        (self.folder / "shop").mkdir()
        (self.folder / "shop" / "prices.py").write_text(SOURCE, encoding="utf-8")
        (self.folder / "secret.env").write_text("KEY=1", encoding="utf-8")

    def job(self, **kw):
        return function_fuzz.job_of(self.folder, "shop.prices:parse", ["str", "int"], cases=200, **kw)

    def test_it_runs_without_a_network_and_with_a_time_limit(self):
        with mock.patch.object(tool_runner, "run", return_value=(0, '{"at": 0}\n{"done": 200}\n', "")) as run:
            report = function_fuzz.fuzz(self.job(), timeout=33)
        image, argv = run.call_args.args
        self.assertEqual((image, argv[:2]), (function_fuzz.IMAGE, ["python3", "-c"]))
        self.assertEqual((run.call_args.kwargs["egress"].network, run.call_args.kwargs["timeout"]), ("none", 33))
        self.assertFalse(run.call_args.kwargs.get("extra"))
        self.assertEqual((report["complete"], report["observations"]), (True, []))

    def test_an_observation_carries_the_input_that_made_it(self):
        job = self.job(rule="result >= 0")
        number = next(n for n in range(200) if len(driver.case(job["kinds"], 1, n)[0]) > 4000)
        out = f'{{"at": {number}}}\nnoise\n[1]\n{{"broke": {number}, "kind": "KeyError", "where": "prices.py:3"}}\n{{"done": 200}}\n'
        report = function_fuzz.fuzz(job, runner=lambda job, timeout: (0, out, ""))
        found = report["observations"][0]
        self.assertEqual((found["status"], found["what"], found["where"]), ("observation", "KeyError", "prices.py:3"))
        self.assertEqual(found["input"], [repr(a) for a in driver.case(job["kinds"], 1, number)])
        self.assertNotIn("confirmed", json.dumps(report))

    def test_a_dead_interpreter_and_a_hang_name_the_last_input(self):
        for code, what in ((139, "the interpreter ended (exit code 139)"), (None, "time limit of the whole run")):
            report = function_fuzz.fuzz(self.job(), runner=lambda job, timeout: (code, '{"at": 0}\n{"at": 1}\n', ""))
            self.assertEqual((report["complete"], report["observations"][0]["what"], report["observations"][0]["case"]),
                             (False, what, 1))
        report = function_fuzz.fuzz(self.job(), runner=lambda job, timeout: (1, "", "Traceback\nNo module named x"))
        self.assertEqual((report["observations"], report["problem"]), ([], "No module named x"))
        report = function_fuzz.fuzz(self.job(), runner=lambda job, timeout: (127, "", "exec: python3: not found"))
        self.assertIn("build it again", report["problem"])

    def test_the_sandbox_image_has_the_python_both_need(self):
        dockerfile = Path(function_fuzz.__file__).parent.parent / "docker" / "agent-shell.Dockerfile"
        self.assertRegex(dockerfile.read_text(encoding="utf-8"), r"install [^&]*\bpython3\b")

    def test_the_driver_finds_the_crash_the_rule_and_leaves_the_expected(self):
        # The driver itself, on the fixture above: a process of its own stands in for the container.
        import subprocess
        import sys

        def runner(job, timeout):
            done = subprocess.run([sys.executable, "-c", Path(driver.__file__).read_text(encoding="utf-8"), json.dumps(job)],
                                  capture_output=True, text=True, timeout=60)
            return done.returncode, done.stdout, done.stderr
        if not hasattr(__import__("signal"), "SIGALRM"):    # Windows: the driver only ever runs in a Linux container
            with self.assertRaises(ValueError):
                self.job(seconds=0)
            return
        report = function_fuzz.fuzz(self.job(expected=("ValueError",), rule="result > 0"), runner=runner)
        self.assertEqual({o["what"] for o in report["observations"]}, {"KeyError", "the rule does not hold"})
        self.assertEqual((report["complete"], report["cases_run"]), (True, 200))
        self.assertIn("ValueError", {o["what"] for o in function_fuzz.fuzz(self.job(), runner=runner)["observations"]})

    def test_what_it_refuses(self):
        for args in (["--function", "shop.prices"], ["--args", "object"], ["--cases", "0"], ["--rule", "result >"],
                     ["--source", str(self.folder / "none")]):
            base = {"--source": str(self.folder), "--function": "shop.prices:parse", "--args": "str,int"}
            base.update(dict(zip(args[::2], args[1::2])))
            with redirect_stdout(io.StringIO()) as out:
                code = function_fuzz.main([x for pair in base.items() for x in pair], runner=self.fail)
            self.assertEqual(code, 2, args)
            self.assertIn("refused", out.getvalue())

    def test_a_linked_folder_is_followed_and_an_empty_one_refused(self):
        real, link = self.folder, self.folder / "link"
        resolve = Path.resolve
        with mock.patch.object(Path, "resolve", lambda p, *a, **k: resolve(real) if p == link else resolve(p, *a, **k)):
            self.assertEqual(self.names(function_fuzz.pack(link)), ["shop/prices.py"])
        (self.folder / "shop" / "prices.py").unlink()
        with self.assertRaisesRegex(ValueError, "no Python file"):
            function_fuzz.pack(self.folder)

    def names(self, packed):
        with tarfile.open(fileobj=io.BytesIO(base64.b64decode(packed))) as tar:
            return tar.getnames()

    def test_only_python_files_are_handed_over(self):
        self.assertEqual(self.names(self.job()["source"]), ["shop/prices.py"])


if __name__ == "__main__":
    unittest.main()
