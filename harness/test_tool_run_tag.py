"""Run tags on tool processes: every child carries HARNESS_RUN, and kill_run /
emergency_stop / the job cancel route stop the tagged process tree, grandchildren
included. Negative controls: an untagged process and another run's tree survive.
Every process these tests start is stopped by them."""
import asyncio
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from harness import tool_runner, tool_runner_tags
from harness.testing_fixtures.polling import wait_until

_SLEEP = "import time; time.sleep(120)"


def _alive(pid: int) -> bool:
    if os.name == "nt":
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        handle = k32.OpenProcess(0x00100000 | 0x1000, False, pid)  # SYNCHRONIZE | QUERY_LIMITED
        if not handle:
            return False
        try:
            return k32.WaitForSingleObject(ctypes.c_void_p(handle), 0) == 0x102  # WAIT_TIMEOUT
        finally:
            k32.CloseHandle(ctypes.c_void_p(handle))
    try:
        with open(f"/proc/{pid}/stat") as handle:
            return handle.read().split(")")[-1].split()[0] != "Z"
    except OSError:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        return True


def _kill(pid: int) -> None:
    """Stop a test-started process by its exact pid (a cleanup for failing tests)."""
    if not _alive(pid):
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
    else:
        import signal
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _parent_script(pid_file: Path, *, exit_at_once: bool = False, escape: bool = False) -> str:
    """A tool that starts a grandchild, writes its pid, then sleeps (or exits)."""
    session = ", start_new_session=True" if escape else ""
    tail = "" if exit_at_once else "; time.sleep(120)"
    return (f"import subprocess, sys, time\n"
            f"p = subprocess.Popen([sys.executable, '-c', {_SLEEP!r}]{session})\n"
            f"open({str(pid_file)!r}, 'w').write(str(p.pid))\n"
            f"time.sleep(0){tail}\n")


class _ToolThread(threading.Thread):
    """run_process in a thread under run tag `tag` (no cancel token: only the tag
    can stop it)."""

    def __init__(self, tag, script):
        super().__init__(daemon=True)
        self.tag, self.script, self.error, self.result = tag, script, None, None

    def run(self):
        token = tool_runner_tags.bind_run_tag(self.tag)
        try:
            self.result = tool_runner.run_process([sys.executable, "-c", self.script],
                                                  timeout=60)
        except BaseException as exc:  # boundary: the test reads it
            self.error = exc
        finally:
            tool_runner_tags.unbind_run_tag(token)


class RunTagTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def _pid(self, name):
        path = self.dir / name
        wait_until(lambda: path.exists() and path.read_text().strip(), timeout=20)
        pid = int(path.read_text())
        self.addCleanup(_kill, pid)
        return pid

    def _start(self, tag, name, **kw):
        thread = _ToolThread(tag, _parent_script(self.dir / name, **kw))
        thread.start()
        self.addCleanup(tool_runner_tags.kill_run, tag, wait=10)
        return thread, self._pid(name)

    def test_children_carry_the_run_tag(self):
        script = "import os; print(os.environ.get('HARNESS_RUN'), os.environ.get('HARNESS_TOOL'))"
        token = tool_runner_tags.bind_run_tag("run-env")
        try:
            tagged = tool_runner.run_process([sys.executable, "-c", script], timeout=30)
        finally:
            tool_runner_tags.unbind_run_tag(token)
        run_tag, tool_tag = tagged.stdout.split()
        self.assertEqual(run_tag, "run-env")
        self.assertEqual(len(tool_tag), 32)
        # Unbound: the harness process's own tag, never no tag.
        plain = tool_runner.run_process([sys.executable, "-c", script], timeout=30)
        self.assertEqual(plain.stdout.split()[0], f"harness-{os.getpid()}")
        with self.assertRaises(ValueError):
            tool_runner_tags.bind_run_tag("a=b")

    def test_kill_run_stops_the_tree_and_its_grandchild_only(self):
        victim, grandchild = self._start("run-A", "a.pid")
        bystander, other_grandchild = self._start("run-B", "b.pid")
        untagged = subprocess.Popen([sys.executable, "-c", _SLEEP])
        self.addCleanup(untagged.wait, 10)
        self.addCleanup(untagged.kill)
        wait_until(lambda: tool_runner_tags.live_trees("run-A") == 1, timeout=10)

        report = tool_runner_tags.kill_run("run-A", wait=15)
        victim.join(15)
        self.assertEqual(report["trees"], 1)
        self.assertTrue(report["stopped"])
        self.assertIsInstance(victim.error, tool_runner.ToolRunCancelled)
        self.assertEqual(victim.error.result.cleanup, "terminated")
        wait_until(lambda: not _alive(grandchild), timeout=10)
        # Negative controls: an untagged process and another run's tree survive.
        self.assertIsNone(untagged.poll())
        self.assertTrue(bystander.is_alive())
        self.assertTrue(_alive(other_grandchild))
        self.assertEqual(tool_runner_tags.live_trees("run-B"), 1)

    def test_emergency_stop_stops_every_run(self):
        first, g1 = self._start("run-C", "c.pid")
        second, g2 = self._start("run-D", "d.pid")
        report = tool_runner_tags.emergency_stop(wait=15)
        first.join(15)
        second.join(15)
        self.assertTrue(report["stopped"])
        for grandchild in (g1, g2):
            wait_until(lambda: not _alive(grandchild), timeout=10)
        self.assertEqual(tool_runner_tags.live_trees(), 0)

    def test_orphaned_grandchild_dies_with_its_launch(self):
        thread, grandchild = self._start("run-E", "e.pid", exit_at_once=True)
        thread.join(30)
        self.assertIsNone(thread.error)
        self.assertEqual(thread.result.cleanup, "terminated")
        wait_until(lambda: not _alive(grandchild), timeout=10)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux: a setsid grandchild")
    def test_linux_grandchild_that_left_the_group_dies_by_its_tag(self):
        thread, grandchild = self._start("run-F", "f.pid", escape=True)
        wait_until(lambda: tool_runner_tags.live_trees("run-F") == 1, timeout=10)
        report = tool_runner_tags.kill_run("run-F", wait=15)
        thread.join(15)
        wait_until(lambda: not _alive(grandchild), timeout=10)
        self.assertTrue(report["stopped"])


class KilledToolIsACancelTests(unittest.TestCase):
    """A tool that is already gone when its run was killed was cancelled; it did not exit."""

    def _ended(self, *, kill_requested):
        """run_process for a tool that ends at once, its tree marked (or not) as killed."""
        real = tool_runner._watch

        def watch(call):
            call.proc.wait(30)
            call.tree.kill_requested = kill_requested
            return real(call)
        with patch.object(tool_runner, "_watch", watch):
            return tool_runner.run_process([sys.executable, "-c", "pass"], timeout=30)

    def test_gone_after_a_kill_request_is_cancelled(self):
        with self.assertRaises(tool_runner.ToolRunCancelled) as raised:
            self._ended(kill_requested=True)
        self.assertEqual(raised.exception.result.outcome, "cancelled")

    def test_control_without_a_kill_request_it_is_an_exit(self):
        self.assertEqual(self._ended(kill_requested=False).outcome, "exit")


class CancelRouteKillsTaggedToolsTests(unittest.TestCase):
    """Caller level: POST .../cancel stops a job's tool tree via its run tag, even a
    tool started without the run's cancel token."""

    def _run(self, *, kill_run):
        from harness import test_job_status_passive as durable
        case = durable.DurableJobCallerTests("start")
        case.setUp()
        self.addCleanup(case.doCleanups)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        pid_file = Path(tmp.name) / "g.pid"
        started = threading.Event()

        async def investigation(*args, **kwargs):
            started.set()
            script = _parent_script(pid_file)
            await asyncio.to_thread(tool_runner.run_process, [sys.executable, "-c", script],
                                    timeout=60)
            return {"summary": {}}
        case.server.orchestrator.investigate_engagement = investigation
        job_id = case.start()
        wait_until(lambda: pid_file.exists() and pid_file.read_text().strip(), timeout=20)
        grandchild = int(pid_file.read_text())
        self.addCleanup(_kill, grandchild)
        self.addCleanup(tool_runner_tags.kill_run, job_id, wait=10)
        with patch.object(tool_runner_tags, "kill_run", side_effect=kill_run):
            reply = case.client.post(f"/engagement/captured.example/investigate/{job_id}/cancel")
        self.assertEqual(reply.status_code, 200, reply.text)
        return job_id, grandchild

    def test_cancel_kills_the_jobs_tool_tree(self):
        job_id, grandchild = self._run(kill_run=tool_runner_tags.kill_run)
        wait_until(lambda: not _alive(grandchild), timeout=15)
        # The owning run_process drops the tree once it has proved it empty, a moment later.
        wait_until(lambda: tool_runner_tags.live_trees(job_id) == 0, timeout=15)

    def test_control_without_kill_run_the_tool_outlives_the_cancel(self):
        job_id, grandchild = self._run(kill_run=lambda *a, **k: {})
        time.sleep(1.0)
        self.assertTrue(_alive(grandchild))
        self.assertEqual(tool_runner_tags.live_trees(job_id), 1)


if __name__ == "__main__":
    unittest.main()
