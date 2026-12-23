"""O7 (owner question 51): model-call recordings get owner-only ACLs on Windows, where
chmod is skipped (icacls: inheritance removed, full control to the current user only).
Best effort: a failure is logged and never blocks the recording.

On Linux the icacls call is mocked (subprocess.run) and the Windows branch is selected by
patching llm_recorder._is_windows; one real check runs only on Windows (CI has a runner).
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from harness import llm_recorder
from harness.test_llm_recorder import _RecorderCase


def _ok(*args, **kwargs):
    return subprocess.CompletedProcess(args[0], 0, "processed 1 file", "")


_REAL_RUN = subprocess.run


def _icacls(answer):
    """`subprocess.run` with only the icacls call replaced (a run also reads git's
    state through it). The mock's `icacls` lists the arguments of those calls."""
    calls = []

    def run(args, *a, **kw):
        if args[0] != "icacls":
            return _REAL_RUN(args, *a, **kw)
        calls.append(args)
        return answer(args, *a, **kw)
    return Mock(side_effect=run, icacls=calls)


class RestrictAclHelperTests(unittest.TestCase):
    def test_directory_and_file_grants(self):
        with patch.dict(os.environ, {"USERNAME": "ann", "USERDOMAIN": "CORP"}), \
                patch("subprocess.run", side_effect=_ok) as run:
            self.assertTrue(llm_recorder.restrict_windows_acl(Path("C:/x/rec"), directory=True))
            self.assertTrue(llm_recorder.restrict_windows_acl(Path("C:/x/rec/a.jsonl"), directory=False))
        dir_args, file_args = (c.args[0] for c in run.call_args_list)
        self.assertEqual(dir_args[0], "icacls")
        self.assertEqual(dir_args[2:], ["/inheritance:r", "/grant:r", "CORP\\ann:(OI)(CI)F"])
        self.assertEqual(file_args[2:], ["/inheritance:r", "/grant:r", "CORP\\ann:F"])
        self.assertFalse(run.call_args_list[0].kwargs.get("shell", False))

    def test_a_failure_is_logged_and_returns_false(self):
        failed = subprocess.CompletedProcess(["icacls"], 5, "", "Access is denied.")
        with patch("subprocess.run", return_value=failed), \
                self.assertLogs("harness.llm_recorder", "WARNING") as logs:
            self.assertFalse(llm_recorder.restrict_windows_acl(Path("C:/x"), directory=True))
        self.assertIn("Access is denied", logs.output[0])
        with patch("subprocess.run", side_effect=FileNotFoundError("icacls")), \
                self.assertLogs("harness.llm_recorder", "WARNING") as logs:
            self.assertFalse(llm_recorder.restrict_windows_acl(Path("C:/x"), directory=False))
        self.assertIn("FileNotFoundError", logs.output[0])


class RecorderAclCallerTests(_RecorderCase):
    def test_windows_branch_sets_acls_on_the_folder_and_the_new_file(self):
        client, _ = self.client(enabled=True)
        with patch.object(llm_recorder, "_is_windows", return_value=True), \
                patch("subprocess.run", _icacls(_ok)) as run:
            self.call(client)
            self.assertEqual(len(self.records()), 1)
        targets = [args[1] for args in run.icacls]
        self.assertEqual(targets, [str(self.dir), str(self.dir / "job-abc123.jsonl")])

    def test_an_acl_failure_never_blocks_the_recording(self):
        client, _ = self.client(enabled=True)
        failed = subprocess.CompletedProcess(["icacls"], 1, "", "boom")
        with patch.object(llm_recorder, "_is_windows", return_value=True), \
                patch("subprocess.run", _icacls(lambda *a, **k: failed)), \
                self.assertLogs("harness.llm_recorder", "WARNING"):
            result = self.call(client)
            self.assertEqual(len(self.records()), 1)
        self.assertEqual(result.data["verdict"], "none")

    def test_negative_control_off_windows_no_icacls_call(self):
        client, _ = self.client(enabled=True)
        with patch.object(llm_recorder, "_is_windows", return_value=False), \
                patch("subprocess.run", _icacls(_ok)) as run:
            self.call(client)
            self.assertEqual(len(self.records()), 1)
        self.assertEqual(run.icacls, [])
        if os.name != "nt":
            self.assertEqual(self.dir.stat().st_mode & 0o777, 0o700)


@unittest.skipUnless(os.name == "nt", "a real ACL check needs Windows")
class RealWindowsAclTests(unittest.TestCase):
    def test_icacls_leaves_only_the_current_user(self):
        root = Path(tempfile.mkdtemp(prefix="llmrec-acl-"))
        target = root / "rec"
        target.mkdir()
        self.assertTrue(llm_recorder.restrict_windows_acl(target, directory=True))
        shown = subprocess.run(["icacls", str(target)], capture_output=True, text=True, check=True).stdout
        user = os.environ.get("USERNAME", "")
        lines = [ln for ln in shown.splitlines()[:-1] if ln.strip() and "Successfully processed" not in ln]
        self.assertTrue(any(user.lower() in ln.lower() for ln in lines), shown)
        self.assertFalse(any("Everyone" in ln or "BUILTIN\\Users" in ln for ln in lines), shown)
        self.assertNotIn("(I)", shown, "inheritance was removed")


if __name__ == "__main__":
    unittest.main()
