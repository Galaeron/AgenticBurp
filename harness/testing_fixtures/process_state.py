"""Process-wide settings a test changes, put back when the test ends.

`tool_runner_sandbox.configure` sets one setting for the whole process, and every
Orchestrator built with the default config points its decision-log folder at
harness/run-output. A later test that launches through the sandbox then writes its
`<run id>.egress.jsonl` there. A test that configures the sandbox keeps the settings
it found (`keep_sandbox_settings`); a test that can write a decision log gives it a
folder of its own (`sandbox_log_dir`).
"""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from harness import tool_runner_sandbox


def keep_sandbox_settings(test: unittest.TestCase) -> tool_runner_sandbox.EgressSettings:
    """Restore the sandbox settings `test` started with when it ends; returns them."""
    kept = tool_runner_sandbox.settings()
    test.addCleanup(tool_runner_sandbox.configure, enabled=kept.enabled,
                    log_dir=kept.log_dir, proxy_image=kept.proxy_image)
    return kept


def sandbox_log_dir(test: unittest.TestCase, *, enabled: bool | None = None) -> Path:
    """Point the sandbox decision log at a temporary folder for `test` (removed at the
    end, settings restored). `enabled` defaults to the current setting."""
    kept = keep_sandbox_settings(test)
    folder = Path(tempfile.mkdtemp(prefix="sandbox-log-"))
    test.addCleanup(shutil.rmtree, folder, ignore_errors=True)
    tool_runner_sandbox.configure(enabled=kept.enabled if enabled is None else enabled,
                                  log_dir=folder, proxy_image=kept.proxy_image)
    return folder
