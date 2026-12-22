"""The record of one workflow step: its status and what it produced.

The workflow engine (workflow_engine.execute_workflow) and the browser tool step
(browser_driver.execute_browser_step) both return a `StepResult`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class StepStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    PASSED = "passed"
    BLOCKED = "blocked"
    FAILED = "failed"
    CANCELLED = "cancelled"
    CLEANED = "cleaned"


@dataclass
class StepResult:
    step_id: str
    status: StepStatus
    reason: str = ""
    status_code: int | None = None
    artifact_id: str = ""
    extracted: dict[str, str] = field(default_factory=dict)
    observation: dict = field(default_factory=dict)
    executed: bool = False
