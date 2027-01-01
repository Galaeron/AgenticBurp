"""setting_audit (P41, off by default): registry entry of harness/setting_audits, which reads the
settings of an account the engagement terms name, once per engagement (engagement_extras)."""
from __future__ import annotations

from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import ValidationResult, Validator

LEG = "setting_audit"
FINDING_CLASS = "insecure_setting"


class SettingAuditValidator(Validator):
    name = LEG
    finding_classes = {FINDING_CLASS}
    active = True
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS})
    mechanism_version = "1"

    def __init__(self, *, allowed_hosts=None, run_context=None):
        self.allowed_hosts, self.run_context = list(allowed_hosts or []), run_context

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return False

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        why = f"{LEG}: runs once per engagement, not on a captured request; nothing was sent"
        return ValidationResult(LEG, "skipped", finding.vulnerability_class, summary=why, limitation=why)
