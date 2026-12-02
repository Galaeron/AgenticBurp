"""G2 static guard (guardrail-visibility-20261202): a leg that checks a guardrail itself
must report it through `harness.guardrails`.

Rule: every module under harness/validators/ whose code reads `allow_mutating_replay`,
`mutating_ceiling_by_check`, `max_burst_size`, `active_enabled` or `query_as_read`
(an attribute, a subscript or a `.get(...)` key; comments and docstrings do not count),
or that catches `SafetyGateBlocked`, must reference `guardrails.` somewhere. Otherwise
its refusal reaches the ledger as prose only and reads like "no JWT in the capture".

Exempt: registry.py and base.py (they build readiness, not a leg's own refusal).
The negative controls feed the scanner synthetic sources and require it to fire.
"""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

VALIDATORS = Path(__file__).resolve().parent / "validators"
SETTINGS = frozenset({"allow_mutating_replay", "mutating_ceiling_by_check", "max_burst_size",
                      "active_enabled", "query_as_read"})
EXEMPT = frozenset({"registry.py", "base.py"})
# TEMPORARY: half G2a's files, which report their refusals in a parallel batch. The
# owner removes this set once both G2a and G2b are merged.
_G2A_PENDING = frozenset({
    "auth_sequence_validator.py", "business_flow_validator.py", "client_trust_validator.py",
    "cross_identity_validator.py", "graphql_authz_validator.py", "identity_drift_validator.py",
    "one_time_credential_validator.py", "optimistic_lock_validator.py",
    "password_change_validator.py", "prototype_pollution_validator.py",
    "race_condition_validator.py", "rate_limit_validator.py", "saml_signature_validator.py",
    "sequence_validator.py", "toctou_validator.py", "uniqueness_race_validator.py",
    "workflow_misuse_validator.py", "write_integrity_validator.py",
    "encoding_parity.py", "send_failures.py"})


def _names_blocked(node) -> bool:
    return any((isinstance(x, ast.Name) and x.id == "SafetyGateBlocked")
               or (isinstance(x, ast.Attribute) and x.attr == "SafetyGateBlocked")
               for x in ast.walk(node))


def guardrail_reads(source: str) -> set[str]:
    """The guardrail settings `source` reads, plus "except SafetyGateBlocked" when it
    catches the gate's refusal."""
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Attribute) and node.attr in SETTINGS:
            found.add(node.attr)
        elif (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant)
              and node.slice.value in SETTINGS):
            found.add(node.slice.value)
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr == "get" and node.args and isinstance(node.args[0], ast.Constant)
              and node.args[0].value in SETTINGS):
            found.add(node.args[0].value)
        elif isinstance(node, ast.ExceptHandler) and node.type is not None and _names_blocked(node.type):
            found.add("except SafetyGateBlocked")
    return found


def references_guardrails(source: str) -> bool:
    """`guardrails.<name>` used in code (an attribute of a name `guardrails`)."""
    return any(isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
               and n.value.id == "guardrails" for n in ast.walk(ast.parse(source)))


def violations(sources: dict[str, str], *, exempt=EXEMPT | _G2A_PENDING) -> list[str]:
    out = []
    for name, source in sorted(sources.items()):
        if name in exempt:
            continue
        reads = guardrail_reads(source)
        if reads and not references_guardrails(source):
            out.append(f"{name}: reads {', '.join(sorted(reads))} but never references guardrails.")
    return out


def _sources() -> dict[str, str]:
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(VALIDATORS.glob("*.py"))}


class GuardrailLegsStaticTests(unittest.TestCase):
    def test_every_leg_that_checks_a_guardrail_reports_it(self):
        self.assertEqual(violations(_sources()), [])

    def test_pending_and_exempt_names_are_real_files(self):
        names = set(_sources())
        self.assertEqual(sorted((EXEMPT | _G2A_PENDING) - names), [])

    def test_the_scan_sees_the_g2b_legs(self):
        # Not vacuous: the rule applies to legs this batch changed, and they pass it.
        sources = _sources()
        for name in ("query_injection_validator.py", "stored_xss_validator.py",
                     "file_upload_validator.py", "csrf_validator.py", "authz_reads_validator.py"):
            with self.subTest(name):
                self.assertTrue(guardrail_reads(sources[name]))
                self.assertTrue(references_guardrails(sources[name]))

    # -- negative controls --------------------------------------------------------
    def test_reading_a_setting_without_guardrails_is_reported(self):
        cases = {
            "attr.py": "def f(gate):\n    if not gate.config.allow_mutating_replay:\n        return 1\n",
            "get.py": "def f(cfg):\n    return cfg.get('max_burst_size', 1)\n",
            "sub.py": "def f(cfg):\n    return cfg['mutating_ceiling_by_check']\n",
            "flag.py": "def f(c):\n    return c.query_as_read or c.active_enabled\n",
            "catch.py": ("from harness.safety_gate import SafetyGateBlocked\n"
                         "async def f(c):\n    try:\n        await c.request('POST', 'u')\n"
                         "    except (SafetyGateBlocked, OSError):\n        return None\n"),
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(len(violations({name: source})), 1)
                fixed = "from harness import guardrails\n" + source + (
                    "\ndef g():\n    return guardrails.make('active_disabled')\n")
                self.assertEqual(violations({name: fixed}), [])

    def test_prose_mentions_and_other_imports_do_not_count(self):
        prose = ('"""Needs validators.allow_mutating_replay."""\n'
                 "# active_enabled in a comment\n"
                 "def f():\n    return 'set validators.max_burst_size'\n")
        self.assertEqual(violations({"prose.py": prose}), [])
        # Importing the module is not reporting through it.
        imported = "from harness import guardrails\ndef f(g):\n    return g.allow_mutating_replay\n"
        self.assertEqual(len(violations({"imp.py": imported})), 1)

    def test_exemptions_hold(self):
        source = "def f(g):\n    return g.allow_mutating_replay\n"
        self.assertEqual(violations({"registry.py": source, "base.py": source}), [])
        self.assertEqual(violations({"send_failures.py": source}), [])   # _G2A_PENDING
        self.assertEqual(len(violations({"send_failures.py": source}, exempt=EXEMPT)), 1)


if __name__ == "__main__":
    unittest.main()
