"""VG-2: every validator declares its effects, and the declaration agrees with
mechanical signals in its module's source."""
import importlib
import inspect
import pkgutil
import re
import sys
import unittest

import harness.validators as pkg
from harness import global_throttle
from harness.validators import effects as fx
from harness.validators.base import Validator

# (ClassName, label) -> why that source signal does not mean that label.
# Each reason cites the line that shows it. More than 5 entries: stop and ask.
_EXCEPTIONS: dict[tuple[str, str], str] = {
    ("CorsValidator", fx.WRITES): (
        "cors_validator.py:403 names allow_mutating_replay only to say the probes do not "
        "need it; every send is GET (lines 433, 517, 559, 608; default at 375) or the "
        "OPTIONS preflight (line 642)."),
}

_SIGNALS = (
    (fx.WRITES, re.compile(r"allow_mutating_replay")),
    (fx.BROWSER, re.compile(r"browser_driver")),
    (fx.OUT_OF_BAND, re.compile(r"collaborator|oob_server|callback_url|interactsh", re.I)),
    (fx.EXTERNAL_TOOL, re.compile(r"\bsubprocess\b|\bdocker\b")),
)


def _concrete_validators():
    for info in pkgutil.iter_modules(pkg.__path__):
        importlib.import_module(f"harness.validators.{info.name}")
    seen, out, stack = set(), [], list(Validator.__subclasses__())
    while stack:
        cls = stack.pop()
        if cls in seen:
            continue
        seen.add(cls)
        stack.extend(cls.__subclasses__())
        # Test modules define fake validators; only the package's own count.
        if cls.__module__.startswith("harness.validators.") and not inspect.isabstract(cls):
            out.append(cls)
    return sorted(out, key=lambda c: (c.__module__, c.__name__))


class ValidatorEffectsTests(unittest.TestCase):
    def test_enumeration_finds_the_validators(self):
        self.assertGreaterEqual(len(_concrete_validators()), 50)

    def test_every_validator_declares_known_effects(self):
        for cls in _concrete_validators():
            with self.subTest(validator=cls.__name__):
                self.assertTrue(cls.effects, "no effects declared")
                self.assertLessEqual(set(cls.effects), fx.ALL_EFFECTS)

    def test_sends_nothing_is_exclusive_and_passive(self):
        for cls in _concrete_validators():
            with self.subTest(validator=cls.__name__):
                if fx.SENDS_NOTHING in cls.effects:
                    self.assertEqual(cls.effects, frozenset({fx.SENDS_NOTHING}))
                    self.assertFalse(cls.active)
                if cls.active:
                    self.assertTrue(cls.effects & {fx.READS, fx.WRITES},
                                    "an active validator sends something")

    def test_source_signals_are_declared(self):
        for cls in _concrete_validators():
            source = inspect.getsource(sys.modules[cls.__module__])
            for label, pattern in _SIGNALS:
                if pattern.search(source) and (cls.__name__, label) not in _EXCEPTIONS:
                    with self.subTest(validator=cls.__name__, label=label):
                        self.assertIn(label, cls.effects)

    def test_paced_burst_validators_declare_burst(self):
        for cls in _concrete_validators():
            if cls.name in global_throttle.BURST_CAPABILITIES:
                with self.subTest(validator=cls.__name__):
                    self.assertIn(fx.BURST, cls.effects)

    def test_only_read_only_checks_resend_after_park(self):
        # VG-9 (owner decision 2026-12-08, #3): opt-in per check, read-only checks
        # only, never the rate-limit check or a burst check.
        opted = [c for c in _concrete_validators() if getattr(c, "resend_after_park", False)]
        self.assertTrue(opted, "no validator opted in to the VG-9 resend")
        for cls in opted:
            with self.subTest(validator=cls.__name__):
                self.assertLessEqual(set(cls.effects), {fx.READS, fx.USES_CREDENTIALS})
                self.assertIn(fx.READS, cls.effects)
                self.assertNotIn(cls.name, global_throttle.BURST_CAPABILITIES)
                self.assertNotEqual(cls.name, "rate_limit")
        self.assertFalse(Validator.resend_after_park)   # the base default is off

    def test_exceptions_are_not_stale(self):
        names = {c.__name__ for c in _concrete_validators()}
        for (name, label), why in _EXCEPTIONS.items():
            with self.subTest(name=name, label=label):
                self.assertIn(name, names)
                self.assertIn(label, fx.ALL_EFFECTS)
                self.assertTrue(why.strip())


if __name__ == "__main__":
    unittest.main()
