"""The committed typed-settings stub (harness/config_settings.pyi) is what
config_settings_gen renders from the runtime config model now.

Drift: the committed file equals render(). Negative control: a model with one
more field renders differently, and the same comparison reports the line.

Rendering: the strict parse types map to the plain types mypy checks
(StrictInt -> int, a number -> int | float, Optional -> X | None), `agents` is a
dict of AgentSection, the validators section takes further named sections (reached
through validator_section, not by attribute), and
every top-level section has an overload on each section helper.

No files are written: main(["--check"]) only reads the committed stub.
"""
from __future__ import annotations

import contextlib
import io
import unittest
from typing import Optional

from pydantic import BaseModel, ConfigDict, StrictBool, StrictFloat, StrictInt, create_model

from harness import config_model, config_settings_gen


class CommittedStubTests(unittest.TestCase):
    def test_committed_stub_matches_the_config_model(self):
        committed = config_settings_gen.STUB_PATH.read_text(encoding="utf-8").replace("\r\n", "\n")
        self.assertEqual(config_settings_gen.stale_reason(committed, config_settings_gen.render()), "",
                         "harness/config_settings.pyi is stale; run python -m harness.config_settings_gen")

    def test_check_mode_passes_on_the_committed_stub(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(config_settings_gen.main(["--check"]), 0)
        self.assertIn("is current", out.getvalue())

    def test_negative_control_a_changed_model_is_reported_stale(self):
        root = config_model.config_model()
        changed = create_model("HarnessConfig", __base__=root, extra_knob=(StrictInt, 0))
        committed = config_settings_gen.STUB_PATH.read_text(encoding="utf-8").replace("\r\n", "\n")
        reason = config_settings_gen.stale_reason(committed, config_settings_gen.render(changed))
        self.assertIn("extra_knob", reason)


class RenderingTests(unittest.TestCase):
    def setUp(self):
        self.stub = config_settings_gen.render()

    def test_strict_types_render_as_plain_types(self):
        section = create_model("HarnessConfig_demo", __base__=BaseModel,
                               count=(StrictInt, ...), ratio=(StrictInt | StrictFloat, ...),
                               flag=(Optional[StrictBool], None), names=(list[str], ...))
        source = config_settings_gen._class_source(section, [section])
        self.assertIn("class DemoSettings(BaseModel):", source)
        self.assertIn("    count: int\n", source)
        self.assertIn("    ratio: int | float\n", source)
        self.assertIn("    flag: bool | None\n", source)
        self.assertIn("    names: list[str]\n", source)

    def test_shipped_sections_and_open_maps(self):
        self.assertIn("class HarnessConfig(BaseModel):", self.stub)
        self.assertIn("    agents: dict[str, AgentSection]\n", self.stub)
        self.assertIn("    port: int\n", self.stub)  # server.port ships 8787
        # A key config.yaml ships as 0 but declares a number.
        self.assertIn("    evidence_retention_days: int | float\n", self.stub)

    def test_validators_take_further_named_sections_through_the_accessor(self):
        validators = self.stub.split("class ValidatorsSettings(BaseModel):", 1)[1].split("\n\n", 1)[0]
        # No __getattr__: a misspelt settings.validators.<flag> is a mypy error.
        self.assertNotIn("__getattr__", validators)
        self.assertIn("class ValidatorSection(BaseModel):", self.stub)
        self.assertIn("def validator_section(validators: ValidatorsSettings, name: "
                      "Literal['sqlmap']) -> ValidatorsSqlmapSettings: ...", self.stub)
        self.assertIn("def validator_section(validators: ValidatorsSettings, name: str) -> Any: ...",
                      self.stub)
        strict = create_model("HarnessConfig_closed", __base__=BaseModel, x=(StrictInt, 0))
        self.assertNotIn("__getattr__", config_settings_gen._class_source(strict, [strict]))
        open_section = type("_Open", (BaseModel,), {"model_config": ConfigDict(extra="allow")})
        self.assertIn("-> Any: ...", config_settings_gen._class_source(open_section, [open_section]))

    def test_every_section_has_a_helper_overload(self):
        for name in config_model.config_model().model_fields:
            for helper in ("typed_section", "section_from", "section_of", "section_types_only"):
                self.assertIn(f"def {helper}(", self.stub)
                self.assertIn(f"name: Literal[{name!r}]", self.stub)
        self.assertIn("def section_of(config: Any, name: Literal['transport']) -> TransportSettings: ...",
                      self.stub)
        self.assertIn("def section_of(config: Any, name: str) -> Any: ...", self.stub)


if __name__ == "__main__":
    unittest.main()
