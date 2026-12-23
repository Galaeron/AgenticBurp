"""Every typed config field has a reader.

The typed settings model (config_model.config_model(), built from config.yaml)
declares every field an operator can set. A field nothing reads is a dead
setting: an operator who changes it changes nothing. This test walks every leaf
field of the model and looks for a reader in harness/ outside the config modules
(config_*.py) and the tests: a Python file that names the field as an attribute
(`.field`) or a string key (`"field"`), not as a call (`.field(`).

The check is by name, so a field whose name is also used elsewhere passes
(`enabled`, `timeout`); it catches a field whose name nothing outside config
mentions at all. The fields with no reader today are in UNREAD_ALLOWLIST with
the reason. The list may only shrink: a listed field that gains a reader fails
the test until it is removed from the list, and a new unread field fails until
it is read or listed. Removing a dead field from config.yaml is the owner's call.
"""
from __future__ import annotations

import re
import typing
import unittest
from pathlib import Path

from pydantic import BaseModel

from harness import config_model

HARNESS = Path(__file__).resolve().parent

# Dotted field path -> why nothing reads it.
UNREAD_ALLOWLIST: dict[str, str] = {}


def _models_in(annotation) -> list[type[BaseModel]]:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return [annotation]
    return [m for arg in typing.get_args(annotation) for m in _models_in(arg)]


def typed_fields() -> list[tuple[str, ...]]:
    """Every leaf field path of the settings model; a dict of sections (agents)
    contributes its section model's fields under the dict's name."""
    leaves: set[tuple[str, ...]] = set()

    def walk(model: type[BaseModel], path: tuple[str, ...]) -> None:
        for name, field in model.model_fields.items():
            subs = _models_in(field.annotation)
            if subs:
                for sub in subs:
                    walk(sub, path + (name,))
            else:
                leaves.add(path + (name,))

    walk(config_model.config_model(), ())
    return sorted(leaves)


def _reader_sources() -> list[str]:
    out = []
    for path in HARNESS.rglob("*.py"):
        rel = path.relative_to(HARNESS)
        if path.name.startswith(("config_", "test_")) or "testing_fixtures" in rel.parts:
            continue
        out.append(path.read_text(encoding="utf-8"))
    return out


def _is_read(name: str, sources: list[str]) -> bool:
    pattern = re.compile(r"(?:\.|[\"'])" + re.escape(name) + r"\b(?![\"']?\s*\()")
    return any(pattern.search(text) for text in sources)


def unread_fields() -> set[str]:
    sources = _reader_sources()
    return {".".join(path) for path in typed_fields() if not _is_read(path[-1], sources)}


class ConfigReaderRatchetTests(unittest.TestCase):
    def test_every_typed_field_has_a_reader_or_is_allowlisted(self):
        unread = unread_fields()
        new = sorted(unread - set(UNREAD_ALLOWLIST))
        self.assertEqual(new, [], "typed config fields nothing outside config_*/tests reads: "
                                  "read them, or add them to UNREAD_ALLOWLIST with a reason")
        gained = sorted(set(UNREAD_ALLOWLIST) - unread)
        self.assertEqual(gained, [], "allowlisted fields that now have a reader (or no longer "
                                     "exist): remove them from UNREAD_ALLOWLIST")

    def test_every_allowlist_entry_names_a_typed_field_and_a_reason(self):
        fields = {".".join(path) for path in typed_fields()}
        for name, reason in UNREAD_ALLOWLIST.items():
            self.assertIn(name, fields)
            self.assertTrue(reason.strip(), name)

    def test_control_an_unread_name_is_caught_and_reads_are_seen(self):
        sources = ["x = settings.server.port\n", "cfg['max_body_chars']\n",
                   "srv._require_read_auth(token)\n"]
        self.assertTrue(_is_read("port", sources))
        self.assertTrue(_is_read("max_body_chars", sources))
        self.assertFalse(_is_read("require_read_auth", sources))
        self.assertFalse(_is_read("no_such_setting", sources))

    def test_the_walk_reaches_nested_and_per_agent_fields(self):
        fields = {".".join(path) for path in typed_fields()}
        self.assertIn("ollama.rate_limit.calls_per_minute", fields)
        self.assertIn("agents.enabled", fields)
        self.assertIn("unsafe_agent.limits.max_sends", fields)

    def test_the_removed_read_auth_flag_is_an_unknown_key(self):
        from harness import config_model
        self.assertNotIn("server.require_read_auth", {".".join(p) for p in typed_fields()})
        with self.assertRaises(config_model.ConfigError) as caught:
            config_model.build_config({"server": {"require_read_auth": True}})
        self.assertIn("server.require_read_auth: unknown key", "\n".join(caught.exception.problems))


if __name__ == "__main__":
    unittest.main()
