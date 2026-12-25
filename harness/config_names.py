"""Settings keyed by a name the code defines: each name must exist.

`validators.<leg>`, `agents.<agent>`, `validators.mutating_ceiling_by_check.<check>`,
`engagement.phase_slices.<phase>` and `autonomous_discovery.trigger_categories` take names
the typed model cannot list. A misspelt one used to load and do nothing, so
`validators: {slqmap: {enabled: false}}` left sqlmap on. name_problems() lists every
unknown name with the closest real one; config_model.parse_config refuses the config.

The valid names are read from the registries themselves, never listed here. Those modules
sit in higher layers than the config, so they are looked up when a config names something
config.yaml does not ship, by the path in _REGISTRIES.
"""
from __future__ import annotations

import ast
import difflib
import functools
import importlib
from collections.abc import Collection, Iterator
from pathlib import Path
from typing import Any

_REGISTRIES = {
    "legs": "harness.validators.factory:SPECS",
    "leg_factory": "harness.validators.factory:ValidatorFactory",
    "agents": "harness.agents.plugin:get_plugin_system",
    "phases": "harness.run_queue:PHASES",
    "default_ceilings": "harness.safety_gate:DEFAULT_MUTATING_CEILING_BY_CHECK",
}
_CHECK_ARGUMENTS = ("capability", "validator_name")


def _registry(name: str) -> Any:
    module, _, attribute = _REGISTRIES[name].partition(":")
    return getattr(importlib.import_module(module), attribute)


def _unknown(where: str, name: Any, valid: Collection[str], what: str) -> str:
    near = difflib.get_close_matches(str(name), sorted(valid), n=1, cutoff=0.6)
    hint = f"did you mean {near[0]!r}?" if near else f"known: {', '.join(sorted(valid))}"
    return f"{where}: no {what} is called {str(name)!r}; {hint}"


# ---- the names a mutating ceiling can be keyed by -------------------------------

@functools.lru_cache(maxsize=1)
def _leg_check_names() -> frozenset[str]:
    """The name each registered validator gives the safety gate (`cors` sends as
    `cors_validator`), and the checks the gate ships a ceiling for."""
    factory = _registry("leg_factory")({}, collaborator=None)
    return frozenset(factory.build(leg).name for leg in _registry("legs")) | frozenset(
        _registry("default_ceilings"))


def _strings(node: ast.AST | None, constants: dict[str, set[str]]) -> Iterator[str]:
    """The string values an argument expression can have, constants looked up by name."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        yield node.value
    elif isinstance(node, ast.IfExp):
        yield from _strings(node.body, constants)
        yield from _strings(node.orelse, constants)
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        for left in _strings(node.left, constants):
            yield from (left + right for right in _strings(node.right, constants))
    elif isinstance(node, ast.Name):
        yield from constants.get(node.id, ())
    elif isinstance(node, ast.Attribute):
        yield from constants.get(node.attr, ())


@functools.lru_cache(maxsize=1)
def _sender_check_names() -> frozenset[str]:
    """The check names of the senders that are not validators (`second_order_plant`,
    `sqlmap_tool`, the experiments): what the package's source passes to the transport
    and the gate as `capability` or `validator_name`. Read only for a name no validator
    has."""
    package = Path(__file__).resolve().parent
    trees = []
    for path in sorted(package.rglob("*.py")):
        if path.name.startswith("test_") or "testing_fixtures" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        if any(argument in text for argument in _CHECK_ARGUMENTS) or "CAPABILITY" in text:
            trees.append(ast.parse(text))
    constants: dict[str, set[str]] = {}
    for tree in trees:
        for statement in tree.body:
            if (isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Constant)
                    and isinstance(statement.value.value, str)):
                for target in statement.targets:
                    if isinstance(target, ast.Name):
                        constants.setdefault(target.id, set()).add(statement.value.value)
    names = {value for name, values in constants.items() if name.endswith("CAPABILITY")
             for value in values}
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for keyword in node.keywords:
                    if keyword.arg in _CHECK_ARGUMENTS:
                        names.update(_strings(keyword.value, constants))
    return frozenset(names)


def check_names() -> frozenset[str]:
    """Every name `validators.mutating_ceiling_by_check` can be keyed by."""
    return _leg_check_names() | _sender_check_names()


# ---- the keys of a validator section config.yaml does not ship -------------------

class _Reads(dict[str, Any]):
    """An operator section's extra keys, recording the ones a leg asks for."""

    def __init__(self) -> None:
        super().__init__()
        self.asked: set[str] = set()

    def __bool__(self) -> bool:     # factory.setting() skips a falsy mapping
        return True

    def get(self, key: str, default: Any = None) -> Any:
        self.asked.add(key)
        return default


@functools.lru_cache(maxsize=None)
def _leg_keys(leg: str) -> frozenset[str]:
    """The keys the registry reads when it builds `leg` from an open section."""
    factory, reads = _registry("leg_factory")({}, collaborator=None), _Reads()
    section = factory.section(leg)      # a new empty section: config.yaml ships none
    object.__setattr__(section, "__pydantic_extra__", reads)
    _, arguments = _registry("legs")[leg]
    arguments(section, factory)
    return frozenset(reads.asked) | frozenset(type(section).model_fields)


def _leg_key_problems(leg: str, extra: Collection[str]) -> Iterator[str]:
    """An open section takes any key, so only one a hair from a key the leg reads is
    refused: `enabeld: false` would leave the leg on."""
    for key in extra:
        near = difflib.get_close_matches(key, sorted(_leg_keys(leg)), n=1, cutoff=0.8)
        if near and key not in _leg_keys(leg):
            yield f"validators.{leg}.{key}: unknown key; did you mean {near[0]!r}?"


# ---- the check -------------------------------------------------------------------

def name_problems(typed: Any, shipped_agents: Collection[str],
                  removed_agents: Collection[str]) -> list[str]:
    """Each name in the typed settings that no registry holds, as "<path>: ..."."""
    from harness.categories import CANONICAL_CATEGORIES
    out: list[str] = []
    # A config.yaml of its own (a tool's, a test's) may ship only some sections.
    validators: Any = getattr(typed, "validators", None)
    for leg, section in (getattr(validators, "model_extra", None) or {}).items():
        legs = _registry("legs")
        if leg not in legs:
            shipped = {name for name in type(validators).model_fields
                       if hasattr(getattr(validators, name), "model_fields_set")}
            out.append(_unknown(f"validators.{leg}", leg, shipped | set(legs), "validator"))
        else:
            out += _leg_key_problems(leg, tuple(section.model_extra or {}))
    for name in set(getattr(typed, "agents", ())) - set(shipped_agents) - set(removed_agents):
        agents = _registry("agents")().list_agents()
        if name not in agents:
            out.append(_unknown(f"agents.{name}", name, agents, "agent"))
    for name in getattr(validators, "mutating_ceiling_by_check", None) or {}:
        if name not in _leg_check_names() and name not in check_names():
            out.append(_unknown(f"validators.mutating_ceiling_by_check.{name}", name,
                                check_names(), "check"))
    for name in getattr(getattr(typed, "engagement", None), "phase_slices", ()):
        if name not in _registry("phases"):
            out.append(_unknown(f"engagement.phase_slices.{name}", name,
                                _registry("phases"), "run phase"))
    for name in getattr(getattr(typed, "autonomous_discovery", None), "trigger_categories", ()):
        if name not in CANONICAL_CATEGORIES:
            out.append(_unknown("autonomous_discovery.trigger_categories", name,
                                CANONICAL_CATEGORIES, "vulnerability category"))
    return sorted(out)
