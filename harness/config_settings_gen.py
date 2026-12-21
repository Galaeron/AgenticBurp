"""The typed settings classes mypy checks config reads against, generated from
the runtime config model (config_model.config_model(), built from config.yaml)
and committed as harness/config_settings.pyi.

config_model builds the settings model at run time (pydantic create_model), so
mypy cannot see its fields. The stub declares the same model as plain classes:
one per section, each field typed as the strict parse types it (StrictInt ->
int, a number -> int | float, Optional -> X | None, `agents` -> dict[str,
AgentSection]). The `validators` section, which accepts further named validator
sections, declares only the keys config.yaml ships: an operator's section is reached
through config_model.validator_section(validators, name), so a misspelt
`settings.validators.<flag>` is a mypy error. config_model.Settings is the root
class under TYPE_CHECKING, so `settings.server.prot` is a mypy error.

    python -m harness.config_settings_gen          # rewrite harness/config_settings.pyi
    python -m harness.config_settings_gen --check  # exit 1 if it is stale

Built from config.yaml alone: config.local.yaml can only set keys config.yaml
declares, so it never changes the model.
"""
from __future__ import annotations

import argparse
import sys
import types
import typing
from pathlib import Path
from typing import Any

from pydantic import BaseModel

STUB_PATH = Path(__file__).resolve().parent / "config_settings.pyi"
ROOT_CLASS = "HarnessConfig"

_HEADER = '''"""Typed settings for mypy, generated from harness/config_model.py by
harness/config_settings_gen.py -- do not edit; run `python -m harness.config_settings_gen`.
Never imported at run time: config_model.Settings names HarnessConfig under TYPE_CHECKING."""
from typing import Any, Literal, overload

from pydantic import BaseModel
'''


def class_name(model: type[BaseModel]) -> str:
    """The stub's name for `model`: HarnessConfig_engagement_retry_rounds ->
    EngagementRetryRoundsSettings; config_model's private section classes lose
    their underscore (_AgentSection -> AgentSection)."""
    name = model.__name__
    if name == ROOT_CLASS:
        return ROOT_CLASS
    if name.startswith(ROOT_CLASS + "_"):
        parts = [p for p in name[len(ROOT_CLASS) + 1:].split("_") if p]
        return "".join(p[:1].upper() + p[1:] for p in parts) + "Settings"
    return name.lstrip("_")


def _is_model(tp: Any) -> bool:
    return isinstance(tp, type) and issubclass(tp, BaseModel)


def render_type(tp: Any, models: list[type[BaseModel]]) -> str:
    """`tp` (a pydantic field annotation) as stub source; every model it names is
    appended to `models`."""
    if tp is Any:
        return "Any"
    if tp is None or tp is type(None):
        return "None"
    origin = typing.get_origin(tp)
    if origin is typing.Annotated:  # StrictInt and friends: the plain type
        return render_type(typing.get_args(tp)[0], models)
    if origin is typing.Union or origin is types.UnionType:
        rendered: list[str] = []
        for arg in typing.get_args(tp):
            text = render_type(arg, models)
            if text not in rendered:
                rendered.append(text)
        if "None" in rendered:  # Optional last, as written by hand
            rendered.remove("None")
            rendered.append("None")
        return " | ".join(rendered)
    if origin in (list, dict, tuple, set, frozenset):
        args = ", ".join(render_type(a, models) for a in typing.get_args(tp))
        return f"{origin.__name__}[{args}]" if args else f"{origin.__name__}[Any]"
    if _is_model(tp):
        if tp not in models:
            models.append(tp)
        return class_name(tp)
    if isinstance(tp, type) and tp.__module__ == "builtins":
        return tp.__name__
    raise TypeError(f"config_settings_gen: no stub rendering for the annotation {tp!r}")


def _extra_type(model: type[BaseModel]) -> Any:
    """The type of the further keys `model` accepts (None = it accepts none)."""
    if model.model_config.get("extra") != "allow":
        return None
    for klass in model.__mro__:
        annotation = getattr(klass, "__annotations__", {}).get("__pydantic_extra__")
        if annotation is not None:
            if isinstance(annotation, str):  # postponed annotation: dict[str, X]
                return Any
            args = typing.get_args(annotation)
            return args[1] if len(args) == 2 else Any
    return Any


def _class_source(model: type[BaseModel], models: list[type[BaseModel]]) -> str:
    lines = [f"class {class_name(model)}(BaseModel):"]
    for name, info in model.model_fields.items():
        lines.append(f"    {name}: {render_type(info.annotation, models)}")
    extra = _extra_type(model)
    if extra is not None:
        rendered = render_type(extra, models)  # queues a section class it names
        # Open keys are read by attribute. Further named sections (validators.<name>)
        # are reached only through validator_section: see _validator_overloads.
        if not _is_model(extra):
            lines.append(f"    def __getattr__(self, name: str) -> {rendered}: ...")
    if len(lines) == 1:
        lines.append("    pass")
    return "\n".join(lines) + "\n"


def render(root: type[BaseModel] | None = None) -> str:
    """The stub source for `root` (default: the model config.yaml ships)."""
    if root is None:
        from harness import config_model
        root = config_model.config_model()
    models: list[type[BaseModel]] = [root]
    sources: dict[str, str] = {}
    i = 0
    while i < len(models):  # breadth first; every model a field names is queued once
        model = models[i]
        source = _class_source(model, models)
        name = class_name(model)
        if name in sources and sources[name] != source:
            raise TypeError(f"config_settings_gen: two different models are both named {name}")
        sources[name] = source
        i += 1
    body = "\n\n".join(sources[name] for name in sorted(sources))
    return (_HEADER + "\n\n" + body + "\n\n" + _helper_overloads(root, models)
            + _validator_overloads(root, models))


# config_model's section helpers: (name, parameters before `name`, parameters after).
_HELPERS = (
    ("typed_section", "", ", values: dict[str, Any] | None = None"),
    ("section_from", "", ", value: Any"),
    ("section_of", "config: Any, ", ""),
    ("section_types_only", "", ", value: Any"),
)


def _helper_overloads(root: type[BaseModel], models: list[type[BaseModel]]) -> str:
    """One overload per top-level section for each config_model section helper, so
    `section_of(config, "transport")` is a TransportSettings to mypy; a name that
    is not a literal falls back to Any."""
    out: list[str] = []
    for helper, before, after in _HELPERS:
        for name, info in root.model_fields.items():
            out.append(f"@overload\ndef {helper}({before}name: Literal[{name!r}]{after}) -> "
                       f"{render_type(info.annotation, models)}: ...")
        out.append(f"@overload\ndef {helper}({before}name: str{after}) -> Any: ...")
    return "\n".join(out) + "\n"


def _validator_overloads(root: type[BaseModel], models: list[type[BaseModel]]) -> str:
    """config_model.validator_section: one overload per section config.yaml ships
    under `validators`; any other name (an operator's section, or a name that is
    not a literal) falls back to Any, as the section helpers do. validator_sections
    maps names to either."""
    validators: Any = root.model_fields["validators"].annotation
    head = "validators: ValidatorsSettings, name: "
    out: list[str] = []
    for name, info in validators.model_fields.items():
        if _is_model(info.annotation):
            out.append(f"@overload\ndef validator_section({head}Literal[{name!r}]) -> "
                       f"{render_type(info.annotation, models)}: ...")
    render_type(_extra_type(validators), models)
    out.append(f"@overload\ndef validator_section({head}str) -> Any: ...")
    out.append("def validator_sections(validators: ValidatorsSettings) -> dict[str, Any]: ...")
    return "\n".join(out) + "\n"


def stale_reason(committed: str, generated: str) -> str:
    """'' when the two are the same; else the first differing line."""
    if committed == generated:
        return ""
    a, b = committed.splitlines(), generated.splitlines()
    for i, (x, y) in enumerate(zip(a, b), 1):
        if x != y:
            return f"line {i}: committed {x.strip()!r} != generated {y.strip()!r}"
    return f"length differs: committed {len(a)} lines, generated {len(b)} lines"




def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if harness/config_settings.pyi is stale")
    args = parser.parse_args(argv)
    generated = render()
    if args.check:
        committed = (STUB_PATH.read_text(encoding="utf-8").replace("\r\n", "\n")
                     if STUB_PATH.exists() else "")
        reason = stale_reason(committed, generated)
        if reason:
            print(f"harness/config_settings.pyi is stale ({reason}); "
                  "run python -m harness.config_settings_gen", file=sys.stderr)
            return 1
        print("harness/config_settings.pyi is current")
        return 0
    STUB_PATH.write_text(generated, encoding="utf-8", newline="\n")
    print(f"wrote {STUB_PATH.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
