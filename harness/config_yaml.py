"""The YAML reader of every operator settings file: yaml.safe_load that refuses a repeated key.

YAML forbids a mapping from holding a key twice, but PyYAML keeps the last value and
drops the first without a word, so a second `throttle:` block would remove the limit the
first one set. load() raises DuplicateKeyError naming each repeated key by its dotted
path and the line of every occurrence, at any nesting level. Anchors, aliases and merge
keys work as in safe_load: a key beside `<<` still overrides the merged one. A mapping
with two `<<` entries is refused too; `<<: [*a, *b]` merges two.
"""
from __future__ import annotations

from typing import Any

import yaml

_MERGE_TAG = "tag:yaml.org,2002:merge"


class DuplicateKeyError(yaml.YAMLError):
    """A mapping holds a key more than once; `problems` lists each such key."""

    def __init__(self, problems: list[str]):
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


class _Loader(yaml.SafeLoader):
    """SafeLoader whose document is checked before any value is built: merge keys are
    expanded into the node at build time, and must not count as repeats."""

    def get_single_node(self) -> Any:
        node = super().get_single_node()
        problems: list[str] = []
        if node is not None:
            self._check(node, "", set(), problems)
        if problems:
            raise DuplicateKeyError(problems)
        return node

    def _check(self, node: yaml.Node, path: str, seen: set[int], problems: list[str]) -> None:
        if id(node) in seen:    # an alias: its anchor was checked where it is written
            return
        seen.add(id(node))
        if isinstance(node, yaml.SequenceNode):
            for index, item in enumerate(node.value):
                self._check(item, f"{path}[{index}]", seen, problems)
        if not isinstance(node, yaml.MappingNode):
            return
        found: dict[Any, tuple[str, list[int]]] = {}    # built key -> (path, its lines)
        for key, value in node.value:
            name = f"{path}.{key.value}" if path else str(key.value)
            if isinstance(key, yaml.ScalarNode):
                # The built value, not the text: `a` and "a" are one key, as are true and yes.
                built = "<<" if key.tag == _MERGE_TAG else self.construct_object(key)
                found.setdefault(built, (name, []))[1].append(key.start_mark.line + 1)
            self._check(value, name, seen, problems)
        for name, lines in found.values():
            if len(lines) > 1:
                where = f"{', '.join(map(str, lines[:-1]))} and {lines[-1]}"
                problems.append(f"{name}: the key is repeated, on lines {where}; only the last "
                                "would count. Merge them into one")


def load(text: str) -> Any:
    """yaml.safe_load(text), or DuplicateKeyError when any mapping repeats a key."""
    loader = _Loader(text)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()    # type: ignore[no-untyped-call]
