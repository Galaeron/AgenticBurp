"""A small GraphQL endpoint for tests: it checks field names as a server library does and words
its errors as that library does (validators/graphql_suggestions.py names the versions)."""
from __future__ import annotations

from typing import Any

from harness import graphql_document as gql

# library -> (unknown field, quote mark, how a list of three ends, what surrounds the suggestion)
WORDINGS = {
    "graphql-js": ('Cannot query field "{field}" on type "{type}".', '"', ", or ", " Did you mean {names}?"),
    "graphql-core": ("Cannot query field '{field}' on type '{type}'.", "'", ", or ", " Did you mean {names}?"),
    "sangria": ("Cannot query field '{field}' on type '{type}'.", "'", " or ",
                " Did you mean {names}? (line 1, column 2):\n{{{field}}}\n ^"),
    "graphql-ruby": ("Field '{field}' doesn't exist on type '{type}'", "`", " or ", " (Did you mean {names}?)"),
    "graphql-java": ("Validation error (FieldUndefined@[{field}]) : Field '{field}' in type '{type}' is undefined",
                     "", "", ""),
}


def distance(a: str, b: str) -> int:
    """Edits between two names, ignoring case."""
    a, b, row = a.lower(), b.lower(), list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        last, row[0] = row[0], i
        for j, y in enumerate(b, 1):
            last, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, last + (x != y))
    return row[-1]


def unknown_field(field: str, on: str, known: list[str], library: str = "graphql-js") -> dict[str, str]:
    text, quote, last, around = WORDINGS[library]
    near = sorted((n for n in known if distance(field, n) <= len(field) * 4 // 10 + 1),
                  key=lambda n: (distance(field, n), n))[:5]
    message = text.format(field=field, type=on)
    if near and around:
        quoted = [f"{quote}{n}{quote}" for n in near]
        names = quoted[0] if len(near) == 1 else (
            ", ".join(quoted[:-1]) + (" or " if len(near) == 2 else last) + quoted[-1])
        message += around.format(names=names, field=field)
    return {"message": message}


def answer(query: str, types: dict[str, dict[str, Any]], *, library: str = "graphql-js",
           introspection: bool = False) -> dict[str, Any]:
    """The answer to a query document. `types` maps a type to {field: value}; a value
    ("Type", [objects]) is a field that returns that type, and an Exception is raised by
    the field (its text becomes the error and the field null)."""
    try:
        root = gql.parse(query).operation(None)
    except gql.GraphQLSyntaxError as exc:
        return {"errors": [{"message": f"Syntax Error: {exc}"}]}
    if root is None or root.type != "query":
        return {"errors": [{"message": "only queries"}]}
    errors: list[dict[str, Any]] = []

    def check(selections: Any, on: str) -> None:
        for sel in selections:
            if sel.name == "__schema" and not introspection:
                errors.append({"message": "GraphQL introspection is not allowed"})
            elif not sel.name.startswith("__") and sel.name not in types[on]:
                errors.append(unknown_field(sel.name, on, list(types[on]), library))
            elif isinstance(types[on].get(sel.name), tuple):
                if sel.selections:
                    check(sel.selections, types[on][sel.name][0])
                else:
                    errors.append({"message": f'Field "{sel.name}" of type "X" must have a selection of '
                                              f'subfields. Did you mean "{sel.name} {{ ... }}"?'})
            elif sel.selections and not sel.name.startswith("__"):
                errors.append({"message": f'Field "{sel.name}" must not have a selection since type '
                                          f'"String" has no subfields.'})
    check(root.selections, "Query")
    if errors:
        return {"errors": errors}

    def resolve(sel: Any, on: str, row: dict[str, Any]) -> Any:
        if sel.name == "__typename":
            return on
        value = row.get(sel.name, types[on][sel.name])
        if isinstance(value, Exception):
            errors.append({"message": str(value), "path": [sel.name]})
            return None
        if isinstance(value, tuple):
            return [{s.name: resolve(s, value[0], item) for s in sel.selections} for item in value[1]]
        return value
    data = {sel.name: resolve(sel, "Query", {}) for sel in root.selections}
    return {"data": data, **({"errors": errors} if errors else {})}
