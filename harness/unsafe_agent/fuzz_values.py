"""The values a fuzz call names (the tool itself is in tools_attack.py)."""
from __future__ import annotations

MAX_VALUES = 100
MAX_VALUE_CHARS = 4_000


def fuzz_values(args: dict) -> list[str]:
    """The values of a fuzz call: `values`, a `library` category, or a `range`."""
    from harness import payload_library
    found: list[str] = []
    values, numbers = args.get("values"), args.get("range")
    if isinstance(values, list):
        found += [str(v) for v in values if isinstance(v, (str, int, float))]
    if args.get("library"):
        found += [p.value for p in payload_library.payloads(str(args["library"]).lower())]
    if isinstance(numbers, list) and len(numbers) == 2 and all(type(n) is int for n in numbers):
        found += [str(n) for n in range(numbers[0], min(numbers[1] + 1, numbers[0] + MAX_VALUES))]
    return list(dict.fromkeys(v for v in found if len(v) <= MAX_VALUE_CHARS))
