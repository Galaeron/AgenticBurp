"""One write of the client_trust probe and how two values compare, shared with the
encoding-parity retry of the same probe."""
from __future__ import annotations

import json
from dataclasses import dataclass, field as dc_field

# O7 (owner question 32): with validators.encoding_parity.enabled and no explicit
# validators.mutating_ceiling_by_check.client_trust entry, the encoding-parity retry may
# spend this many mutating sends beyond those the captured attempt used. An entry wins.
PARITY_RETRY_DEFAULT_WRITES = 2


def _with(fields: dict, path: tuple, value) -> dict:
    out = json.loads(json.dumps(fields))
    target = out
    for p in path[:-1]:
        target = target[p]
    target[path[-1]] = value
    return out


def _same(a, b) -> bool:
    if a is None or b is None:
        return a is b
    if isinstance(a, (list, dict)) or isinstance(b, (list, dict)):
        return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    return str(a).strip().lower() == str(b).strip().lower()


@dataclass
class _Obs:
    """One write this probe sent (the control or a tamper) and what it showed."""
    label: str
    value: object = None
    resp: object = None
    status: int | None = None
    echo: dict | None = None
    claims: dict = dc_field(default_factory=dict)
    item: str = ""
    read: object = None
    obj: dict | None = None
    created: bool = False
    removed: bool | None = None
    error: str = ""
    strong: list = dc_field(default_factory=list)   # the effect took hold
    weak: list = dc_field(default_factory=list)     # accepted, echoed, not shown stored

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300

    @property
    def refused(self) -> bool:
        return self.status is not None and self.status >= 400
