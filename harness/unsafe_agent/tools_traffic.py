"""Tools that read the run's exchanges, and the guides an agent can load.

None of them sends anything. `read_exchange` pages through one exchange in full,
`site_map` lists the endpoints seen with their parameters, answers and coverage,
`load_skill` returns the harness's own guide for a vulnerability class (the
tactical guides the specialist agents use, harness/prompts/agents, with the
payload library's entries).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

# executor.Executor and executor.StepContext: the executor imports this module through
# toolbox, so naming them here would close an import cycle.
Executor = Any
StepContext = Any

READ_CHARS = 6_000
_READ_FIELDS = ("request", "response_headers", "response_body")
_MAX_ENDPOINTS = 150
MAX_LOADED = 2           # guides one agent holds at a time; the oldest goes first
GUIDE_CHARS = 8_000


def _whole(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _part(doc: dict, name: str) -> str:
    if name == "request":
        headers = "\n".join(f"{k}: {v}" for k, v in (doc.get("request_headers") or {}).items())
        return f"{doc.get('method')} {doc.get('url')}\n{headers}\n\n{doc.get('request_body') or ''}"
    value = doc.get(name)
    if isinstance(value, dict):
        return "\n".join(f"{k}: {v}" for k, v in value.items())
    return str(value or "")


async def read_exchange(ex: "Executor", args: dict, ctx: "StepContext") -> dict:
    doc = ex.traffic.get(ex.traffic.resolve(str(args.get("ref") or "")))
    if doc is None:
        return {"refused": "refused: ref names no exchange of this run"}
    name = str(args.get("part") or "response_body")
    if name not in _READ_FIELDS:
        return {"refused": f"refused: part is one of {list(_READ_FIELDS)}"}
    text, start = _part(doc, name), _whole(args.get("offset"))
    piece = text[start:start + READ_CHARS]
    result = {"ref": args.get("ref"), "part": name, "status": doc.get("response_status"),
              "offset": start, "length": len(text), "text": piece}
    if start + len(piece) < len(text):
        result["next_offset"] = start + len(piece)
    return result


def body_parameters(body: str) -> list[str]:
    """The top-level parameter names of a JSON or form body."""
    text = (body or "").strip()
    if text.startswith("{"):
        try:
            return sorted(json.loads(text))
        except ValueError:
            return []
    return sorted({k for k, _ in parse_qsl(text, keep_blank_values=True)}) if "=" in text else []


async def site_map(ex: "Executor", args: dict, ctx: "StepContext") -> dict:
    rows: dict[str, dict] = {}

    def row_of(endpoint: str) -> dict:
        return rows.setdefault(endpoint, {"endpoint": endpoint, "query": set(), "body": set(),
                                          "statuses": set(), "identities": set(), "ref": ""})
    for ref in ex.traffic.refs():
        doc = ex.traffic.get(ref) or {}
        parts = urlsplit(str(doc.get("url") or ""))
        row = row_of(f"{doc.get('method')} {parts.path or '/'}")
        row["query"] |= {k for k, _ in parse_qsl(parts.query, keep_blank_values=True)}
        row["body"] |= set(body_parameters(str(doc.get("request_body") or "")))
        row["statuses"].add(doc.get("response_status"))
        row["identities"].add(doc.get("identity") or "default")
        row["ref"] = ref[:12]
    for endpoint in ex.surface:
        row_of(endpoint)
    tested: dict[str, list[str]] = {}
    for cover in ex.notebook.coverage.values():
        tested.setdefault(cover["endpoint"], []).append(f"{cover['class']}: {cover['outcome']}")
    wanted = str(args.get("contains") or "").lower()
    out = []
    for key in sorted(rows):
        if wanted and wanted not in key.lower():
            continue
        row = rows[key]
        out.append({"endpoint": key, "ref": row["ref"], "query": sorted(row["query"]),
                    "body": sorted(row["body"]),
                    "statuses": sorted(s for s in row["statuses"] if s is not None),
                    "identities": sorted(row["identities"]), "tested": tested.get(key, [])})
    return {"endpoints": out[:_MAX_ENDPOINTS], "total": len(out),
            "untested": sum(1 for r in out if not r["tested"])}


def skill_names() -> list[str]:
    from harness import prompts
    return sorted(p.stem for p in (Path(prompts.PROMPT_DIR) / "agents").glob("*.md"))


def skill_text(name: str) -> str:
    """The harness's guide for `name`, or "" when there is none."""
    from harness import payload_library, prompts
    if name not in skill_names():
        return ""
    text = [prompts.agent_prompt(name, "specialty").strip()]
    try:
        text.append(prompts.agent_prompt(name, "tactical_guide").strip())
    except prompts.PromptFileError:
        pass    # an agent without a tactical guide has its specialty text alone
    payloads = payload_library.payloads(name)
    if payloads:
        text.append("Payloads:\n" + "\n".join(f"- {p.value}  ({p.note})" for p in payloads))
    return f"== {name} ==\n" + "\n\n".join(text)


def _load(ex: "Executor", agent: str, name: str) -> bool:
    text = skill_text(name)
    if not text:
        return False
    loaded = ex.skills.setdefault(agent, {})
    loaded.pop(name, None)
    loaded[name] = text if len(text) <= GUIDE_CHARS else text[:GUIDE_CHARS] + "\n[cut]"
    for old in list(loaded)[:-MAX_LOADED]:
        del loaded[old]
    return True


def preload(ex: "Executor", agent: str, names: list[str]) -> None:
    """The guides a new sub-agent starts with (unknown names are passed over)."""
    for name in names[:MAX_LOADED]:
        _load(ex, agent, str(name).strip().lower())


async def load_skill(ex: "Executor", args: dict, ctx: "StepContext") -> dict:
    name = str(args.get("name") or "").strip().lower()
    if not _load(ex, ctx.agent, name):
        return {"refused": f"refused: no skill {name!r}", "skills": skill_names()}
    return {"skill": name, "loaded": sorted(ex.skills[ctx.agent]),
            "note": "the guide is in your instructions from the next turn on"}
