"""The `script` tool: a longer script the agent writes (`unsafe_agent.scripts`, off).

Offered only in an unsafe-mode run with shell_tools on, and only against a host of
`engagement.practice_targets`; both are asked again before every script.

A script is no new way out. It is run as one bash command, its text in full, so the command's
rules, the operator's approval, the container, the proxy, the engagement's limits and the send
budget judge it exactly as they judge `bash` (executor, shell.py).

What a script prints proves nothing. It may print requests worth repeating
(`REPLAY {"path": ...}`); each is then an ordinary http_send of the agent's, through the same
gate. The harness decides by sends of its own: a planted secret those requests showed
(planted_secrets.judge) or a coded check (`class`, tools_attack.run_check). Kept as evidence:
the script, what the proxy let through, the replays and the decision.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from harness import lead_proof, leads, planted_secrets, practice_targets
from harness.unsafe_agent import http_send, shell

MAX_SCRIPT_CHARS = 40_000       # one argument of a command holds 128 KB
_MAX_REPLAYS, _MAX_KEPT = 5, 50
_LANGUAGES = {"python": "python3 -", "sh": "bash -s"}
REPLAY = "REPLAY "
UNPROVEN = "What the script printed proves nothing; only `harness_decided` counts."
HELP = ('{"code", "language"?: python|sh, "base_ref"?: the ordinary exchange, "writes"?: true, "class"?, '
        '"location"?, "name"?}: run a longer script in the sandbox of bash. Its output proves nothing. Print up to '
        f'{_MAX_REPLAYS} lines `REPLAY {{"path": "/...", "query"?: {{}}}}` and the harness sends those requests '
        "itself; with a class it runs its own check on base_ref.")


@dataclass
class Scripts:
    """The scripts of one run, and whether its target is a practice target."""
    run_context: Any
    origin: str
    kept: list[dict[str, Any]] = field(default_factory=list)

    def refusal(self) -> str:
        return practice_targets.refusal(self.run_context, self.origin + "/")


def of(loaded: Any, ex: Any) -> Scripts | None:
    """The run's scripts while the setting and the shell tools are on, else None."""
    from harness import config_model
    if not config_model.section_of(loaded, "unsafe_agent").scripts or ex.shell is None:
        return None
    found = Scripts(ex.run_context, ex.target.origin)
    if found.refusal():
        ex.notes.append(f"scripts are on but cannot run here: {found.refusal()}")
        return None
    ex.shell.max_chars = MAX_SCRIPT_CHARS + 200
    return found


def refusal(ex: Any) -> str:
    if ex.scripts is None:
        return "refused: this run has no scripts (unsafe_agent.scripts, on a practice target, with shell_tools)"
    why = ex.scripts.refusal()
    return f"refused: {why}" if why else ""


def command_of(code: str, language: str) -> str:
    """The script as the bash command that runs it, its text readable by every rule."""
    mark = "SCRIPT_" + secrets.token_hex(8)
    return f"{_LANGUAGES[language]} <<'{mark}'\n{code}\n{mark}"


def _replays(printed: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for line in printed.splitlines():
        if line.startswith(REPLAY) and len(out) < _MAX_REPLAYS:
            try:
                wanted = json.loads(line[len(REPLAY):])
            except ValueError:
                continue
            if isinstance(wanted, dict):
                out.append({k: v for k, v in wanted.items() if k in ("method", "path", "query", "body", "headers")})
    return out


async def run(ex: Any, args: dict, ctx: Any) -> dict:
    """The toolbox entry; Executor.execute sends every `script` to `execute` first."""
    result: dict = (await execute(ex, args, ctx)).result
    return result


async def execute(ex: Any, args: dict, ctx: Any) -> Any:
    why, code, language = refusal(ex), args.get("code"), str(args.get("language") or "python")
    if not why and (not isinstance(code, str) or not code.strip() or len(code) > MAX_SCRIPT_CHARS
                    or language not in _LANGUAGES or "\x00" in code):
        why = f"refused: script takes a code of 1 to {MAX_SCRIPT_CHARS} characters and a language of {', '.join(_LANGUAGES)}"
    if why:
        return ex.refuse("script", why, ctx)
    assert ex.scripts is not None and isinstance(code, str)
    outcome = await ex.execute("bash", {"command": command_of(code, language),
                                        **({"writes": True} if args.get("writes") is True else {})}, ctx)
    if outcome.refused:
        return outcome
    result = outcome.result
    row: dict[str, Any] = {"script": len(ex.scripts.kept) + 1, "agent": ctx.agent, "language": language, "code": code,
                           "sha256": hashlib.sha256(code.encode()).hexdigest(), "exit_code": result.get("exit_code"),
                           "sends": result.get("sends"), "writes": result.get("writes"),
                           "refused_requests": result.get("refused_requests") or {},
                           "printed": str(result.get("stdout") or "")[:shell.MODEL_OUTPUT_CHARS], "replays": []}
    for wanted in _replays(row["printed"]):
        sent = (await ex.execute("http_send", wanted, ctx)).result
        row["replays"].append({"request": wanted, "ref": sent.get("ref"), "status": sent.get("status"),
                               "refused": sent.get("refused", "")})
    row["harness_decided"] = await _decide(ex, args, ctx)
    if len(ex.scripts.kept) < _MAX_KEPT:
        ex.scripts.kept.append(row)
    outcome.result = {**result, "script": row["script"], "replays": row["replays"],
                      "harness_decided": row["harness_decided"], "note": UNPROVEN}
    if language == "python" and row["exit_code"] == 127:
        outcome.result["problem"] = "no python3 in the sandbox image: the operator must build it again; use sh"
    return outcome


async def _decide(ex: Any, args: dict, ctx: Any) -> list[dict[str, Any]]:
    """What the harness's own sends say: planted secrets, then the coded check asked for."""
    decided: list[dict[str, Any]] = []
    doc = ex.traffic.get(ex.traffic.resolve(str(args.get("base_ref") or "")))
    watch = getattr(ex.run_context, "planted", None)
    if watch is not None:
        mine = {h.planted.id: h for h in watch.hits if h.capability == http_send.CAPABILITY}
        watch.hits = [h for h in watch.hits if h.capability != http_send.CAPABILITY]
        for hit in mine.values():
            decided.append(await _planted(ex, hit, doc))
            watch.settled.append(dict(decided[-1]))
    if doc is not None and args.get("class"):
        checked = (await ex.execute("run_check", {k: args[k] for k in ("base_ref", "class", "location", "name")
                                                  if k in args}, ctx)).result
        decided.append({"check": str(args["class"]), **{k: checked[k] for k in ("outcome", "refused") if k in checked}})
    return decided


async def _planted(ex: Any, hit: planted_secrets.Hit, doc: dict | None) -> dict[str, Any]:
    row: dict[str, Any] = {"id": hit.planted.id, "endpoint": f"{hit.method} {urlsplit(hit.url).path}", "proven": False}
    if doc is None:
        return {**row, "why": "no base_ref names the ordinary exchange, so there is no control"}
    ordinary = lead_proof._exchange_of(doc)
    session = ex.identities.session_ref("") or None
    result, row["why"] = await planted_secrets.judge(ex.run_context, hit, ordinary, session_ref=session, reads_only=True)
    if result is None:
        return row

    class Judged:
        name = planted_secrets.LEG

        async def validate(self, finding: Any, exchange: Any) -> Any:
            return result
    lead = leads.Lead.from_model({"vulnerability_class": hit.planted.proves, "url": hit.url, "method": hit.method,
                                  "explanation": result.summary})
    judged = await lead_proof._prove_by_validator(lead, [Judged()], ordinary, ex.run_context.run_id)
    ex.keep_lead(judged)
    return {**row, "proven": bool(judged.proven), "why": "" if judged.proven else "the proof did not hold"}
