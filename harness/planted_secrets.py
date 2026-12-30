"""Planted secrets: a random value the operator puts where only a flaw can read it
(`engagement.planted_secrets`, off).

The harness makes the value and says where it belongs; it plants nothing itself:

    python -m harness.planted_secrets new --host shop.test --kind file --where /etc/shop/flag --proves path_traversal
    python -m harness.planted_secrets list | remove <id>

A value serves one run, the first on its host. Every answer of that run is looked through for
it (`Watch.look`). Seen in an answer to an agent's request, `settle` decides by sends of its own:

- the request that showed it is sent again and shows it again;
- the ordinary request of the same endpoint, as the same user, is answered and does not;
- nor do the ordinary request and the start page without a login.

An address nobody altered (a GET without a query, of ordinary characters) is an ordinary page: an
account that reads the value there proves nothing, unless the value was filed under an
access-control class and `--not-for` names that account or its role.

Then it is proof that the endpoint reads what it must not. It proves nothing, and the result
says why, when anybody can read the value without the flaw (the ordinary page shows it, or a
plain address without a login), or when a request of this run carried the value first: then
an answer may only give it back. What a model or a script says about a value is never read.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import re
import secrets
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urljoin, urlsplit

log = logging.getLogger("harness.planted_secrets")

LEG = "planted_secret"
KINDS = ("file", "row", "variable")
_FILE_NAME = "planted-secrets.json"
_PLAIN_ADDRESS = re.compile(r"/?(?:[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*/?)*")
_MAX_HITS = 20
_ACCESS_CLASSES = frozenset({"idor", "auth", "cross_identity_write"})
# Headers that make no page another one.
_USUAL_HEADERS = frozenset({"user-agent", "accept", "accept-language", "accept-encoding", "content-type"})
_lock = threading.Lock()


@dataclass(frozen=True)
class Planted:
    id: str
    value: str = field(repr=False)
    host: str = ""
    kind: str = "file"
    where: str = ""
    proves: str = "info_disclosure"     # the class a proof is filed under
    run_id: str = ""                    # the run it serves; "" until one starts
    not_for: str = ""                   # the role or account that must not read it (access-control classes)


@dataclass
class Hit:
    planted: Planted
    capability: str
    method: str
    url: str
    headers: dict[str, str]
    body: str | None


# -- the operator's list ----------------------------------------------------------

def folder_of(settings: Any) -> Path:
    from harness.run_handoff import output_dir_for
    return output_dir_for(settings)


def _read(folder: Path) -> list[Planted]:
    try:
        rows = json.loads((folder / _FILE_NAME).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    return [Planted(**row) for row in rows]


def _write(folder: Path, rows: list[Planted]) -> None:
    from harness.security import write_private_credential_file
    folder.mkdir(parents=True, exist_ok=True)
    write_private_credential_file(folder / _FILE_NAME, json.dumps([vars(row) for row in rows], indent=1))


def new(folder: Path, *, host: str, kind: str, where: str, proves: str, not_for: str = "") -> Planted:
    from harness.categories import canonicalize
    host, where = host.strip().lower(), " ".join(where.split())
    if kind not in KINDS or not where or not host or re.search(r"[/\s@]", host):
        raise ValueError(f"needs --host, --where and --kind ({', '.join(KINDS)})")
    if not canonicalize(proves):
        raise ValueError(f"--proves names no vulnerability class: {proves!r}")
    if not_for and canonicalize(proves) not in _ACCESS_CLASSES:
        raise ValueError("--not-for belongs to an access-control class (for example idor)")
    row = Planted("ps-" + secrets.token_hex(4), "HPS" + secrets.token_hex(16), host, kind, where[:200], proves,
                  not_for=not_for.strip().lower())
    with _lock:
        _write(folder, [*_read(folder), row])
    return row


def claim(folder: Path, host: str, run_id: str) -> list[Planted]:
    """The values on `host` for this run: its own, and the ones no run has used yet."""
    with _lock:
        rows = _read(folder)
        mine = [r for r in rows if r.host == host.lower() and r.run_id in ("", run_id)]
        if any(not r.run_id for r in mine):
            rows = [Planted(**{**vars(r), "run_id": run_id}) if r in mine else r for r in rows]
            _write(folder, rows)
        return [Planted(**{**vars(r), "run_id": run_id}) for r in mine]


# -- a run -------------------------------------------------------------------------

@dataclass
class Watch:
    """What a run looks for and where it saw it."""
    planted: list[Planted]
    hits: list[Hit] = field(default_factory=list)
    carried: set[str] = field(default_factory=set)      # ids of values a request of the run held
    settled: list[dict[str, Any]] = field(default_factory=list)

    def look(self, request: Any, outcome: Any, capability: str) -> None:
        if capability == LEG:
            return
        sent = "\n".join([str(request.url), str(request.body or ""), *map(str, (request.headers or {}).values())])
        sent += "\n" + unquote(sent)
        for p in self.planted:
            if p.value in sent:
                self.carried.add(p.id)
            elif p.value in (outcome.body or "") and len(self.hits) < _MAX_HITS:
                self.hits.append(Hit(p, capability, request.method, request.url, dict(request.headers or {}),
                                     request.body))


def arm(settings: Any, run: Any, base_url: str) -> None:
    """Let `run` look for the values planted on its host. Nothing while the switch is off."""
    if settings.engagement.planted_secrets and run is not None:
        host = urlsplit(base_url).hostname or ""
        run.planted = Watch(claim(folder_of(settings), host, run.run_id))


def result_of(run: Any) -> dict[str, Any]:
    watch = getattr(run, "planted", None)
    if watch is None:
        return {}
    return {"planted_secrets": {
        "looked_for": [{"id": p.id, "kind": p.kind, "where": p.where, "proves": p.proves} for p in watch.planted],
        "settled": list(watch.settled)}}


def _accounts(run: Any, headers: dict[str, str], session_ref: str | None) -> set[str]:
    """The names and the role of the account a request was sent as."""
    from harness.security import is_identity_credential_header
    login = {k.lower(): v for k, v in headers.items() if is_identity_credential_header(k)}
    out: set[str] = set()
    for s in run.sessions.identities():
        own = {k.lower(): v for k, v in (s.headers or {}).items() if is_identity_credential_header(k)}
        if s.session_id == session_ref if session_ref is not None else login and own == login:
            out |= {str(n).lower() for n in (s.role, s.name, s.principal_id) if n}
    return out


def _read_openly(run: Any, hit: Hit, ordinary: Any, session_ref: str | None) -> str:
    """Why the request that showed the value is an ordinary one, or ""."""
    from harness.security import is_identity_credential_header
    shown_by, kept = {k.lower(): v for k, v in hit.headers.items()}, {
        k.lower(): v for k, v in (ordinary.request_headers or {}).items()}
    if (hit.method, hit.url, hit.body or "") == (ordinary.method, ordinary.url, ordinary.request_body or "") \
            and shown_by.items() <= kept.items():
        return "the ordinary page shows the value: it can be read without a flaw"
    altered = [k for k, v in shown_by.items() if kept.get(k) != v and k not in _USUAL_HEADERS
               and not is_identity_credential_header(k)]
    there = urlsplit(hit.url)
    if hit.method == "GET" and not there.query and not hit.body and not altered and _PLAIN_ADDRESS.fullmatch(there.path) \
            and hit.planted.not_for not in _accounts(run, ordinary.request_headers or {}, session_ref):
        return "an ordinary page shows it to this account"       # nobody altered the address
    return ""


async def judge(run: Any, hit: Hit, ordinary: Any, *, session_ref: str | None = None,
                reads_only: bool = False) -> tuple[Any | None, str]:
    """(the confirmed ValidationResult, "") or (None, why it proves nothing). The login of the
    ordinary request is in its headers, or `session_ref` names it. `reads_only`: a request that
    may change something is not sent again."""
    from harness.run_context import TypedRequest
    from harness.security import is_identity_credential_header
    from harness.validators.base import ValidationResult
    watch, value = run.planted, hit.planted.value
    if hit.planted.id in watch.carried:
        return None, "a request of this run carried the value, so an answer may only give it back"
    if reads_only and {hit.method, ordinary.method} - {"GET", "HEAD"}:
        return None, "the request may change something, so the harness does not send it again"
    transport = run.target_transport()

    async def send(method: str, url: str, headers: dict[str, str], body: str | None, stranger: bool = False) -> Any:
        if session_ref is None or stranger:
            return await transport.send_creds(method, url, capability=LEG, headers=headers, body=body)
        return await transport.execute(TypedRequest(method, url, headers=headers, body=body), capability=LEG,
                                       session_ref=session_ref, max_redirects=0)

    def without_login(headers: dict[str, str]) -> dict[str, str]:
        return {k: v for k, v in headers.items() if not is_identity_credential_header(k)}

    plain, there = dict(ordinary.request_headers or {}), urlsplit(hit.url)
    body = ordinary.request_body or None
    openly = _read_openly(run, hit, ordinary, session_ref)
    if openly:
        return None, openly
    control = await send(ordinary.method, ordinary.url, plain, body)
    if not control.ok or control.status is None or control.status >= 400:
        return None, f"the ordinary page was not answered ({control.status or control.outcome}), so there is no control"
    if value in (control.body or ""):
        return None, "the ordinary page shows the value: it can be read without a flaw"
    stranger = [(ordinary.method, ordinary.url, body), ("GET", urljoin(ordinary.url, "/"), None)]
    if hit.method == "GET" and there.path != urlsplit(ordinary.url).path and not there.query \
            and _PLAIN_ADDRESS.fullmatch(there.path):
        stranger.append(("GET", hit.url, None))         # an ordinary address: is it simply public?
    seen_by = []
    for method, url, sent_body in stranger:
        answer = await send(method, url, without_login(plain), sent_body, True)
        if not answer.ok:
            return None, f"a control was not answered ({answer.outcome}), so nothing is proven"
        if value in (answer.body or ""):
            return None, "anybody can read the value without a login: it proves no flaw"
        seen_by.append(answer.artifact_id)
    # The transport keeps the login with the session, not in the request it showed us.
    login = {k: v for k, v in plain.items() if is_identity_credential_header(k)}
    again = await send(hit.method, hit.url, {**login, **hit.headers}, hit.body)
    if not again.ok or value not in (again.body or ""):
        return None, "the request did not show the value a second time"
    p = hit.planted
    return ValidationResult(
        LEG, "confirmed", p.proves, confidence=0.97,
        summary=f"The answer holds the value planted in the {p.kind} {p.where} ({p.id}).",
        evidence=(f"{hit.method} {hit.url} answered with planted secret {p.id} twice; the ordinary request of the "
                  "endpoint and the pages without a login did not."),
        control_outcome="control_held", baseline_artifact_id=control.artifact_id,
        attack_artifact_id=again.artifact_id, control_artifact_ids=tuple(a for a in seen_by if a)), ""


async def settle(orch: Any, run: Any, ordinary: Any, *, capability: str = "iterative_agent") -> list[Any]:
    """Decide the values `capability`'s requests showed; the proven findings, stored."""
    from harness import confirmation_gate, evidence, store
    from harness.models import Finding
    from harness.validators.base import observed_result_of, proof_artifact_kwargs
    watch = getattr(run, "planted", None)
    if watch is None:
        return []
    mine, proven = [h for h in watch.hits if h.capability == capability], []
    watch.hits = [h for h in watch.hits if h.capability != capability]
    for hit in {h.planted.id: h for h in reversed(mine)}.values():
        row = {"id": hit.planted.id, "endpoint": f"{hit.method} {urlsplit(hit.url).path}", "proven": False, "why": ""}
        watch.settled.append(row)
        result, row["why"] = await judge(run, hit, ordinary)
        if result is None:
            continue
        case = evidence.TestCaseRef.make(
            run_id=run.run_id, check_id=LEG, principal_id="",
            request_template_id=evidence._short(hit.method, hit.url, hit.body or ""))
        ok, proof, why = await orch._persist_confirmation_proof(
            case=case, validator_name=LEG, status=result.status, confirmed=result.confirmed,
            observed_result=observed_result_of(result), proof_artifacts=proof_artifact_kwargs(result, hit.url),
            finding_ref=case.case_id, ledger_summary=result.summary, ledger_data={"planted": hit.planted.id},
            run_id=run.run_id)
        if not ok or not proof:
            row["why"] = f"the proof could not be stored ({why})"
            continue
        finding = Finding(vulnerability_class=hit.planted.proves, confidence=result.confidence, severity="high",
                          summary=result.summary, evidence=result.evidence, basis="derived",
                          suggested_test=f"Repeat {hit.method} {hit.url}", review_verdict="validator-confirmed")
        confirmation_gate.confirm_finding(finding, {"proof_id": proof["proof_id"], "case_id": case.case_id}, leg=LEG)
        await asyncio.to_thread(store.persist_findings, ordinary, LEG, [finding], run_id=run.run_id)
        row["proven"] = True
        proven.append(finding)
    return proven


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.planted_secrets",
                                     description="Make, list or remove the values you plant on your target.")
    parser.add_argument("--dir", default="", help="the folder, when runs.output_dir is not used")
    commands = parser.add_subparsers(dest="action", required=True)
    make = commands.add_parser("new")
    for name in ("--host", "--kind", "--where"):
        make.add_argument(name, required=True)
    make.add_argument("--proves", default="info_disclosure", help="the vulnerability class a proof is filed under")
    make.add_argument("--not-for", default="", help="the role or account of the run that must not read it")
    commands.add_parser("list")
    commands.add_parser("remove").add_argument("id")
    args = parser.parse_args(argv)
    if args.dir:
        folder = Path(args.dir)
    else:
        from harness.config_model import load_config
        folder = folder_of(load_config().typed)
    if args.action == "new":
        try:
            row = new(folder, host=args.host, kind=args.kind, where=args.where, proves=args.proves,
                      not_for=args.not_for)
        except ValueError as e:
            print(f"refused: {e}")
            return 2
        print(f"{row.id}: put this value into the {row.kind} {row.where} on {row.host}, and nowhere else:\n{row.value}")
    elif args.action == "list":
        for row in _read(folder):
            print(f"{row.id}  {row.host}  {row.kind} {row.where}  {'used by run ' + row.run_id if row.run_id else 'unused'}")
    else:
        with _lock:
            rows = _read(folder)
            _write(folder, [r for r in rows if r.id != args.id])
        print("removed" if any(r.id == args.id for r in rows) else "no such value")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
