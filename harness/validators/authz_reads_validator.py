"""Read-only authorization checks judged by WHO OWNS what comes back (authz-reads-20261201).

Three GET-only checks on a captured read made by a run identity A, each judged by the
account that the returned records belong to, never by a 2xx alone. (The fourth shape
of the batch, duplicated and retyped ids, runs inside idor_read and cross_identity:
authz_id_variants.py.)

Inputs. A is the run identity whose credentials made the capture. B is another
run identity whose own account id comes from an operator declaration
(`validators.authz_reads.account_ids`, by identity name or principal id) or from
self_ownership observing B's own self-scoped read (/me, /whoami, /userinfo ...),
never from a model. When neither knows B's id (owner answer 15, 2026-12-02) the leg
sends ONE GET as B to B's own self-scoped read (the capture when it is one, else B's
session probe, else a captured self-read of the origin), through the run transport,
and binds B's account from that answer by self_ownership's rule; once per identity
per run. The owner-filter check learns A's own id the same way when it is unknown
(2026-12-24, 5); an answer that names B's account is refused. Without a B, or when that read cannot be found, is refused or names no
account (or A's), the header and owner-filter checks are unavailable, never negative.

1. Header identity trust (CWE-290; A's own self-scoped read). A gateway that sets
   X-User-Id and friends, behind a back end that believes the header over the token.
   For each header of IDENTITY_HEADERS: A's read with the header set to B's id, and
   the same header with no credential at all. Confirmed `header_identity_trust` when
   the answer binds to B's account (the id/email self_ownership recorded for B, by its
   own rule) and not A's, behind two held controls in the same mode: the header set to
   A's id answers as A; a made-up id of the same shape answers as A or is refused
   (when it answers as some OTHER account, the finding says any id is accepted). The
   no-credential form is the stronger impact (authentication bypass by header) and
   needs an anonymous read without the header to be a healthy denial.
2. Hidden owner filters (CWE-639; A's collection read: a JSON array of records, or an
   object holding one). One owner parameter of OWNER_PARAMS the URL does not carry,
   set to B's id. Confirmed `idor` when records come back that A's unmodified read
   does not list AND that belong to B: the ownership ledger (declared, else
   self-observed) authorises B and not A for `<collection>/<id>`, or B's own read of
   the collection lists them while A's does not. Held controls: the parameter set to
   A's id adds nothing; a made-up id adds nothing; the filtered URL without
   credentials is a healthy denial (else the records are public: not confirmed).
3. Expansion parameters (A's own reads). `expand`/`include`/`fields`/`embed`/
   `populate` = `*`, and `expand=<relation>` for at most 3 relation keys the response
   carries (owner, user, customer, account, author). Confirmed `idor` when the expanded
   answer holds a record of another run identity's account (its id or email matches
   that identity's account keys, and not A's) that the unexpanded answer does not;
   confirmed as excessive data exposure (`info_disclosure`, CWE-200, the class the
   existing exposure oracle proves) when it holds an unmasked credential field the
   exposure detector (api_security_validator.exposure_fields) recognises that the
   unexpanded answer does not.

Never another account's record contents in a finding: record ids, counts, field
paths and identity names only. Gated: registered only with
`validators.authz_reads.enabled` (off by default), active (`validators.active_enabled`),
scope-gated, GET only, every send through the run's transport and counted against
`max_sends_per_endpoint` per endpoint per run. Probe sends with an added header or
parameter use a one-check ephemeral session, so self_ownership never binds a run
identity to what a probe returned.
"""
from __future__ import annotations

import json
import secrets
import uuid
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from harness import guardrails, scope_lock
from harness.models import Finding, HttpExchange
from . import effects as fx
from .authz_id_variants import account_ids, endpoint_budget, settings as _settings
from .base import ValidationResult, Validator
from .readiness import Refusal

NAME = "authz_reads"
HEADER_CLASS = "header_identity_trust"
HEADER_CWE = "CWE-290"
IDENTITY_HEADERS = ("X-User-Id", "X-Forwarded-User", "X-Remote-User", "X-Auth-User",
                    "X-Tenant-ID", "X-Organization")
OWNER_PARAMS = ("userId", "ownerId", "accountId", "as_user", "customer_id", "tenant")
EXPANSION_PARAMS = ("expand", "include", "fields", "embed", "populate")
RELATIONS = ("owner", "user", "customer", "account", "author")
MAX_RELATIONS = 3
EXPOSURE_CLASSES = ("excessive data exposure", "info_disclosure")
# Owner answer 16 (2026-12-02): the classes the coverage drive hands this leg for the
# AV-ATHZ-FILTER-01 and AV-ATHZ-EXPAND-01 rows (their leg_class); each runs one check.
ROW_CHECKS = {"authz_reads_owner_filters": "owner_filters", "authz_reads_expansion": "expansion"}
_HEADER_TOKENS = frozenset({
    HEADER_CLASS, "header identity trust", "identity header trust", "header_identity",
    "header-based identity", "header based identity", "gateway header trust",
    "trusted identity header", "x-user-id trust", "identity from request header",
})
_DROP = frozenset({"host", "content-length", "transfer-encoding", "connection"})
_REFUSED = (401, 403, 404)


def _json(text):
    try:
        return json.loads(text) if isinstance(text, str) and text.strip() else None
    except (TypeError, ValueError):
        return None


def candidate_shape(exchange: HttpExchange) -> str:
    """"" when the capture is a read this leg can test, else why not."""
    from harness.path_keys import is_self_read
    if (exchange.method or "GET").upper() != "GET":
        return "the read-only authorization checks run on a captured GET only"
    if is_self_read(exchange.url):
        return ""
    if exchange.response_body and not isinstance(_json(exchange.response_body), (dict, list)):
        return "the captured response is not JSON"
    return ""


def _with_params(url: str, extra: list[tuple[str, str]]) -> str:
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    return urlunsplit(parts._replace(query=urlencode(pairs + list(extra))))


def _made_up(value: str) -> str:
    """A made-up id of the same shape as `value`."""
    if value.isdigit():
        return str(10 ** max(len(value), 6) + secrets.randbelow(10 ** 5) + 987)
    if len(value) == 36 and value.count("-") == 4:
        return str(uuid.uuid4())
    return "agbzz" + secrets.token_hex(4)


def _nested(doc, depth=0):
    """Every mapping in a JSON document, with the key that holds it ("" at the top)."""
    if depth > 6:
        return
    if isinstance(doc, dict):
        yield "", doc
        for k, v in doc.items():
            for parent, d in _nested(v, depth + 1):
                yield (parent or str(k)), d
    elif isinstance(doc, list):
        for v in doc[:50]:
            yield from _nested(v, depth + 1)


def _canon(d) -> str:
    return json.dumps(d, sort_keys=True, separators=(",", ":"), default=str)


def _record_keys(parent: str, record: dict) -> set:
    """Account keys a nested record names: its email (hashed as self_ownership keeps
    it), its owner fields (userId, ownerId, ...), and its own id when it sits under a
    relation key (an `owner` / `user` object is an account)."""
    from harness.self_ownership import _email_key
    from .idor_read_validator import _OWNER_FIELD
    keys = set()
    for k, v in record.items():
        if isinstance(v, (dict, list)) or isinstance(v, bool) or v in (None, ""):
            continue
        if "mail" in str(k).lower():
            key = _email_key(v)
            if key:
                keys.add(key)
        elif _OWNER_FIELD.match(str(k)):
            keys.add(f"id:{v}")
    rid = record.get("id")
    if parent.lower() in RELATIONS and isinstance(rid, (int, str)) and not isinstance(rid, bool) \
            and str(rid).strip():
        keys.add(f"id:{rid}")
    return keys


def _exposed(body) -> set:
    from .api_security_exposure import exposure_fields
    import re
    return {re.sub(r"\[\d+\]", "[]", p) for p in exposure_fields(body or "")}


class AuthzReadsValidator(Validator):
    name = NAME
    mechanism_class = HEADER_CLASS
    finding_classes = set(_HEADER_TOKENS) | {"authz_reads"} | set(ROW_CHECKS)
    active = True
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS})

    takes_ownership = True

    @classmethod
    def readiness(cls, q):
        why = candidate_shape(q.exchange)
        if why:
            return Refusal("unsupported", "unsupported_boundary", why)
        q.mechanism = "authz_reads." + {"AV-ATHZ-FILTER-01": "owner_filters",
                                        "AV-ATHZ-EXPAND-01": "expansion"}.get(q.check_id, "header_identity")
        return None

    def __init__(self, *, allowed_hosts=None, timeout: float = 10.0, config: dict | None = None,
                 ownership=None, run_context=None):
        self.allowed_hosts = list(allowed_hosts or [])
        self.timeout = timeout
        self.settings = dict(config or _settings({}))
        self.ownership = ownership
        self.run_context = run_context
        self._case = ""
        # (run, origin, templated path, checks) already attempted; shared by the
        # registry's per-dispatch copies, so each endpoint is tested once per run.
        self._attempted: set = set()

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        from harness import access_control_gate
        if candidate_shape(exchange):
            return False
        return (Validator.applies(self, finding, exchange)
                or access_control_gate._is_access_control_class(finding.vulnerability_class))

    def claims_class(self, finding: Finding, exchange: Any = None) -> bool:
        # Its idor and exposure proofs bind through mechanism_classes or are filed apart.
        return Validator.applies(self, finding, exchange)

    def _checks_for(self, finding: Finding) -> tuple[str, ...]:
        cfg = self.settings
        row = ROW_CHECKS.get((finding.vulnerability_class or "").strip().lower())
        if row is not None:
            wanted: tuple[str, ...] = (row,)
        elif self.claims_class(finding) and finding.vulnerability_class.lower() != NAME:
            wanted = ("header_identity",)
        else:
            wanted = ("header_identity", "owner_filters", "expansion")
        return tuple(c for c in wanted if cfg.get(c, True) is True)

    # -- results -----------------------------------------------------------------
    def _result(self, status, summary, *, cls=HEADER_CLASS, evidence="", raw=None,
                confidence=0.0, limitation="", control="", proves=()):
        return ValidationResult(
            self.name, status, cls, confidence=confidence, 
            summary=summary, evidence=evidence, raw_output=json.dumps(raw or {}, sort_keys=True),
            limitation=limitation, control_outcome=control,
            mechanism_classes=tuple(proves) if status == "confirmed" else ())

    def _skip(self, why, guardrail=None):
        result = self._result("skipped", why + "; nothing was sent", limitation=why)
        result.guardrail = guardrail.to_dict() if guardrail else None
        return result

    # -- sends -------------------------------------------------------------------
    async def _send(self, url: str, creds: dict, extra: dict | None = None, *, bound=False):
        """One GET through the run's transport. `creds` are identity credential
        headers; with `bound` they resolve to their run session (an observation
        self_ownership may record), else to a one-check ephemeral session."""
        from harness.run_context import is_identity_credential_header
        run = self.run_context
        if not self._budget.take(1):
            self._spent = True
            return None
        merged = {**self._base_headers, **dict(creds or {}), **dict(extra or {})}
        cred = {k: v for k, v in merged.items() if is_identity_credential_header(k)}
        plain = {k: v for k, v in merged.items() if not is_identity_credential_header(k)}
        ref = None
        if cred:
            if bound:
                ref, _ = run.sessions.bind_headers(cred)
            if ref is None:
                key = frozenset(cred.items())
                ref = self._ephemeral.get(key)
                if ref is None:
                    ref = f"authz-reads-ephemeral-{uuid.uuid4().hex[:8]}"
                    run.sessions.register(ref, ref, headers=cred, allowed_origins=[url],
                                          ephemeral=True)
                    self._ephemeral[key] = ref
        self.sends += 1
        out = await run.target_transport().send(
            "GET", url, capability=self.name, session_ref=ref, headers=plain,
            case_ref=self._case, max_redirects=0)
        if not out.executed and getattr(self, "_held", None) is None:
            self._held = guardrails.from_outcome(out)   # a send a guardrail refused
        return out if out.executed else None

    @staticmethod
    def _ok(out) -> bool:
        return out is not None and out.status is not None and 200 <= out.status < 300

    # -- dispatch ----------------------------------------------------------------
    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        run = self.run_context
        if run is None:
            return self._skip("the read-only authorization checks need a run context")
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            why = f"host {urlsplit(exchange.url).hostname!r} out of scope"
            return self._skip(why, guardrails.make("scope", reason=why))
        why = candidate_shape(exchange)
        if why:
            return self._skip(why)
        if self.settings.get("enabled") is not True:
            return self._skip("validators.authz_reads.enabled is off", guardrails.make(
                "check_disabled", check=NAME, reason="validators.authz_reads.enabled is off"))
        if not run.gate.config.active_enabled:
            return self._skip("the read-only authorization checks need validators.active_enabled",
                              guardrails.make("active_disabled", reason="active validation is off"))
        checks = self._checks_for(finding)
        if not checks:
            return self._skip("every authz_reads check is switched off", guardrails.make(
                "check_disabled", check=NAME, setting="validators.authz_reads.header_identity",
                reason="every authz_reads check (header_identity, owner_filters, expansion) is off"))
        from harness.engagement import template_object_ids
        from harness.run_context import is_identity_credential_header
        parts = urlsplit(exchange.url)
        key = (getattr(run, "run_id", ""), parts.netloc, template_object_ids(parts.path or "/"),
               checks)
        if key in self._attempted:
            return self._skip("this endpoint was already tested in this run")
        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in _DROP}
        a_creds = {k: v for k, v in headers.items() if is_identity_credential_header(k)}
        if not a_creds:
            return self._skip("the capture carries no credential, so there is no principal A "
                              "whose reads could be tested")
        self._attempted.add(key)
        self._base_headers = {k: v for k, v in headers.items()
                              if not is_identity_credential_header(k)}
        self._budget = endpoint_budget(run, exchange.url, self.settings["max_sends_per_endpoint"])
        self._spent, self.sends, self._held = False, 0, None
        self._ephemeral: dict = {}
        self._case = f"{self.name}:{secrets.token_hex(4)}"
        try:
            return await self._run(exchange, checks, a_creds)
        finally:
            for ref in self._ephemeral.values():
                try:
                    await run.sessions.unregister(ref)
                except Exception:  # boundary: an ephemeral session already gone needs no cleanup
                    pass

    def _identities(self, a_creds):
        """(A's session or None, [(B session, [B account ids]) ...])."""
        run = self.run_context
        ref, _ = run.sessions.bind_headers(a_creds)
        a = run.sessions.get(ref)
        a_pid = a.principal_id if a is not None else ""
        others = []
        for s in run.sessions.identities():
            if s.principal_id in (a_pid, "anonymous") or not s.headers:
                continue
            others.append((s, account_ids(run, s.principal_id, s.name, self.settings)))
        return a, others

    def _keys_of(self, session, ids) -> set:
        so = getattr(self.run_context, "self_ownership", None)
        keys = {f"id:{i}" for i in ids}
        if session is not None:
            learned = (getattr(self.run_context, "_authz_reads_learned", None) or {}).get(
                session.principal_id)
            keys |= set(learned[1]) if learned else set()
        if so is not None and session is not None:
            keys |= set(so.account_keys(session.principal_id))
        return keys

    async def _run(self, exchange, checks, a_creds) -> ValidationResult:
        from harness.path_keys import is_self_read
        a, others = self._identities(a_creds)
        b = next(((s, ids) for s, ids in others if ids), None)
        lines: dict[str, str] = {}
        need_b = [c for c in checks if c in ("header_identity", "owner_filters")]
        learn_note = ""
        if b is None and others and need_b:
            b, learn_note = await self._learn_b(exchange, a, others)
        if b is None:
            why = ("the run has no second identity" if not others else
                   "no account id is known for the second identity (an operator declaration "
                   "in validators.authz_reads.account_ids, or self_ownership observing its own "
                   "self-scoped read)" + (f"; {learn_note}" if learn_note else ""))
            for c in need_b:
                lines[c] = f"unavailable: {why}"
            checks = tuple(c for c in checks if c not in need_b)
        self_read = is_self_read(exchange.url)
        if not self_read and "header_identity" in checks:
            lines["header_identity"] = "not applicable: the capture is not a self-scoped read"
            checks = tuple(c for c in checks if c != "header_identity")
        if not checks:
            return self._finish(exchange, lines, None)
        baseline = await self._send(exchange.url, a_creds, bound=True)
        if not self._ok(baseline) or not isinstance(_json(baseline.body), (dict, list)):
            for c in checks:
                lines[c] = "unavailable: A's own read did not answer a 2xx JSON body"
            return self._finish(exchange, lines, None)
        found = None
        for check in checks:
            if check == "header_identity":
                found, lines[check] = await self._header(exchange, a_creds, a, b, baseline)
            elif check == "owner_filters":
                found, lines[check] = await self._owner_filters(exchange, a_creds, a, b, baseline)
            elif check == "expansion":
                found, lines[check] = await self._expansion(exchange, a_creds, a, others,
                                                            baseline, self_read)
            if found is not None:
                break
        return self._finish(exchange, lines, found, baseline)

    # -- learning B's own account (owner answer 15) ---------------------------------
    def _self_read_url(self, exchange, session) -> str:
        """B's own self-scoped read on the capture's origin: the capture when it is
        one, else B's session probe, else a captured self-read; "" when none is known."""
        from harness.run_context import ScopePolicy
        from harness.path_keys import is_self_read
        origin = ScopePolicy.origin_of(exchange.url)
        if is_self_read(exchange.url):
            return exchange.url
        probe = getattr(session, "_probe", None)
        if (probe is not None and probe.method == "GET" and is_self_read(probe.url)
                and ScopePolicy.origin_of(probe.url) == origin):
            return probe.url
        context = getattr(self.run_context, "experiment_context", None)
        for item in list((context.get("captured") if isinstance(context, dict) else None) or ())[:500]:
            get = item.get if isinstance(item, dict) else (lambda k, _i=item: getattr(_i, k, None))
            url = str(get("url") or "")
            if (str(get("method") or "GET").upper() == "GET" and is_self_read(url)
                    and ScopePolicy.origin_of(url) == origin):
                return url
        return ""

    async def _learn_b(self, exchange, a, others):
        """((B session, [B's account ids]), "") from ONE GET as B to B's own self-read,
        or (None, why not). Remembered per identity for the run, sent at most once."""
        from harness.run_context import is_identity_credential_header
        from harness.path_keys import is_self_read
        from harness.self_ownership import response_account_keys
        run, table = self.run_context, self._learned()
        a_keys = set()
        if a is not None:
            a_keys = self._keys_of(a, account_ids(run, a.principal_id, a.name, self.settings))
        if is_self_read(exchange.url):
            a_keys |= set(response_account_keys(exchange.response_body or ""))
        notes = []
        for session, _ids in others:
            name = session.name or session.principal_id
            if session.principal_id in table:
                hit = table[session.principal_id]
                if hit and hit[0]:
                    return (session, list(hit[0])), ""
                notes.append(f"{name}'s own self-scoped read already failed in this run")
                continue
            url = self._self_read_url(exchange, session)
            creds = {k: v for k, v in session.headers.items() if is_identity_credential_header(k)}
            if not url or not creds:
                notes.append(f"no self-scoped read of {name} is known to send")
                continue
            ids, why = await self._read_own_account(table, session, name, url, creds, a_keys, "A's")
            return ((session, ids), "") if ids else (None, why)
        return None, "; ".join(notes)

    async def _read_own_account(self, table, session, name, url, creds, other_keys, other):
        """([account id], "") from one GET as `session` to its own self-read, remembered in
        `table`, else ([], why not). An answer naming the `other` identity's account is refused."""
        from harness.self_ownership import _find, response_account_keys
        out = await self._send(url, creds, bound=True)
        table[session.principal_id] = None
        where = f"GET {urlsplit(url).path}"
        if out is None:
            return [], f"{name}'s own {where} was not sent"
        if not self._ok(out):
            return [], f"{name}'s own {where} was refused (HTTP {out.status})"
        keys = set(response_account_keys(out.body))
        uid = _find(_json(out.body), ("id",))
        if not keys or not uid:
            return [], f"{name}'s own {where} names no account id"
        if keys & other_keys:
            return [], f"{name}'s own {where} answered with {other} account"
        table[session.principal_id] = ([str(uid)], frozenset(keys))
        return [str(uid)], ""

    def _learned(self) -> dict:
        """The run's identity -> learned account table (one read per identity and run)."""
        run = self.run_context
        table = getattr(run, "_authz_reads_learned", None)
        if table is None:
            table = {}
            try:
                run._authz_reads_learned = table
            except Exception:  # boundary: a run view that keeps no attribute learns nothing across calls
                pass
        return table

    async def _learn_a(self, exchange, a, a_creds, b):
        """(A's account ids, ""), declared, observed, or learned as B's are (owner answer
        2026-12-24, 5); ([], why) when none is known."""
        known = account_ids(self.run_context, a.principal_id if a else "", a.name if a else "",
                            self.settings)
        if known:
            return known, ""
        if a is None:
            return [], "the capture's credential belongs to no run identity"
        table, name = self._learned(), a.name or a.principal_id
        if a.principal_id in table:
            hit = table[a.principal_id]
            return ((list(hit[0]), "") if hit and hit[0] else
                    ([], f"{name}'s own self-scoped read already failed in this run"))
        url = self._self_read_url(exchange, a)
        if not url:
            return [], f"no self-scoped read of {name} is known to send"
        return await self._read_own_account(table, a, name, url, a_creds,
                                            self._keys_of(b[0], b[1]), "B's")

    def _finish(self, exchange, lines, found, baseline=None) -> ValidationResult:
        result = self._finish_result(exchange, lines, found, baseline)
        if found is None and getattr(self, "_held", None):
            result.guardrail = self._held     # G2b: a guardrail refused some of the sends
        return result

    def _finish_result(self, exchange, lines, found, baseline=None) -> ValidationResult:
        where = f"GET {urlsplit(exchange.url).path}"
        raw = {"endpoint": where, "checks": lines, "sends": self.sends,
               "max_sends_per_endpoint": self.settings["max_sends_per_endpoint"]}
        if found is not None:
            status, cls, proves, summary, evidence, attack, controls, extra = found
            raw.update(extra)
            result = self._result(status, summary, cls=cls, evidence=evidence, raw=raw,
                                  confidence=0.9, proves=proves).with_artifacts(
                baseline=baseline, attack=attack, controls=controls)
            if extra.get("credential_fields"):   # q42: a sensitive field class exposed
                result.impact_facts = {"field_classes": ["credential"]}
            return result
        text = "; ".join(f"{c}: {v}" for c, v in lines.items()) or "no check ran"
        held = [v for v in lines.values() if v.startswith("held")]
        decided = [v for v in lines.values() if not v.startswith("not applicable")]
        if held and len(held) == len(decided):
            return self._result("not_confirmed", f"Authorization held at {where}: {text}.",
                                raw=raw, control="control_held")
        if held:
            return self._result("not_confirmed", f"No read-authorization crossing at {where}: "
                                f"{text}. Not every check decided.", raw=raw,
                                control="partial_coverage", limitation=text)
        return self._result("inconclusive", f"Read-authorization checks not decided at {where}: "
                            f"{text}. Not a negative.", raw=raw, limitation=text,
                            control="not_run")

    # -- 1. header identity --------------------------------------------------------
    def _bind(self, out, a_keys, b_keys) -> str:
        from harness.self_ownership import response_account_keys
        if out is None:
            return "unsent"
        if out.status is None or not 200 <= out.status < 300:
            return "refused" if out.status in _REFUSED else f"HTTP {out.status}"
        keys = set(response_account_keys(out.body))
        if keys & b_keys and not keys & a_keys:
            return "B"
        if keys & a_keys and not keys & b_keys:
            return "A"
        return "other" if keys else "no account"

    async def _header(self, exchange, a_creds, a, b, baseline):
        from harness.self_ownership import _find, response_account_keys
        from .idor_read_validator import _denial
        b_session, b_ids = b
        a_keys = set(response_account_keys(baseline.body))
        a_id = _find(_json(baseline.body), ("id",))
        b_keys = self._keys_of(b_session, b_ids)
        if not a_keys or not a_id:
            return None, "unavailable: A's own self-scoped read names no account id"
        if a_keys & b_keys:
            return None, "unavailable: A and the second identity share an account key"
        b_name = b_session.name or b_session.principal_id
        tried = []
        for header in IDENTITY_HEADERS:
            tok = self._bind(await self._send(exchange.url, a_creds, {header: b_ids[0]}), a_keys, b_keys)
            anon_out = await self._send(exchange.url, {}, {header: b_ids[0]})
            anon = self._bind(anon_out, a_keys, b_keys)
            if self._spent:
                return None, f"incomplete: max_sends_per_endpoint spent after {', '.join(tried) or 'the baseline'}"
            tried.append(header)
            if "B" not in (tok, anon):
                continue
            mode = a_creds if tok == "B" else {}
            ctl_a = self._bind(await self._send(exchange.url, mode, {header: a_id}), a_keys, b_keys)
            fake = self._bind(await self._send(exchange.url, mode, {header: _made_up(str(b_ids[0]))}),
                              a_keys, b_keys)
            bypass, denied = anon == "B", ""
            if bypass:
                plain_anon = await self._send(exchange.url, {})
                denied = _denial(plain_anon.status, plain_anon.body or "",
                                 (plain_anon.headers or {}).get("location", "")) if plain_anon else ""
            if self._spent:
                return None, f"incomplete: max_sends_per_endpoint spent on the {header} controls"
            if ctl_a != "A":
                return None, (f"inconclusive: {header} set to A's own id answered {ctl_a}, not as A "
                              f"(the held control failed)")
            if fake == "B":
                return None, f"inconclusive: {header} set to a made-up id also answered as B"
            if tok != "B" and not denied:
                return None, (f"inconclusive: {header} with no credential answered as B, but an "
                              f"anonymous read without it was not a healthy denial")
            where = f"GET {urlsplit(exchange.url).path}"
            any_id = fake == "other"
            if tok == "B" and not (bypass and denied):
                summary = (f"Header identity trust confirmed ({HEADER_CWE}): the {header} request "
                           f"header set to another run identity's account id made {where} answer "
                           f"as that account ({b_name}) despite this session's own credentials")
            else:
                summary = (f"Header identity trust confirmed ({HEADER_CWE}), authentication bypass "
                           f"by header: with no credential at all, the {header} request header set "
                           f"to another run identity's account id made {where} answer as that "
                           f"account ({b_name})")
            if any_id:
                summary += "; a made-up id of the same shape also answered as some other account"
            evidence = (
                f"Baseline {where} as A answered A's own account. With {header} = B's account id: "
                f"with A's credentials it answered {tok}, with no credential {anon}. Held "
                f"controls in the same mode: {header} = A's own id answered {ctl_a}; a made-up id "
                f"of the same shape answered {fake}."
                + (f" An anonymous read without the header was refused ({denied})." if denied else "")
                + f" Account values are redacted. {HEADER_CWE}.")
            return ("confirmed", HEADER_CLASS, (HEADER_CLASS,), summary, evidence, None, (),
                    {"header": header, "with_credentials": tok, "no_credential": anon,
                     "control_own_id": ctl_a, "control_made_up_id": fake,
                     "authentication_bypass": bool(bypass and denied)}), \
                f"confirmed via {header}"
        return None, (f"held: none of {', '.join(tried)} set to B's id answered as B "
                      f"(with or without A's credentials)")

    # -- 2. hidden owner filters ---------------------------------------------------
    def _ledger(self):
        ledger = self.ownership or getattr(self.run_context, "ownership", None)
        so = getattr(self.run_context, "self_ownership", None)
        if ledger is None and so is not None:
            from harness.principals import OwnershipLedger
            ledger = OwnershipLedger()
            ledger.self_observed = so
        return ledger

    def _owned_by_b(self, base: str, raw_id: str, a, b_session) -> bool:
        from harness import principals
        ledger = self._ledger()
        if ledger is None or not raw_id or a is None:
            return False
        ref = principals.object_reference(f"{base}/{raw_id}",
                                          run_id=getattr(self.run_context, "run_id", "") or "")

        def who(s):
            return s.principal or principals.Principal(id=s.principal_id, role=s.role or "user",
                                                       provisional=True)
        decide = ledger.authorization_source if hasattr(ledger, "authorization_source") else None
        if decide is None:
            return False
        db = decide(who(b_session), ref, "GET")[0]
        da = decide(who(a), ref, "GET")[0]
        return (db == principals.AuthzDecision.AUTHORIZED
                and da == principals.AuthzDecision.UNAUTHORIZED)

    async def _owner_filters(self, exchange, a_creds, a, b, baseline):
        from harness.run_context import is_identity_credential_header
        from . import query_injection_grammar as g
        from .idor_read_validator import _denial
        b_session, b_ids = b
        recs = g.records(baseline.body)
        if recs is None:
            return None, "not applicable: A's read is not a JSON collection of records"
        a_ids, why = await self._learn_a(exchange, a, a_creds, b)
        if not a_ids:
            return None, ("unavailable: A's own account id is not known (needed for the "
                          f"own-id control): {why}")
        base_ids = {g.identity(r) for r in recs}
        parts = urlsplit(exchange.url)
        base = urlunsplit((parts.scheme, parts.netloc, (parts.path or "/").rstrip("/"), "", ""))
        present = {k.lower() for k, _ in parse_qsl(parts.query, keep_blank_values=True)}
        b_creds = {k: v for k, v in b_session.headers.items() if is_identity_credential_header(k)}
        b_list = None
        notes = []
        for param in OWNER_PARAMS:
            if param.lower() in present:
                continue
            url = _with_params(exchange.url, [(param, b_ids[0])])
            out = await self._send(url, a_creds)
            if self._spent:
                return None, "incomplete: max_sends_per_endpoint spent"
            got = g.records(out.body) if self._ok(out) else None
            if got is None:
                notes.append(f"{param}: refused or not a collection")
                continue
            added = [r for r in got if g.identity(r) not in base_ids]
            if not added:
                notes.append(f"{param}: added nothing")
                continue
            owned = [r for r in added if self._owned_by_b(base, g.id_value(r), a, b_session)]
            how = "ownership ledger"
            if not owned:
                if b_list is None:
                    b_out = await self._send(exchange.url, b_creds, bound=True)
                    b_list = {g.identity(r) for r in (g.records(b_out.body) or [])} \
                        if self._ok(b_out) else set()
                owned = [r for r in added if g.identity(r) in b_list]
                how = f"{b_session.name or b_session.principal_id}'s own read of the collection"
            if not owned:
                notes.append(f"{param}: added {len(added)} record(s) not shown to belong to B")
                continue
            ids = sorted(g.identity(r) for r in owned)
            ctl_a = await self._send(_with_params(exchange.url, [(param, a_ids[0])]), a_creds)
            fake = await self._send(_with_params(exchange.url, [(param, _made_up(str(b_ids[0])))]),
                                    a_creds)
            anon = await self._send(url, {})
            if self._spent:
                return None, f"incomplete: max_sends_per_endpoint spent on the {param} controls"
            if None in (ctl_a, fake, anon):
                return None, f"inconclusive: a {param} control read was not sent"

            def adds(o):
                r = g.records(o.body) if self._ok(o) else None
                return [x for x in (r or []) if g.identity(x) not in base_ids]
            if adds(ctl_a) or adds(fake):
                return None, (f"inconclusive: {param} set to A's own id or a made-up id also "
                              f"added records (the held control failed)")
            anon_ids = {g.identity(r) for r in (g.records(anon.body) or [])} if self._ok(anon) else set()
            if set(ids) & anon_ids:
                notes.append(f"{param}: the records are served without credentials (public)")
                continue
            denied = _denial(anon.status, anon.body or "", (anon.headers or {}).get("location", ""))
            if not denied:
                return None, (f"inconclusive: the {param}-filtered read without credentials "
                              f"answered HTTP {getattr(anon, 'status', None)}, not a healthy denial")
            where = f"GET {parts.path}"
            summary = (f"IDOR confirmed (hidden owner filter): the query parameter {param!r} set "
                       f"to another run identity's account id made {where} list records this "
                       f"principal's own read does not ({len(ids)} other-owner records returned)")
            evidence = (
                f"A's own read of {where}: {len(base_ids)} records. With {param} = B's account id "
                f"(HTTP {out.status}): {len(added)} added, {len(ids)} of them shown to belong to "
                f"{b_session.name or b_session.principal_id} by {how}: {', '.join(ids[:10])}. "
                f"Held controls: {param} = A's own id added none (HTTP {ctl_a.status}); a made-up "
                f"id added none (HTTP {fake.status}); the filtered read without credentials was "
                f"refused ({denied}). Record contents are redacted. CWE-639.")
            return ("confirmed", "idor", ("idor",), summary, evidence, out, (ctl_a, fake, anon),
                    {"parameter": param, "other_owner_records": {"count": len(ids), "ids": ids},
                     "ownership": how}), f"confirmed via {param}"
        if not notes:
            return None, "not applicable: the URL already carries every owner parameter"
        if all("added nothing" in n or "refused" in n for n in notes):
            return None, "held: " + "; ".join(notes)
        return None, "not confirmed: " + "; ".join(notes)

    # -- 3. expansion parameters ---------------------------------------------------
    async def _expansion(self, exchange, a_creds, a, others, baseline, self_read):
        from harness.self_ownership import response_account_keys
        doc = _json(baseline.body)
        present = {k.lower() for k, _ in parse_qsl(urlsplit(exchange.url).query,
                                                   keep_blank_values=True)}
        keys_seen = {str(k).lower() for _p, d in _nested(doc) for k in d}
        params = [(p, "*") for p in EXPANSION_PARAMS if p not in present]
        if "expand" not in present:
            params += [("expand", r) for r in RELATIONS if r in keys_seen][:MAX_RELATIONS]
        if not params:
            return None, "not applicable: the URL already carries every expansion parameter"
        a_keys = self._keys_of(a, account_ids(self.run_context, a.principal_id if a else "",
                                              a.name if a else "", self.settings))
        if self_read:
            a_keys |= set(response_account_keys(baseline.body))
        theirs = [(s, self._keys_of(s, ids)) for s, ids in others]
        theirs = [(s, k) for s, k in theirs if k and not k & a_keys]
        before = {_canon(d) for _p, d in _nested(doc)}
        keys_before = set().union(*(_record_keys(p, d) for p, d in _nested(doc)))
        exposed_before = _exposed(baseline.body)
        tried = []
        where = f"GET {urlsplit(exchange.url).path}"
        for param, value in params:
            out = await self._send(_with_params(exchange.url, [(param, value)]), a_creds)
            if self._spent:
                return None, "incomplete: max_sends_per_endpoint spent"
            tried.append(f"{param}={value}")
            expanded = _json(out.body) if self._ok(out) else None
            if not isinstance(expanded, (dict, list)):
                continue
            for parent, d in _nested(expanded):
                if _canon(d) in before:
                    continue
                rk = _record_keys(parent, d)
                owner = next((s for s, k in theirs if rk & k and not rk & a_keys
                              and not k & keys_before), None)   # an account the plain read names already
                if owner is None:
                    continue
                name = owner.name or owner.principal_id
                summary = (f"IDOR confirmed (expansion parameter): {param}={value} made {where} "
                           f"return a record of another run identity's account ({name}) nested "
                           f"in this principal's own read, which the unexpanded read does not")
                evidence = (f"The unexpanded {where} as A holds no record of {name}'s account. With "
                            f"{param}={value} (HTTP {out.status}) a record under {parent or 'the top level'!r} "
                            f"carries {name}'s account key (matched against its self-observed or "
                            f"declared account; values redacted). Record contents are redacted. CWE-639.")
                return ("confirmed", "idor", ("idor",), summary, evidence, out, (),
                        {"parameter": f"{param}={value}", "record_under": parent or "$",
                         "other_account": name}), f"confirmed via {param}={value}"
            new = sorted(_exposed(out.body) - exposed_before)
            if new:
                summary = (f"Excessive data exposure via an expansion parameter: {where} with "
                           f"{param}={value} returns {len(new)} unmasked credential field(s) the "
                           f"unexpanded read does not ({', '.join(new[:5])})")
                evidence = (f"The unexpanded {where} as A carries no such field. With {param}={value} "
                            f"(HTTP {out.status}) the exposure detector found {', '.join(new[:10])}. "
                            f"Field values are redacted. CWE-200.")
                return ("confirmed", "info_disclosure", EXPOSURE_CLASSES, summary, evidence, out, (),
                        {"parameter": f"{param}={value}", "credential_fields": new}), \
                    f"confirmed via {param}={value}"
        return None, (f"held: {', '.join(tried)} returned no other account's record and no new "
                      f"credential field")
