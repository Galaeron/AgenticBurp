"""SAML signature acceptance with a session oracle (WSTG-ATHN-12, CWE-347).

Input: a captured AssertionConsumerService POST whose SAMLResponse is a real,
signed login of the operator's own test account (the operator's capture). Without
one the leg is unavailable (a readiness reason, never a negative).

Procedure, every send through the run's gate-routed transport. Each ACS post and the
anonymous read carry no cookie: the run's anonymous sends keep no cookie past their
own call (run_context_cookies), so each post starts its own session:

  1. positive control: post the captured SAMLResponse unchanged. The session the SP
     issues must read an authenticated-only page: a 2xx naming the captured
     account (its NameID or e-mail attribute) that an anonymous read of the same
     URL is denied (401/403, a login wall, or a page without the account).
  2. negative control: post a clearly broken response (the assertion removed).
     Its session must NOT read that page; else the oracle cannot tell.
  3. detection-level variants, each reported separately:
       signature_removed   every ds:Signature element stripped;
       content_altered     signatures kept, a non-identity value inside the signed
                           assertion changed (SessionIndex, else IssueInstant).
     A variant whose session reads the account page confirms.

Never another identity: every variant keeps the captured NameID and Issuer (checked
after building it; a variant that would differ is not sent). A status code alone
never confirms: only the authenticated read does. The SAML message, the subject and
the session cookies are never printed.

With validators.saml_signature.wrapping (off by default) and every variant refused, the
signed original is also posted beside an altered copy: saml_wrapping.py.

The ACS post is a POST, so the safety gate needs validators.active_enabled AND
validators.allow_mutating_replay; the four posts are charged to
validators.mutating_ceiling_by_check.saml_signature, which must be >= 4 (>= 9 for the
wrapping arrangements to run too). The shipped defaults send nothing.
"""
from __future__ import annotations

import json
import re
import secrets
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

from harness import guardrails, scope_lock
from harness.models import Finding, HttpExchange
from harness.saml_surface import (
    acs_post_fields, assertion_facts, assertion_span, decode_saml_message,
    encode_saml_message, strip_signatures, subject_identifiers,
)
from . import effects as fx
from . import saml_wrapping
from .base import Validator, ValidationResult
from .readiness import Ready, Refusal

FINDING_CLASS = "saml_signature_bypass"
CWE = "CWE-347"
POSTS_NEEDED = 4
WRAPPING_POSTS_NEEDED = POSTS_NEEDED + saml_wrapping.MAX_POSTS
_MAX_READ_CANDIDATES = 6
VARIANTS = ("signature_removed", "content_altered")


def _is_class(low: str) -> bool:
    from harness.categories import canonicalize
    return canonicalize(low) == FINDING_CLASS or "saml" in low


# --- variants (pure) -----------------------------------------------------------

def _signature_count(xml_text: str) -> int:
    from harness.saml_surface import NS, safe_parse
    root = safe_parse(xml_text)
    return 0 if root is None else len(list(root.iter(f"{{{NS['ds']}}}Signature")))


def _alter_signed_content(xml_text: str) -> tuple[str, str] | None:
    """(variant, what changed) with a non-identity value inside the signed assertion
    changed and every signature left in place, else None."""
    span = assertion_span(xml_text)
    if span is None:
        return None
    start, end = span
    inner = xml_text[start:end]
    m = re.search(r'(SessionIndex\s*=\s*")([^"]*)(")', inner)
    if m:
        changed = inner[:m.start(2)] + m.group(2) + "-agb" + inner[m.end(2):]
        return xml_text[:start] + changed + xml_text[end:], "AuthnStatement SessionIndex"
    m = re.search(r'(IssueInstant\s*=\s*")(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)([^"]*)(")', inner)
    if m:
        moved = (datetime.strptime(m.group(2), "%Y-%m-%dT%H:%M:%S")
                 - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S")
        changed = inner[:m.start(2)] + moved + inner[m.end(2):]
        return xml_text[:start] + changed + xml_text[end:], "Assertion IssueInstant"
    return None


def build_variants(xml_text: str) -> tuple[dict, str]:
    """({name: xml} for the broken control and the detection variants, the altered
    field's name). A variant that would change the subject or issuer is dropped."""
    facts = assertion_facts(xml_text) or {}
    keep = (facts.get("name_id"), facts.get("issuer"))
    out: dict[str, str] = {}
    span = assertion_span(xml_text)
    if span is not None:
        out["broken_control"] = strip_signatures(xml_text[:span[0]] + xml_text[span[1]:])
    stripped = strip_signatures(xml_text)
    if _signature_count(stripped) == 0 and stripped != xml_text:
        out["signature_removed"] = stripped
    altered = _alter_signed_content(xml_text)
    what = ""
    if altered and _signature_count(altered[0]) == _signature_count(xml_text):
        out["content_altered"], what = altered
    for name in VARIANTS:
        got = assertion_facts(out.get(name, "")) if name in out else None
        if name in out and (got is None or (got.get("name_id"), got.get("issuer")) != keep):
            out.pop(name)
    return out, what


def saml_readiness(exchange: HttpExchange, run_context) -> tuple[str, str, str]:
    """(status, reason_code, reason) for this leg on a capture; performs no I/O."""
    fields = acs_post_fields(exchange)
    if fields is None:
        return ("unsupported", "not_a_saml_acs_post",
                "needs a captured AssertionConsumerService POST carrying a SAMLResponse")
    xml_text = decode_saml_message(fields.get("SAMLResponse", "")) or ""
    facts = assertion_facts(xml_text)
    if facts is None:
        return ("needs_prerequisite", "missing_assertion",
                "the captured SAMLResponse has no single plain (unencrypted) assertion")
    if not (facts["response_signed"] or facts["assertion_signed"]):
        return ("needs_prerequisite", "unsigned_capture",
                "the captured SAMLResponse carries no signature to remove or break")
    if not subject_identifiers(facts):
        return ("needs_prerequisite", "missing_subject",
                "the captured assertion names no account identifier an authenticated page could show")
    variants, _ = build_variants(xml_text)
    if "broken_control" not in variants or not any(v in variants for v in VARIANTS):
        return ("needs_prerequisite", "no_variant",
                "no detection variant could be built that keeps the captured subject")
    gate = getattr(run_context, "gate", None)
    if gate is None or not gate.config.allow_mutating_replay:
        return ("policy_denied", "mutating_policy_denied",
                "the ACS posts need validators.allow_mutating_replay")
    if gate.mutating_headroom(None, "saml_signature")[2] < POSTS_NEEDED:
        return ("policy_denied", "mutating_ceiling_missing",
                f"the {POSTS_NEEDED} ACS posts need "
                f"validators.mutating_ceiling_by_check.saml_signature >= {POSTS_NEEDED}")
    return "ready", "ready", "captured signed assertion, held original and broken controls"


def _session_cookies(headers: dict) -> dict:
    """name -> value of every Set-Cookie on a response (a joined header included)."""
    out: dict[str, str] = {}
    for key, value in (headers or {}).items():
        if (key or "").lower() != "set-cookie":
            continue
        items = value if isinstance(value, list) else re.split(r",\s*(?=[^;,=\s]+=)", str(value))
        for item in items:
            name, _, rest = str(item).partition("=")
            val = rest.split(";", 1)[0].strip()
            if name.strip() and val:
                out[name.strip()] = val
    return out


class SamlSignatureValidator(Validator):
    name = "saml_signature"
    finding_classes = {
        FINDING_CLASS, "saml signature bypass", "saml_signature", "saml signature",
        "saml signature not verified", "saml assertion signature bypass", "saml",
    }
    active = True
    effects = frozenset({fx.READS, fx.WRITES})

    @classmethod
    def readiness(cls, q):
        if q.check_id != "WSTG-ATHN-12":
            return None
        status, code, reason = saml_readiness(q.exchange, q.run_context)
        if status != "ready":
            return Refusal(status, code, reason)
        q.mechanism = "saml.signature_acceptance"
        return Ready(reason)

    def __init__(self, *, allowed_hosts: list[str] | None = None, timeout: float = 10.0,
                 run_context=None, wrapping: bool = False):
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        self.run_context = run_context
        self.wrapping = wrapping

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        low = (finding.vulnerability_class or "").strip().lower()
        return ((super().applies(finding, exchange) or _is_class(low))
                and acs_post_fields(exchange) is not None)

    def claims_class(self, finding: Finding, exchange: Any = None) -> bool:
        low = (finding.vulnerability_class or "").strip().lower()
        return super().applies(finding, exchange) or _is_class(low)

    def _result(self, status, summary, evidence="", *, confidence=0.0, raw=None,
                limitation="", control_outcome="", guardrail=None):
        return ValidationResult(
            self.name, status, FINDING_CLASS, confidence=confidence,
            summary=summary, evidence=evidence,
            raw_output=json.dumps(raw) if raw is not None else "", limitation=limitation,
            control_outcome=control_outcome, guardrail=guardrail.to_dict() if guardrail else None,
            mechanism_classes=(FINDING_CLASS,) if status == "confirmed" else ())

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        run = self.run_context
        if run is None:
            return self._result("skipped", "the SAML check needs a run context (its gate-routed "
                                "transport). Nothing was sent")
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._result("skipped", f"host {urlsplit(exchange.url).hostname!r} out of scope",
                                guardrail=guardrails.make("scope"))
        status, code, reason = saml_readiness(exchange, run)
        if status != "ready":
            return self._result("skipped", f"SAML signature check not run ({code}): {reason}. "
                                "Nothing was sent", raw={"check": self.name, "reason_code": code},
                                guardrail=guardrails.from_readiness(
                                    {"status": status, "reason_code": code, "reason": reason},
                                    self.name, gate_config=run.gate.config))
        logins: list[saml_wrapping.Login] = []
        result = await self._run(exchange, logins)
        if not self.wrapping or result.status != "not_confirmed" or not logins:
            return result
        return await self._wrapped(result, logins[0])

    async def _wrapped(self, plain: ValidationResult, login) -> ValidationResult:
        """`plain` (every variant refused) with what the wrapping arrangements showed."""
        ceiling = self.run_context.gate.mutating_headroom(None, self.name)[2]
        if ceiling < WRAPPING_POSTS_NEEDED:
            found = saml_wrapping.Wrapped(untested=(
                f"it needs validators.mutating_ceiling_by_check.saml_signature >= {WRAPPING_POSTS_NEEDED}, "
                f"which is {ceiling}"))
        else:
            found = await saml_wrapping.examine(self, login)
        where, read = (urlsplit(u).path for u in (login.exchange.url, login.read_url))
        left = (f" LEFT CHANGED: the account page may still show the altered {found.what}; check the test account."
                if found.left_changed else "")
        if found.accepted:
            result = self._result(
                "confirmed", f"SAML SP at POST {where} accepts signature wrapping ({found.accepted}): beside a validly "
                f"signed assertion it reads an altered, unsigned copy, and GET {read} shows the altered value "
                f"({CWE}).",
                f"{CWE}. The message held the captured signed assertion and a copy with another {found.what}; both name "
                f"the captured account. Its session read GET {read} as that account, showing the copy's random value, "
                f"which is in no signed message. The altered message alone was refused; the captured message logged in "
                f"before and after with its own value. {found.posts} more posts. Assertion, subject, values and cookies "
                f"redacted.{left}", confidence=0.9)
            return result.with_artifacts(baseline=login.original, attack=found.attack, controls=(found.control,))
        notes = [f"refused or read from the signed original: {', '.join(found.refused)}" if found.refused else "",
                 f"undecided: {found.undecided}" if found.undecided else "",
                 f"not tested: {found.untested}" if found.untested else ""]
        text = f"Signature wrapping ({found.posts} more posts): " + "; ".join(filter(None, notes)) + "."
        result = replace(plain, evidence=f"{plain.evidence} {text}{left}")
        if found.untested or found.undecided:
            result = replace(result, limitation=text)
        if found.undecided:
            result = replace(result, control_outcome="")
        if found.leads:
            result = replace(
                result, control_outcome="inconclusive",
                summary=f"OBSERVATION (not confirmed): SAML SP at POST {where} logs in from a message that holds a signed "
                        f"assertion and an altered copy ({', '.join(found.leads)}); nothing on GET {read} shows which "
                        f"of the two it read. {plain.summary}",
                manual_verification=f"Post the same arrangement with another {found.what or 'value'} in the unsigned copy "
                                    f"and look for it in the account: if it is there, the signature protects nothing.")
        return result

    # --- sends ---------------------------------------------------------------
    async def _post(self, exchange, fields, xml_text, case_ref):
        body = urlencode(dict(fields, SAMLResponse=encode_saml_message(xml_text)))
        outcome = await self.run_context.target_transport().send_creds(
            "POST", exchange.url.split("#", 1)[0], capability=self.name,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=body, case_ref=case_ref, max_redirects=0)
        if not getattr(outcome, "executed", True) or not outcome.ok or outcome.status is None:
            return None, {}, str(outcome.error or outcome.outcome or "not sent")
        return outcome, _session_cookies(outcome.headers), f"HTTP {outcome.status}"

    async def _read(self, url, cookies):
        transport = self.run_context.target_transport()
        headers = ({"Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items())} if cookies
                   else {})
        outcome = await transport.send_creds("GET", url, capability=self.name, headers=headers)
        if not getattr(outcome, "executed", True) or not outcome.ok or outcome.status is None:
            return None, None
        from .password_change_validator import _Resp
        return outcome, _Resp(outcome)

    def _read_candidates(self, exchange, original, fields) -> list[str]:
        from harness.run_context import ScopePolicy
        from .auth_sequence_validator import _self_read_urls
        origin = ScopePolicy.origin_of(exchange.url)
        acs_path = urlsplit(exchange.url).path
        urls = []
        for hint in ((original.headers or {}).get("location") or (original.headers or {}).get("Location"),
                     fields.get("RelayState")):
            if hint and (hint.startswith("/") or hint.startswith("http")):
                url = urljoin(exchange.url, hint)
                if ScopePolicy.origin_of(url) == origin and urlsplit(url).path != acs_path:
                    urls.append(url)
        urls += _self_read_urls(exchange, self.run_context)
        seen, out = set(), []
        for url in urls:
            if url not in seen:
                seen.add(url)
                out.append(url)
        return out[:_MAX_READ_CANDIDATES + 2]

    async def _account_page(self, exchange, original, fields, cookies, identifiers):
        """(url, the anonymous read, the session's read, both texts) of the first page that shows the
        account to the captured login and not to an anonymous read; None when there is none."""
        from .auth_sequence_validator import _shows_account, _token_denial
        for url in self._read_candidates(exchange, original, fields):
            out, resp = await self._read(url, cookies)
            if resp is None or not _shows_account(resp, identifiers):
                continue
            a_out, a_resp = await self._read(url, {})
            if a_resp is not None and _token_denial(a_resp, identifiers):
                return url, a_out, out, (resp.text, a_resp.text)
        return None

    async def _run(self, exchange, logins: list) -> ValidationResult:
        from .auth_sequence_validator import _shows_account, _token_denial
        fields = acs_post_fields(exchange) or {}
        xml_text = decode_saml_message(fields.get("SAMLResponse", "")) or ""
        facts = assertion_facts(xml_text) or {}
        identifiers = subject_identifiers(facts)
        variants, altered_field = build_variants(xml_text)
        where = f"POST {urlsplit(exchange.url).path}"
        case_ref = f"{self.name}:{secrets.token_hex(4)}"
        raw = {"check": self.name, "cwe": CWE, "acs": where,
               "signed": {"response": facts.get("response_signed"),
                          "assertion": facts.get("assertion_signed")}}
        no_change = "the captured account's subject was kept in every variant; nothing printed"

        original, o_cookies, o_how = await self._post(exchange, fields, xml_text, case_ref)
        if original is None or not o_cookies:
            raw["original"] = {"post": o_how, "session": bool(o_cookies)}
            return self._result("inconclusive", f"SAML check at {where}: the positive control "
                                f"failed: the captured assertion, posted unchanged, issued no "
                                f"session ({o_how}). It may have expired or be one-time use; "
                                f"capture a fresh login.", raw=raw, control_outcome="not_run",
                                limitation="positive control failed (original assertion "
                                           "did not log in)")
        account = await self._account_page(exchange, original, fields, o_cookies, identifiers)
        if account is None:
            raw["original"] = {"post": o_how, "session": True, "authenticated_read": False}
            return self._result("inconclusive", f"SAML check at {where}: the positive control "
                                f"failed: the original assertion's session showed the account on "
                                f"no candidate page that an anonymous read is denied (no "
                                f"authenticated-only read for the oracle).",
                                raw=raw, control_outcome="not_run",
                                limitation="no authenticated-only read for the session oracle")
        read_url, anon_out, o_read, pages = account
        logins.append(saml_wrapping.Login(exchange, fields, xml_text, facts, identifiers, case_ref, read_url,
                                          original, pages[0], pages[1], _alter_signed_content))
        read_path = urlsplit(read_url).path
        raw["original"] = {"post": o_how, "session": True, "authenticated_read": True,
                           "read": read_path}

        async def trial(name):
            post, cookies, how = await self._post(exchange, fields, variants[name], case_ref)
            entry = {"post": how, "session": bool(cookies)}
            if post is None or not cookies:
                entry.update(accepted=False, denial="no session issued")
                return post, entry
            _out, resp = await self._read(read_url, cookies)
            accepted = resp is not None and _shows_account(resp, identifiers)
            entry.update(accepted=accepted,
                         denial="" if accepted or resp is None else _token_denial(resp, identifiers))
            return post, entry

        broken_post, broken = await trial("broken_control")
        raw["broken_control"] = broken
        if broken["accepted"]:
            return self._result("inconclusive", f"SAML check at {where}: the negative control "
                                f"failed: a response with its assertion removed also read "
                                f"GET {read_path}, so the oracle cannot tell.", raw=raw,
                                control_outcome="control_failed",
                                limitation="negative control reached the authenticated page")
        results, attack_post, last_post = {}, None, None
        for name in VARIANTS:
            if name not in variants:
                results[name] = {"sent": False, "why": "could not be built without changing "
                                                       "the subject"}
                continue
            post, entry = await trial(name)
            results[name] = dict(entry, sent=True)
            last_post = post or last_post
            if entry["accepted"] and attack_post is None:
                attack_post = post
        raw["variants"] = results
        if altered_field:
            raw["altered_field"] = altered_field

        def line(name):
            r = results[name]
            if not r.get("sent"):
                return f"{name}: not sent ({r['why']})"
            posted = f"post answered {r['post']}" + (" with a session cookie" if r["session"] else "")
            if r["accepted"]:
                return (f"{name}: ACCEPTED ({posted}; that session read GET {read_path} as the "
                        f"account)")
            return f"{name}: refused ({posted}; {r.get('denial') or 'not shown the account'})"

        lines = "; ".join(line(n) for n in VARIANTS)
        evidence = (f"{CWE}. Each post to {where} was sent without cookies. Original assertion: "
                    f"logged in, its session read GET {read_path} as the captured account while "
                    f"an anonymous read was denied. Broken control (assertion removed): refused. "
                    f"{lines}. " + (f"content_altered changed the {altered_field}. " if altered_field else "")
                    + f"Assertion, subject and cookies redacted; {no_change}.")
        accepted = [n for n in VARIANTS if results[n].get("accepted")]
        if accepted:
            result = self._result(
                "confirmed",
                f"SAML SP at {where} accepts an assertion whose signature is not valid "
                f"({', '.join(accepted)}): the session it issued reads the authenticated page "
                f"GET {read_path} as the captured account ({CWE}).",
                evidence, confidence=0.9, raw=raw)
            return result.with_artifacts(baseline=original, attack=attack_post,
                                         controls=(broken_post, anon_out))
        sent = [n for n in VARIANTS if results[n].get("sent")]
        held = bool(sent) and all(results[n].get("denial") for n in sent)
        result = self._result(
            "not_confirmed",
            f"SAML SP at {where} refused every variant ({', '.join(sent) or 'none sent'}) while "
            f"the original assertion logged in and the broken control was refused.",
            evidence, raw=raw, control_outcome="control_held" if held else "")
        return result.with_artifacts(baseline=original, attack=last_post,
                                     controls=(broken_post, anon_out, o_read))
