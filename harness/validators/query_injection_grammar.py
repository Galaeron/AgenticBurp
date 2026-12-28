"""Grammar families, the balanced true/false matrix, and record identities for the
query-language injection leg (query_injection_validator.py).

Each family turns a known-match value `V` and the record property `p` it matches
into balanced pairs, one per quote style the grammar has. A pair is an always-true
value (broadens the result set when the input is spliced into an expression) and an
always-false value (narrows it). Every value is a field comparison (`p == p`, a
presence test for LDAP and Lucene), never a constant-only expression such as
`1 == 1`, and every one rebalances the suffix the application appends instead of
relying on a comment.

Assumed templates (the value spliced where `I` is):
  jsonpath  $[?(@.p == 'I')]            JS-style filters alike (`||`, `&&`)
  xpath     //rec[p='I']
  odata     p eq 'I'                    OData strings are single-quoted only
  ldap      (p=I), possibly inside (&(...)(p=I)); no quote styles, so one
            paren-balanced pair
  lucene    p:"I"                       phrase in double quotes only
  cypher    WHERE n.p = 'I'             the node variable is assumed to be `n`

The held control is the true value's syntax-inert twin: each of the style's
delimiters (the quote, or LDAP's parentheses) replaced by a letter.

With validators.query_injection.more_languages (off by default) also:
  jmespath       [?p == 'I']   the true value closes the filter and slices, so it asks
                 for two other records; where that is an error, an unlimited pair
  partiql        "p" = 'I'     DynamoDB's PartiQL, a presence test; where that is an error,
                 the property compared with itself
  elasticsearch  {"match": {"p": I}} and a whole clause I: I is a JSON object, one level deep
  dynamodb       {"p": I} of a scan filter: I is a comparison object
The last two replace a JSON string by an object, so they have no quote to swap: the inert
twin spells the object's operator wrong. `Pair.meant` is the same question in the words an
application would choose for operators of its own: when it widens too, operators are meant.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import string
from dataclasses import dataclass
from typing import Any

JSONPATH, XPATH, ODATA, LDAP, LUCENE, CYPHER = (
    "jsonpath", "xpath", "odata", "ldap", "lucene", "cypher")
FAMILIES = (JSONPATH, XPATH, ODATA, LDAP, LUCENE, CYPHER)
# Families the generic class tests by default, JSONPath first. LDAP and XPath have
# their own classes and rows (WSTG-INJT-06, -09); a generic input tries them only
# when evidence names them.
GENERIC_FAMILIES = (JSONPATH, ODATA, LUCENE, CYPHER)
# The families of `more_languages`; the structured ones only where a JSON field holds the value.
JMESPATH, PARTIQL, ELASTIC, DYNAMO = "jmespath", "partiql", "elasticsearch", "dynamodb"
STRUCTURED_FAMILIES = (ELASTIC, DYNAMO)
MORE_FAMILIES = (ELASTIC, PARTIQL, JMESPATH, DYNAMO)

LDAP_CLASS, XPATH_CLASS, QLI_CLASS = "ldap_injection", "xpath_injection", "query_language_injection"
CLASS_BY_FAMILY = {LDAP: LDAP_CLASS, XPATH: XPATH_CLASS}
CWE_BY_CLASS = {LDAP_CLASS: "CWE-90", XPATH_CLASS: "CWE-643", QLI_CLASS: "CWE-943"}


def class_of(family: str) -> str:
    return CLASS_BY_FAMILY.get(family, QLI_CLASS)


@dataclass(frozen=True)
class Pair:
    family: str
    style: str          # the quote character, or "paren" for LDAP
    true_value: Any
    false_value: Any
    inert: Any = None           # the twin of a structured value
    meant: Any = None           # the true value in an application's own words, "" when it has none
    fallback: bool = False      # only when the pair before it was an error

    @property
    def twin(self) -> Any:
        """The true value with each delimiter of its style replaced by a letter."""
        if self.inert is not None:
            return self.inert
        delims = "()" if self.style == "paren" else self.style
        return "".join("x" if c in delims else c for c in self.true_value)


def pairs(family: str, v: str, p: str) -> list[Pair]:
    """The family's balanced pairs for value `v` and property `p`, in order."""
    if family == JSONPATH:
        return [Pair(family, q, f"{v}{q} || @.{p} == @.{p} || {q}{v}",
                     f"{v}{q} && @.{p} != @.{p} && {q}{v}") for q in ("'", '"')]
    if family == XPATH:
        return [Pair(family, q, f"{v}{q} or {p}={p} or {q}{v}",
                     f"{v}{q} and {p}!={p} and {q}{v}") for q in ("'", '"')]
    if family == ODATA:
        return [Pair(family, "'", f"{v}' or {p} eq {p} or {p} eq '{v}",
                     f"{v}' and {p} ne {p} and {p} eq '{v}")]
    if family == LDAP:
        # True: the clause becomes a presence test, then an OR group that keeps V;
        # false: an AND group with p=V and its negated presence. Both net zero
        # parentheses, so (p=I) and (&(...)(p=I)) stay one balanced filter.
        return [Pair(family, "paren", f"*)(|({p}=*)({p}={v})",
                     f"{v})(&({p}={v})(!({p}=*))")]
    if family == LUCENE:
        return [Pair(family, '"', f'{v}" OR {p}:[* TO *] OR {p}:"{v}',
                     f'{v}" AND -{p}:[* TO *] AND {p}:"{v}')]
    if family == CYPHER:
        return [Pair(family, q, f"{v}{q} OR n.{p} = n.{p} OR n.{p} = {q}{v}",
                     f"{v}{q} AND n.{p} <> n.{p} AND n.{p} = {q}{v}") for q in ("'", '"')]
    if family == JMESPATH:
        narrow = f"{v}' && {p} != {p} && '{v}"
        return [Pair(family, "'", f"{v}' && {p} != {p} || {p} != '{v}'] | [:2] | [?'{v}", narrow),
                Pair(family, "'", f"{v}' || {p} == {p} || '{v}", narrow, fallback=True)]
    if family == PARTIQL:
        return [Pair(family, "'", f"{v}' OR \"{p}\" IS NOT MISSING OR \"{p}\" = '{v}",
                     f"{v}' AND \"{p}\" IS MISSING AND \"{p}\" = '{v}"),
                Pair(family, "'", f"{v}' OR {p} = {p} OR {p} = '{v}",
                     f"{v}' AND {p} <> {p} AND {p} = '{v}", fallback=True)]
    raise ValueError(f"unknown query-language family {family!r}")


def structured_pairs(family: str, miss: str) -> list[Pair]:
    """The pairs that put an object where the application expects a string. `miss` is a
    value no record holds: unequal to it is every record, equal to it none."""
    if family == ELASTIC:
        def match(option: str, wrong: str = "") -> dict:
            return {f"query{wrong}": "", f"zero_terms_query{wrong}": option}
        return [Pair(family, "match options", match("all"), match("none"), inert=match("all", "x")),
                Pair(family, "clause", {"match_all": {}}, {"match_none": {}}, inert={"match_allx": {}})]
    if family == DYNAMO:
        def condition(operator: str) -> dict:
            return {"ComparisonOperator": operator, "AttributeValueList": [miss]}
        return [Pair(family, "comparison", {"NE": miss}, {"EQ": miss}, inert={"NX": miss}, meant={"ne": miss}),
                Pair(family, "condition", condition("NE"), condition("EQ"), inert=condition("NX"),
                     meant=condition("ne"))]
    raise ValueError(f"{family!r} takes no structured values")


def operator_words(value: Any) -> set[str]:
    """The operators a structured value is made of: keys, and a comparison's name."""
    if not isinstance(value, dict):
        return set()
    return {k for k in value if k != "query"} | {v for v in value.values() if v == "NE"}


# -- evidence for the family order -------------------------------------------------
_PARSER_EVIDENCE = (
    (LDAP, re.compile(r"\bldap\b|javax\.naming|InvalidSearchFilter|bad search filter|"
                      r"ldap3?\.|filter error", re.I)),
    (XPATH, re.compile(r"xpath|XPathException|lxml\.etree|javax\.xml\.xpath|"
                       r"SimpleXMLElement::xpath", re.I)),
    (ODATA, re.compile(r"\bodata\b|\$filter|Microsoft\.OData", re.I)),
    (JSONPATH, re.compile(r"jsonpath|jmespath|JsonPathException|jsonpath-ng|"
                          r"jsonpath_ng", re.I)),
    (LUCENE, re.compile(r"lucene|query_parsing_exception|query_shard_exception|"
                        r"elasticsearch|\bsolr\b|search_phase_execution", re.I)),
    (CYPHER, re.compile(r"cypher|neo4j|Neo\.ClientError", re.I)),
)
# `more_languages` only: asked before the table above, which reads some of these as another.
_MORE_EVIDENCE = (
    (JMESPATH, re.compile(r"jmespath", re.I)),
    (PARTIQL, re.compile(r"partiql|statement wasn't well formed", re.I)),
    (ELASTIC, re.compile(r"elasticsearch|opensearch|search_phase_execution|x_content_parse_exception|"
                         r"\bparsing_exception", re.I)),
    (DYNAMO, re.compile(r"dynamodb|enum value set|ComparisonOperator", re.I)),
)
# A response that reads as a parser or syntax error (any family).
PARSER_ERROR = re.compile(
    r"syntax ?error|parse ?error|parser|unexpected (?:token|character|end)|unterminated|"
    r"invalid (?:filter|expression|query|predicate)|malformed (?:filter|query|expression)|"
    + "|".join(rx.pattern for _f, rx in _PARSER_EVIDENCE), re.I)


def parser_family(text: str, more: bool = False) -> str:
    """The first family a parser name in `text` points to, or ""."""
    for family, rx in (_MORE_EVIDENCE if more else ()) + _PARSER_EVIDENCE:
        if rx.search(text or ""):
            return family
    return ""


def family_order(allowed: tuple[str, ...], *, query_names=(), texts=(),
                 more: bool = False) -> tuple[list[str], list[str]]:
    """(families to try, why) for the allowed families: evidence first (a `$filter`
    parameter means OData; a parser name in a captured response), then the rest in
    `allowed` order, JSONPath leading. An evidence family outside `allowed` is
    added only when it is LDAP or XPath and `allowed` is the generic set."""
    evident, why = [], []
    if any((n or "").lower() == "$filter" for n in query_names):
        evident.append(ODATA)
        why.append("a $filter parameter (OData)")
    for text in texts:
        fam = parser_family(text, more)
        if fam and fam not in evident:
            evident.append(fam)
            why.append(f"a {fam} parser name in a captured response")
    generic = set(GENERIC_FAMILIES) <= set(allowed)
    order = [f for f in evident if f in allowed or (generic and f in (LDAP, XPATH))]
    order += [f for f in allowed if f not in order]
    return order, why


# -- records and identities --------------------------------------------------------
_LIST_KEYS = ("data", "items", "results", "records", "rows", "hits", "value", "docs",
              "documents", "entries", "nodes", "users", "list", "objects", "matches")
_ID_KEYS = ("id", "_id", "uuid", "guid", "key", "dn", "uid")
_ID_SUFFIX = re.compile(r"(?:_id|Id|ID)$")


def records(text) -> list[dict] | None:
    """The records of a JSON collection response: a top-level array of objects, or
    the first array of objects under a usual collection key (`data`, `items`,
    `results`, OData's `value`, Elasticsearch's `hits.hits`, ...). [] for an empty
    collection; None when the body is not a JSON collection of objects."""
    try:
        doc = json.loads(text) if isinstance(text, str) else None
    except (TypeError, ValueError):
        return None
    return _collection(doc, depth=0)


def _collection(doc, depth):
    if isinstance(doc, list):
        if all(isinstance(r, dict) for r in doc):
            return list(doc)
        return None
    if not isinstance(doc, dict) or depth > 2:
        return None
    for key in _LIST_KEYS:
        if key in doc:
            got = _collection(doc[key], depth + 1)
            if got is not None:
                return got
    for value in doc.values():
        if isinstance(value, list) and value and all(isinstance(r, dict) for r in value):
            return list(value)
    return None


def identity(record: dict) -> str:
    """A stable identity for one record: its id-like key, else a canonical digest."""
    for key in _ID_KEYS:
        if key in record and _scalar(record[key]):
            return f"{key}={record[key]}"
    for key in sorted(record):
        if _ID_SUFFIX.search(key) and _scalar(record[key]):
            return f"{key}={record[key]}"
    canon = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(canon.encode()).hexdigest()[:16]


def id_value(record: dict) -> str:
    """The raw id of a record for an object URL, or "" when it has none."""
    ident = identity(record)
    return "" if ident.startswith("sha256:") else ident.split("=", 1)[1]


def identities(recs: list[dict] | None) -> list[str] | None:
    return None if recs is None else [identity(r) for r in recs]


def _scalar(v) -> bool:
    return isinstance(v, (str, int, float)) and not isinstance(v, bool) and str(v) != ""


def leaf_name(param: str) -> str:
    """The record property a transport path names: `filters.status`, `filter[status]`
    and `status` all give `status`."""
    name = (param or "").strip()
    brackets = re.findall(r"\[([^\[\]]+)\]", name)
    if brackets:
        name = brackets[-1]
    name = name.rsplit(".", 1)[-1]
    return name.lstrip("$@")


_PROP = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


def map_property(param: str, value: str, recs: list[dict]) -> tuple[str, str]:
    """(property, how) for the record property `value` matches in every record of
    `recs`: the parameter's own leaf name when it matches, else a property equal to
    the value in every record, else one containing it. ("", why) when none does."""
    v = str(value).strip().lower()
    if not v or not recs:
        return "", "no value or no records to map"

    def holds(key, exact):
        for rec in recs:
            got = rec.get(key)
            if not _scalar(got):
                return False
            text = str(got).strip().lower()
            if (text != v) if exact else (v not in text):
                return False
        return True

    keys = [k for k in recs[0] if isinstance(k, str) and _PROP.match(k)]
    leaf = leaf_name(param)
    if leaf in keys and (holds(leaf, True) or holds(leaf, False)):
        return leaf, f"the parameter's leaf name {leaf!r}"
    for exact, how in ((True, "equals"), (False, "contains")):
        for key in keys:
            if holds(key, exact):
                return key, f"every baseline record's {key!r} {how} the value"
    return "", f"no record property equals or contains {value!r}"


def unwrapped(record: dict) -> dict:
    """A record as its store's own answer holds it: an Elasticsearch hit's `_source`, and
    DynamoDB's typed values (`{"S": "x"}`)."""
    inner = record.get("_source")
    fields = {**record, **inner} if isinstance(inner, dict) else record
    return {k: next(iter(v.values())) if isinstance(v, dict) and len(v) == 1 and set(v) <= {"S", "N"} else v
            for k, v in fields.items()}


def no_match_value(value: str, recs_text: str) -> str:
    """A random value of the same shape as `value` (digits for digits, letters for
    letters, same length) that does not occur in `recs_text`."""
    v = str(value)
    alphabet = (string.digits if v.isdigit() else
                string.ascii_lowercase if v.isalpha() else
                string.ascii_lowercase + string.digits)
    n = max(len(v), 4)
    haystack = (recs_text or "").lower()
    for _ in range(20):
        cand = "".join(secrets.choice(alphabet) for _ in range(n))
        if cand.lower() not in haystack and cand != v:
            return cand
    return "agbnomatch" + secrets.token_hex(3)
