"""SAML service-provider surface: recognise SAML endpoints in captured exchanges and
crawl endpoints, and read a captured SAMLResponse (WSTG-ATHN-12, CWE-347).

Pure functions: nothing here sends a request. Recognised shapes:

  acs           a POST whose form body carries ``SAMLResponse`` (an
                AssertionConsumerService post from the browser);
  sso_redirect  a request whose query carries ``SAMLRequest`` (an SP sending the
                browser to its IdP, HTTP-Redirect binding);
  metadata      a response that is a SAML metadata document (``EntityDescriptor``),
                whose AssertionConsumerService / SingleSignOnService locations are
                listed as further endpoints (never fetched or guessed here).

XML is parsed with the standard library only, and a document with a DOCTYPE or an
entity declaration is refused before parsing (no entity expansion, no external
fetch). The SAML message is never logged; callers redact it.
"""
from __future__ import annotations

import base64
import binascii
import re
import zlib
import xml.etree.ElementTree as ET
from urllib.parse import parse_qsl, urljoin, urlsplit

NS = {
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
    "md": "urn:oasis:names:tc:SAML:2.0:metadata",
}
_MAX_XML = 512 * 1024
_UNSAFE = re.compile(r"<!DOCTYPE|<!ENTITY", re.I)
_METADATA_CT = re.compile(r"samlmetadata\+xml", re.I)


def _form_fields(text: str) -> dict:
    return dict(parse_qsl(text or "", keep_blank_values=True))


def safe_parse(xml_text: str):
    """The parsed root, or None: oversized, DOCTYPE/ENTITY-bearing or malformed XML."""
    if not xml_text or len(xml_text) > _MAX_XML or _UNSAFE.search(xml_text):
        return None
    try:
        return ET.fromstring(xml_text)
    except ET.ParseError:
        return None


def decode_saml_message(value: str) -> str | None:
    """The XML text of a base64 SAML message (POST binding), or of a deflated one
    (Redirect binding). None when it decodes to neither."""
    if not value:
        return None
    raw = re.sub(r"\s+", "", value)
    raw += "=" * (-len(raw) % 4)
    try:
        data = base64.b64decode(raw, validate=False)
    except (binascii.Error, ValueError):
        return None
    for candidate in (data, None):
        if candidate is None:
            try:
                candidate = zlib.decompress(data, -15)
            except zlib.error:
                return None
        text = candidate.decode("utf-8", errors="replace").lstrip("﻿ \r\n\t")
        if text.startswith("<"):
            return text
    return None


def encode_saml_message(xml_text: str) -> str:
    return base64.b64encode(xml_text.encode("utf-8")).decode("ascii")


def _response_header(headers: dict, name: str) -> str:
    return next((str(v) for k, v in (headers or {}).items() if (k or "").lower() == name), "")


def acs_post_fields(exchange) -> dict | None:
    """The captured form fields of an AssertionConsumerService POST (with a
    SAMLResponse that decodes to a samlp:Response), else None."""
    if (getattr(exchange, "method", "") or "").upper() != "POST":
        return None
    fields = _form_fields(getattr(exchange, "request_body", "") or "")
    value = fields.get("SAMLResponse")
    xml_text = decode_saml_message(value or "")
    root = safe_parse(xml_text or "")
    if root is None or root.tag != f"{{{NS['samlp']}}}Response":
        return None
    return fields


def saml_shape(exchange) -> str | None:
    """"acs", "sso_redirect" or "metadata" for a captured exchange, else None."""
    if acs_post_fields(exchange) is not None:
        return "acs"
    query = _form_fields(urlsplit(getattr(exchange, "url", "") or "").query)
    if "SAMLRequest" in query and decode_saml_message(query["SAMLRequest"]):
        return "sso_redirect"
    if metadata_endpoints(exchange):
        return "metadata"
    return None


def metadata_endpoints(exchange) -> list[dict]:
    """The SP/IdP endpoints a captured metadata response declares:
    [{"role": "acs"|"idp_sso", "url": ..., "binding": ...}]. Declared only, never
    fetched; an endpoint off the response's origin is listed with
    ``same_origin=False`` so a caller can drop it."""
    body = getattr(exchange, "response_body", "") or ""
    ctype = _response_header(getattr(exchange, "response_headers", {}) or {}, "content-type")
    if "EntityDescriptor" not in body[:4096] and not _METADATA_CT.search(ctype):
        return []
    root = safe_parse(body)
    if root is None or not root.tag.endswith("}EntityDescriptor") and \
            not root.tag.endswith("}EntitiesDescriptor"):
        return []
    base = getattr(exchange, "url", "") or ""
    origin = urlsplit(base)[:2]
    out = []
    for tag, role in (("AssertionConsumerService", "acs"), ("SingleSignOnService", "idp_sso")):
        for el in root.iter(f"{{{NS['md']}}}{tag}"):
            location = (el.get("Location") or "").strip()
            if not location:
                continue
            url = urljoin(base, location)
            out.append({"role": role, "url": url, "binding": el.get("Binding") or "",
                        "same_origin": urlsplit(url)[:2] == origin})
    return out


def endpoint_saml_shape(endpoint: dict) -> str | None:
    """The coverage-endpoint reading of saml_shape: the crawl's captured template
    (query and form body) or any capture variant's response."""
    template = endpoint.get("template") or {}
    body = template.get("body") or ""
    methods = tuple(endpoint.get("methods") or ())
    from types import SimpleNamespace
    probe = SimpleNamespace(method=(template.get("method") or (methods[0] if methods else "GET")),
                            url="http://x" + (endpoint.get("path") or "/")
                            + ("?" + template["query"] if template.get("query") else ""),
                            request_body=body, response_body="", response_headers={})
    shape = saml_shape(probe)
    if shape:
        return shape
    for variant in endpoint.get("capture_variants") or ():
        probe.response_body = variant.get("response_body") or ""
        probe.response_headers = variant.get("response_headers") or {}
        if metadata_endpoints(probe):
            return "metadata"
    return None


# --- the captured assertion --------------------------------------------------------

def _find_element(xml_text: str, local: str, ns_uri: str, start: int = 0):
    """(start, end) of the first element named `local` in namespace `ns_uri` at or
    after `start`, matched on the raw text so every other byte is kept. The prefix
    is read from the tag and checked against the document's namespace
    declarations; an element of that name whose prefix maps elsewhere is skipped."""
    pattern = re.compile(r"<(?:([A-Za-z_][\w.-]*):)?" + local + r"(?=[\s/>])")
    pos = start
    while True:
        m = pattern.search(xml_text, pos)
        if m is None:
            return None
        prefix = m.group(1)
        decl = (rf'xmlns:{re.escape(prefix)}\s*=\s*["\']{re.escape(ns_uri)}["\']' if prefix
                else rf'xmlns\s*=\s*["\']{re.escape(ns_uri)}["\']')
        if re.search(decl, xml_text):
            tag_end = xml_text.find(">", m.end())
            if tag_end < 0:
                return None
            if xml_text[tag_end - 1] == "/":
                return m.start(), tag_end + 1
            close = f"</{prefix + ':' if prefix else ''}{local}>"
            end = xml_text.find(close, tag_end)
            if end < 0:
                return None
            return m.start(), end + len(close)
        pos = m.end()


def strip_signatures(xml_text: str) -> str:
    """The message with every ds:Signature element removed, other bytes unchanged."""
    out = xml_text
    for _ in range(8):
        span = _find_element(out, "Signature", NS["ds"])
        if span is None:
            break
        out = out[:span[0]] + out[span[1]:]
    return out


def assertion_span(xml_text: str):
    return _find_element(xml_text, "Assertion", NS["saml"])


def assertion_facts(xml_text: str) -> dict | None:
    """What the captured samlp:Response says: its single assertion's subject
    (NameID), issuer, attribute values, and which signatures it carries. None when
    it is not a Response with exactly one plain (unencrypted) assertion."""
    root = safe_parse(xml_text)
    if root is None or root.tag != f"{{{NS['samlp']}}}Response":
        return None
    assertions = root.findall("saml:Assertion", NS)
    if len(assertions) != 1 or root.find("saml:EncryptedAssertion", NS) is not None:
        return None
    a = assertions[0]
    name_id = a.find("saml:Subject/saml:NameID", NS)
    issuer = a.find("saml:Issuer", NS)
    values = [(v.text or "").strip() for v in a.iter(f"{{{NS['saml']}}}AttributeValue")]
    return {
        "name_id": (name_id.text or "").strip() if name_id is not None else "",
        "name_id_format": name_id.get("Format", "") if name_id is not None else "",
        "issuer": (issuer.text or "").strip() if issuer is not None else "",
        "attributes": [v for v in values if v],
        "response_signed": root.find("ds:Signature", NS) is not None,
        "assertion_signed": a.find("ds:Signature", NS) is not None,
        "session_index": next((s.get("SessionIndex") for s in a.iter(f"{{{NS['saml']}}}AuthnStatement")
                               if s.get("SessionIndex")), ""),
    }


def subject_identifiers(facts: dict) -> set[str]:
    """Lower-cased strings an authenticated page of this account could show: the
    NameID unless transient, and e-mail-like attribute values."""
    out = set()
    if facts.get("name_id") and "transient" not in (facts.get("name_id_format") or ""):
        out.add(facts["name_id"].lower())
    out |= {v.lower() for v in facts.get("attributes") or () if "@" in v and len(v) <= 254}
    return {i for i in out if len(i) >= 3}
