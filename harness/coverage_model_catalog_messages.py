"""Catalog rows of validators.message_checks (P25): SOAP operations, values inside XML, events of a stream.

Part of harness.coverage_model_catalog; import CHECK_CATALOG from harness.coverage_model.
"""
from __future__ import annotations

from harness.coverage_model_catalog_outputs import _ref
from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import Check, _accepts_input


def _takes_soap(endpoint: dict) -> tuple[bool, str]:
    """soap_action: a POST whose captured body is a SOAP envelope (the leg reads the capture itself)."""
    if "POST" in endpoint.get("methods", ()) and "Envelope" in str((endpoint.get("template") or {}).get("body") or ""):
        return True, "a SOAP message"
    return False, "no SOAP message"


def _takes_text(endpoint: dict) -> tuple[bool, str]:
    """xml_value: a write that carries inputs."""
    if not {"POST", "PUT", "PATCH"} & set(endpoint.get("methods", ())) or not (endpoint.get("template") or {}).get("body"):
        return False, "no write with a body"
    return _accepts_input(endpoint)


MESSAGE_ROWS: tuple[Check, ...] = (
    Check("AV-SOAP-ACTION-01", "SOAPAction and body that disagree", Phase.ENDPOINT, "soap_action_mismatch", _takes_soap, "soap_action",
          "With two captured operations of one address that only read, one refused to an account and one open to it: send the action of "
          "one over the body of the other, both ways; confirm only when the refused operation's own answer comes every time, and never "
          "when action and body agree.",
          external_refs=(_ref(436, "Interpretation Conflict"),),
          specific_classes=("soap_action_mismatch", "soap action mismatch")),
    Check("AV-XML-VALUE-01", "A value that adds elements to an XML document", Phase.PARAMETER, "xml_value_injection", _takes_text, "xml_value",
          "Give a free text field of a captured write a text that closes its element and adds one of ours; confirm only when the random "
          "word comes back every time as the whole value of another field, and the same text escaped comes back within its own.",
          external_refs=(_ref(91, "XML Injection (aka Blind XPath Injection)"),),
          specific_classes=("xml_value_injection", "xml value injection")),
    Check("AV-STREAM-EVENT-01", "An event of our own in a stream", Phase.PARAMETER, "stream_event_injection", _accepts_input, "stream_event",
          "Put line breaks, a random event type and a random word into a value that a captured event stream shows; confirm only when an "
          "event of that type with that word arrives every time, and the same text with spaces arrives inside an event of the application.",
          external_refs=(_ref(93, "Improper Neutralization of CRLF Sequences ('CRLF Injection')"),),
          specific_classes=("stream_event_injection", "stream event injection")),
)
