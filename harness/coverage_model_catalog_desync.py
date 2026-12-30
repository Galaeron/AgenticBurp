"""Catalog rows of validators.http_request_smuggling: two servers that cut a request differently.

Part of harness.coverage_model_catalog; import CHECK_CATALOG from harness.coverage_model.
"""
from __future__ import annotations

from harness.coverage_model_catalog_outputs import _ref
from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import Check


def _is_read(endpoint: dict) -> tuple[bool, str]:
    if "GET" in endpoint.get("methods", ()):
        return True, "a page that is read with GET"
    return False, "endpoint is not read with GET"


DESYNC_ROWS: tuple[Check, ...] = (
    Check("AV-DESYNC-H2-01", "HTTP/2 rewritten to HTTP/1.1 with the client's framing", Phase.ENDPOINT, "h2_downgrade_smuggling",
          _is_read, "desync_http2",
          "Send forms over HTTP/2 with a content-length of 0, a transfer-encoding or a line break in a header value, and a GET for a "
          "random address hidden in the body; confirm only when our own next request on the same connection is answered for that "
          "address in every round, and in none of 8 rounds with the right length, in a random order.",
          "HTTP request smuggling", external_refs=(_ref(444, "Inconsistent Interpretation of HTTP Requests"),),
          specific_classes=("h2_downgrade_smuggling", "h2 downgrade smuggling", "h2.cl", "h2.te")),
    Check("AV-DESYNC-LENGTH-01", "A length that one of two servers does not read", Phase.ENDPOINT, "ignored_length_smuggling",
          _is_read, "desync_length",
          "Send forms whose body the server behind may ignore (CL.0) or, where an address answers before it has read the body, a "
          "length the front server does not see (0.CL), with a GET for a random address hidden in the body; confirm only when our "
          "own next request on the same connection is answered for it in every round and in no control round, in a random order.",
          "HTTP request smuggling", external_refs=(_ref(444, "Inconsistent Interpretation of HTTP Requests"),),
          specific_classes=("ignored_length_smuggling", "ignored length smuggling", "cl.0", "0.cl", "double desync")),
    Check("AV-DESYNC-CAPTURE-01", "One client's request read or answered by another", Phase.ENDPOINT, "request_capture",
          _is_read, "request_capture",
          "On a practice target: with two connections of ours, let the marked request of the second be shown on a page the first one "
          "asked for, or its answer be given to the first; confirm only on our own random marker, 4 of 4 times and in none of 3 "
          "controls. The text of the answers is not kept.",
          "HTTP request smuggling", external_refs=(_ref(444, "Inconsistent Interpretation of HTTP Requests"),),
          specific_classes=("request_capture", "request capture", "response queue poisoning", "response_queue_poisoning")),
)
