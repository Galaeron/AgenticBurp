"""Catalog rows of validators.ssrf (P24): how far a server-side fetch can be sent.

Part of harness.coverage_model_catalog; import CHECK_CATALOG from harness.coverage_model.
"""
from __future__ import annotations

from harness.coverage_model_catalog_outputs import _ref
from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import Check, _has_url_param

_SSRF = (_ref(918, "Server-Side Request Forgery (SSRF)"),)

REACH_ROWS: tuple[Check, ...] = (
    Check("AV-SSRF-METADATA-01", "The cloud's metadata service through a server-side fetch", Phase.PARAMETER, "cloud_metadata_read", _has_url_param,
          "reach_metadata",
          "Where ssrf saw a call: ask for one harmless field (region, zone or instance type) of each cloud's metadata service; "
          "confirm only when that value comes back every time and a made-up path of the service, a closed port and a page of "
          "ours never give it. No address of credentials is ever asked for.",
          "Server-side request forgery (SSRF)", external_refs=_SSRF,
          specific_classes=("cloud_metadata_read", "cloud metadata read")),
    Check("AV-SSRF-SERVICES-01", "Internal services through a server-side fetch", Phase.PARAMETER, "internal_service_reach", _has_url_param,
          "reach_services",
          "Where ssrf saw a call: ask the target's own loopback and the addresses the terms list, on a few fixed ports, for "
          "the page or greeting a service is known by; confirm only when it comes back every time and never for a closed port "
          "or a page of ours.",
          "Server-side request forgery (SSRF)", external_refs=_SSRF,
          specific_classes=("internal_service_reach", "internal service reach")),
    Check("AV-SSRF-PROTOCOLS-01", "Other protocols in a server-side fetch", Phase.PARAMETER, "fetch_protocol_reach", _has_url_param,
          "reach_protocols",
          "Where ssrf saw a call: ask for /etc/hostname or win.ini by file:, and for a port of ours by gopher:, dict: and "
          "ftp:; confirm only when every attack gives the file or the call and no control does.",
          "Server-side request forgery (SSRF)", external_refs=_SSRF,
          specific_classes=("fetch_protocol_reach", "fetch protocol reach")),
    Check("AV-SSRF-FILTER-01", "A way round the filter of a server-side fetch", Phase.PARAMETER, "fetch_filter_bypass", _has_url_param,
          "reach_filter",
          "Where ssrf saw a call and 127.0.0.1 is refused: write the same address differently, or redirect to it from our "
          "listener; confirm only when the target's own front page comes back every time and never for the plain address.",
          "Server-side request forgery (SSRF)", external_refs=_SSRF,
          specific_classes=("fetch_filter_bypass", "fetch filter bypass")),
)
