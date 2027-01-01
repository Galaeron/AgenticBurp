"""The clean twin: a small shop whose pages look vulnerable and are safe (P01).

`Twin()` serves every page safe; `Twin(vulnerable=["orders"])` serves that page in its
vulnerable form. The tests are harness/test_clean_twin*.py; clean_twin_run.py runs them.

To add a safe look-alike for a new check:
 1. Pick the clean_twin_<group>.py file and add a handler `(twin, request, vulnerable) -> Reply`.
 2. Decorate it with @page(name, legs=, proves=, captures=, group=, looks=): `legs` are the
    factory.SPECS names that must stay quiet, `proves` the class the vulnerable form confirms
    ("" when there is no vulnerable form), `captures` the requests the operator captured.
 3. The safe form must be truly safe: check the input everywhere, not only in the captured request.
 4. A check with a new class label: add the label to one agent in fake_model.OVER_CLAIMS.
 5. A leg that cannot have a page: say why in NO_PAGE below. test_clean_twin fails until one is done.
Optional: login= (alice's declared login), owners= (path -> account), restore= (undo routes).
"""
from __future__ import annotations

from . import (clean_twin_access, clean_twin_ciphers, clean_twin_execution, clean_twin_exposure, clean_twin_flows, clean_twin_framing, clean_twin_injected, clean_twin_injection,  # noqa: F401
               clean_twin_inputs, clean_twin_isolation, clean_twin_login, clean_twin_messages, clean_twin_noisy, clean_twin_protocols,
               clean_twin_identity, clean_twin_oauth, clean_twin_outputs, clean_twin_passwords, clean_twin_reach, clean_twin_reset, clean_twin_storage, clean_twin_timing, clean_twin_uploads,
               clean_twin_upload_folders, clean_twin_values)
from .clean_twin_core import HOST, PAGES, TOKENS, USERS, Capture, Page, Reply, Request, Twin, page

__all__ = ["DRIVE_ONLY", "HOST", "NO_PAGE", "PAGES", "TOKENS", "USERS", "Capture", "Page", "Reply",
           "Request", "Twin", "groups", "page", "pages"]

_OFF = "off by default; its batch or owner adds the page when it is switched on"

# The legs of factory.SPECS with no page, and why.
NO_PAGE: dict[str, str] = {
    "crypto": "the twin speaks plain HTTP, which this leg confirms as unencrypted, correctly; "
              "the leg is switched off in the twin's runs",
    "recon": "confirms an inventory of what it saw, not a flaw",
    "subdomain_takeover": "needs a public DNS name; the twin is a loopback address",
    "web_cache_poisoning": "confirms only with validators.web_cache_deception.enabled, " + _OFF,
    "deserialization": "names a serialised format in the capture and never confirms",
    "reset_token": "never confirms: a pattern in few samples is an observation",
    "well_known": "reports a published contact file as an observation, never as a flaw",
    "authz_reads": _OFF, "graphql_authz": _OFF, "jndi_injection": _OFF,
    "identity_drift": _OFF, "uniqueness_race": _OFF, "one_time_credential": _OFF,
    "workflow_misuse": _OFF, "optimistic_lock": _OFF,
    "platform_packs": "runs once a run on known addresses of a platform, and " + _OFF
                      + "; its safe look-alikes are in testing_fixtures/platform_pages.py",
    "service_exposure": "asks ports beside the application, once a run, and " + _OFF
                        + "; its safe look-alikes are in test_service_exposure.py",
    "setting_audit": "asks a cloud provider about an account, once a run, and " + _OFF
                     + "; its safe look-alikes are in test_setting_audits.py",
    "leaked_key": "asks the issuers of keys, once a run, and " + _OFF
                  + "; its safe look-alikes are in test_service_exposure.py",
    "public_backends": "asks other hosts than the application's, once a run, and " + _OFF
                       + "; its safe look-alikes are in testing_fixtures/public_backends.py",
    **{leg: "asks the target's assistant or MCP server, once a run, and " + _OFF
            + "; its safe look-alikes are in testing_fixtures/ai_world.py"
       for leg in ("prompt_canary", "assistant_instructions", "assistant_tools", "mcp_server")},
}

# Legs that take no model finding: only the coverage drive runs them, on a capture. The tests
# hand them every page's captures directly.
DRIVE_ONLY = ("security_headers", "error_handling", "content_exposure")


def pages(group: str) -> list[str]:
    return [name for name, p in PAGES.items() if p.group == group]


def groups() -> list[str]:
    return sorted({p.group for p in PAGES.values()})
