"""Catalog rows of the checks beside the application (validators.service_exposure,
validators.leaked_key, validators.setting_audit).

Part of harness.coverage_model_catalog; import CHECK_CATALOG from harness.coverage_model.
"""
from __future__ import annotations

from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import Check, ExternalRef, _outside_application_only

HOST_ROWS: tuple[Check, ...] = (
    # ports and keys (P37). Internal ids: no WSTG row asks a service of the host, or a key's issuer.
    Check("AV-SERVICE-OPEN-01", "Service of the host that answers without a login",
          Phase.ENDPOINT, "service_exposure", _outside_application_only, "service_exposure",
          "Connect to a short list of ports twice, and to one nothing is expected on; ask a known "
          "service one read that needs a login where one is set; confirm when it is carried out twice "
          "and a command that does not exist is refused.",
          "Configuration and deployment",
          external_refs=(
              ExternalRef("CWE", "CWE-306", "https://cwe.mitre.org/data/definitions/306.html",
                          "Missing Authentication for Critical Function"),
              ExternalRef("WSTG", "WSTG-CONF-01",
                          "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/01-Test_Network_Infrastructure_Configuration",
                          "Test Network Infrastructure Configuration"),
          ),
          specific_classes=("service_exposure", "service exposure")),
    Check("AV-KEY-LIVE-01", "Working key of an outside service in an answer",
          Phase.ENDPOINT, "leaked_key", _outside_application_only, "leaked_key",
          "Find keys whose shape names their issuer; where the engagement terms name that issuer, ask "
          "it once whose key it is; confirm when it knows the key and refuses a made-up one.",
          "Information gathering",
          external_refs=(
              ExternalRef("CWE", "CWE-522", "https://cwe.mitre.org/data/definitions/522.html",
                          "Insufficiently Protected Credentials"),
              ExternalRef("WSTG", "WSTG-INFO-05",
                          "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/05-Review_Web_Page_Content_for_Information_Leakage",
                          "Review Webpage Content for Information Leakage"),
          ),
          specific_classes=("leaked_key", "leaked key")),
    # settings of a cloud account, a cluster or a container engine (P41, P42), read with a login of the client's.
    Check("AV-SETTING-01", "Setting of a cloud account or cluster that breaks a rule",
          Phase.ENDPOINT, "insecure_setting", _outside_application_only, "setting_audit",
          "With an account that can only read, compare who it belongs to with the engagement terms, then read "
          "the provider's settings; confirm when a setting breaks its rule in two reads and the provider "
          "refuses the same question with a made-up login.",
          "Configuration and deployment",
          external_refs=(
              ExternalRef("CWE", "CWE-732", "https://cwe.mitre.org/data/definitions/732.html",
                          "Incorrect Permission Assignment for Critical Resource"),
              ExternalRef("WSTG", "WSTG-CONF-11",
                          "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/11-Test_Cloud_Storage",
                          "Test Cloud Storage"),
          ),
          specific_classes=("insecure_setting", "insecure setting")),
)
