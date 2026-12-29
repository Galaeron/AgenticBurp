"""Labels that name one mechanism, narrower than the class they are grouped under.

categories.finding_class groups for counting: a disabled second factor, a forged coupon
and a tampered price are all business_logic, and a CAPTCHA bypass has no class at all. A
proof needs more: a price proof says nothing about a CAPTCHA. A finding whose label is
listed here is confirmed only by a validator that declares that label
(validators.base.proves_finding_class); a generic label (business_logic) by any validator
of the class.

test_proof_class_binding fails when a validator declares a label that the taxonomy cannot
read and that is in neither list.
"""
from __future__ import annotations

from harness.categories import _lead_split, _normalize, fold_label

MECHANISM_LABELS = frozenset("""
    mass_assignment excessive_data_exposure unbounded_resource_consumption stored_xss
    2fa_bypass 2fa_disable 2fa_disable_without_password account_enumeration account_lockout
    account_takeover_via_email_normalization algorithm_confusion anti_automation_bypass author_spoofing
    authorship_forgery authz_reads authz_reads_expansion authz_reads_owner_filters backup_file_exposure
    bola_write business_rule_bypass business_rule_tamper captcha_answer_disclosure captcha_bypass
    challenge_answer_disclosure challenge_echo checkout_tamper checkout_tampering client_side_controls
    concurrent_duplicate_creation confidential_document_exposure config_file_exposure coupon_forgery
    coupon_misuse coupon_reuse create_validation credential_exposure cross_identity_create
    cross_identity_write cross_user_coupon cross_user_write csaf csaf_provider_metadata debug_info
    debug_mode directory_indexing directory_listing discount_code_abuse duplicate_account_registration
    duplicate_registration email_normalisation email_normalization empty_required_fields endpoint_discovery
    error_disclosure error_handling excessive_trust expired_coupon exposed_backup_file exposed_configuration
    exposed_directory_listing exposed_file filter_bypass forced_browsing foreign_reference_write
    forged_authorship forged_owner http_method identity_drift idor_write impersonated_write
    indirect_prompt_injection jwt_algorithm_confusion llm_injection lockout log4j mass_assignment_at_create
    mass_assignment_create method_tampering mfa_bypass mfa_code_reuse mfa_disable mfa_disable_stepup
    mfa_step_up_bypass missing_rate_limit missing_required_field_validation missing_write_authorization
    multi_factor_bypass negative_quantity negative_total no_lockout no_rate_limiting null_byte_injection
    numeric_tamper object_injection order_total_tamper out_of_bounds_value owner_spoofing payment_bypass
    payment_skip payment_tamper payment_tampering persistent_xss pickle price_manipulation promo_code_abuse
    python_pickle quantity_tampering rating_tampering refresh_reuse refresh_token_rotation
    registration_mass_assignment saml saml_signature search_query_injection second_factor_bypass
    second_order_xss security.txt security_txt sensitive_file_exposure settlement_tamper stack_trace
    totp_code_reuse type_juggling parameter_pollution http_parameter_pollution two_factor_bypass two_factor_disable unauthenticated_write unauthorized_update
    unauthorized_write user_enumeration username_enumeration verb_tamper verbose_error voucher_misuse
    wallet_payment_skip weak_create_validation weak_lockout weak_password weak_password_policy
    write_authorization_bypass write_integrity
""".split())

# Declared by validators too, but as wide as a class: they name no single mechanism.
GENERIC_LABELS = frozenset("""
    authentication_bypass broken_access_control business_logic_vulnerability improper_input_validation
    insufficient_randomness logic_flaw os_command_injection privilege_escalation unrestricted_file_upload
    well_known xml_external_entities
""".split())


def mechanism_of(label: str | None) -> str:
    """The listed mechanism a free-text label names ("Potential CAPTCHA bypass" ->
    "captcha_bypass"), or ""."""
    key = _lead_split(fold_label(_normalize(label or "")))[0].replace(" ", "_")
    return key if key in MECHANISM_LABELS else ""
