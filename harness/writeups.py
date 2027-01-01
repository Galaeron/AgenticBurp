"""Draft write-ups for proven issues, bound to the proof facts.

Read-only; sends no target traffic. A write-up is drafted only for a
PROOF-BOUND issue: one whose export evidence_state is ``confirmed`` and that
links a recorded, executed, non-legacy, harness-reproduced (never
``tool_reported``) proof attempt with verdict ``confirmed`` whose attack
exchange still resolves from the evidence-blob store. Candidates, tool-reported
detections and unverified findings never get one.

Every statement is built from the proof facts (``_proof_facts``):

  - principals: the crossing principal and the owner/entitled principal named
    by the proof's own verdict text, plus the proof case's principal;
  - the object (the attack request's path) and the fields the attack response
    returned (JSON keys, flattened), with those whose values are redacted
    marked sensitive;
  - endpoints: the issue's method + endpoint family and each affected instance;
  - the redacted attack request/response, and the control outcome;
  - reproduction steps from ``evidence_ledger.reproduction_recipe``.

The default draft is a deterministic template (no model call). With
``writeups.model_phrasing`` on, a loopback model may rephrase the impact and the
specific remediation sentences only. ``fact_binding_violations`` rejects any
draft -- template or model -- that names a field, endpoint or principal absent
from the proof; a rejected model draft falls back to the template.

Config (``writeups``; everything SHIPPED OFF):
  export_markdown: attach ``writeup`` {filename, markdown, ...} to each
    proof-bound issue in report_generator.export_issues_for_host (one Markdown
    file per issue; ``write_files`` saves them). Off: the export is unchanged.
  model_phrasing: let the model rephrase (loopback Ollama only).
  model: model name; "" uses agent_defaults.model.
"""
from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

# Generic, uncontroversial, category-keyed remediation starting points.
# Deliberately generic -- these are NOT claims about how this specific
# target's code is structured, just the standard first-line mitigation
# for the category. An analyst should always adapt these to what the
# actual root cause turns out to be.
_REMEDIATION_HINTS: dict[str, str] = {
    "sqli": "Use parameterized queries / prepared statements everywhere user input reaches SQL; never build queries via string concatenation.",
    "xss": "Apply context-aware output encoding at the point of rendering, and adopt a restrictive Content-Security-Policy without 'unsafe-inline'/'unsafe-eval' as defense in depth.",
    "idor": "Enforce object-level authorization checks server-side on every request that accepts a resource identifier -- never rely on an identifier being 'hard to guess' as an access control.",
    "ssrf": "Validate and allowlist destination hosts server-side after DNS resolution (not just the input string), and block requests to internal/link-local address ranges.",
    "auth": "Review session token generation (entropy, rotation on login), cookie attributes (Secure/HttpOnly/SameSite), and CSRF protection on state-changing endpoints.",
    "business_logic": "Add server-side validation of business rules (limits, sequencing, ownership) that doesn't rely on client-side enforcement or UI flow alone.",
    "business_logic_enhanced": "Same as business_logic: enforce workflow/state rules server-side, independent of the order the client happens to call endpoints in.",
    "misconfig": "Review server/framework configuration against current vendor hardening guidance; remove default credentials, debug endpoints, and verbose error output in production.",
    "rate_limit": "Add server-side rate limiting keyed on account/IP/API-key for sensitive or resource-intensive endpoints.",
    "jwt": "Enforce a single expected signing algorithm server-side (reject 'alg: none' and algorithm-confusion attempts), and validate signatures on every request.",
    "xxe": "Disable external entity resolution and DTD processing in the XML parser configuration.",
    "csrf": "Require a per-session, unpredictable CSRF token on all state-changing requests, validated server-side.",
    "file_upload": "Validate file type by content (not extension/Content-Type alone), store uploads outside the web root, and serve them without execute permissions.",
    "nosql": "Validate and sanitize input types before passing to NoSQL query operators; reject operator-shaped input ($ne, $gt, etc.) from untrusted fields.",
    "command_injection": "Avoid shell invocation with user-controlled input entirely; use parameterized subprocess APIs and strict allowlisting if shell use is unavoidable.",
    "ssti": "Avoid passing user input directly into template rendering; use a logic-less template engine or sandbox template execution.",
    "open_redirect": "Validate redirect targets against an allowlist of known-safe destinations rather than accepting arbitrary URLs.",
    "path_traversal": "Resolve user-supplied paths against a fixed base directory and reject any that escape it (canonicalize, then verify the prefix); never pass raw filenames to filesystem APIs.",
    "info_disclosure": "Remove verbose error messages, stack traces, and internal identifiers from responses served to end users.",
    "cors": "Set Access-Control-Allow-Origin to a specific, validated origin allowlist -- never reflect Origin unconditionally, especially alongside Access-Control-Allow-Credentials.",
    "recon": "Remove or restrict access to discovery-relevant files/endpoints (.git, .env, API docs) not intended for public access.",
    "http_request_smuggling": "Ensure front-end and back-end servers agree on request framing (Content-Length vs. Transfer-Encoding); prefer HTTP/2 end-to-end where possible.",
    "web_cache_poisoning": "Include all inputs that affect the response (headers, params) in the cache key, or strip/normalize unkeyed inputs before the origin processes them.",
    "oauth": "Enforce exact-match redirect_uri validation, require state on every authorization request, and require PKCE for public clients.",
    "subdomain_takeover": "Remove the dangling DNS record, or claim the resource on the third-party provider before an attacker does.",
    "crypto": "Enforce HTTPS with HSTS, set Secure/HttpOnly/SameSite on session cookies, and disable deprecated TLS versions/ciphers.",
    "csp": "Add a restrictive Content-Security-Policy (no unsafe-inline/unsafe-eval) and frame-ancestors/X-Frame-Options to prevent framing.",
    "header_injection": "Strip or encode CR/LF characters from any user input before it reaches a response header or outbound email header.",
    "api_security": "Apply an explicit allowlist of bindable fields on create/update endpoints, and cap page-size/limit parameters server-side.",
    "websocket": "Validate the Origin header on the WebSocket handshake server-side, and apply the same per-resource authorization checks to WebSocket messages as to equivalent REST endpoints.",
    "race_condition": "Wrap the check-then-act sequence in a database transaction or distributed lock so concurrent requests can't both pass the check before either commits.",
    "deserialization": "Avoid deserializing untrusted data with a format that carries type information (Java serialization, pickle, etc.); use a data-only format (JSON) instead, or a strict allowlist deserializer.",
    "session_fixation": "Issue a new session identifier immediately after successful authentication; never continue using a pre-login session ID.",
    "session_timeout": "Invalidate the session server-side on logout (not just client-side cookie clearing), and enforce an absolute/idle session timeout.",
    "session_after_password_change": "Revoke every session and token of an account when its password changes (keep a per-account token generation or issued-at floor and reject tokens issued before the change).",
    "jndi_injection": "Upgrade Log4j to 2.17.1 or later (or remove the JndiLookup class) and never evaluate lookups in logged or user-supplied text; disable JNDI lookups in any expression or logging library that offers them.",
    "saml_signature_bypass": "Verify the XML signature of every SAML Response or Assertion against the IdP's configured certificate before reading it, reject unsigned messages, and read the subject only from the element the verified signature covers.",
    "header_identity_trust": "Never take the caller's identity, tenant or role from a client-settable request header: derive it from the verified session or token, and have the gateway strip X-User-Id, X-Forwarded-User, X-Remote-User and similar headers from every inbound request before setting its own.",
    "account_identity_confusion": "Canonicalise an email address once, at one place (case, Unicode compatibility form, IDNA, trailing dot), store the canonical form under a unique constraint, and look up accounts for login, reset and session binding by that same canonical form; refuse a registration whose canonical form already exists instead of updating that account.",
    "ldap_injection": "Never build LDAP filters by string concatenation: escape every user value with RFC 4515 filter escaping (\\2a, \\28, \\29, \\5c, \\00) or use the directory library's filter builder, and enforce authorization outside the filter.",
    "xpath_injection": "Never concatenate user input into XPath expressions: use parameterised XPath (variable resolvers / precompiled expressions with bound variables) or select in code, and validate the value against an allowlist.",
    "query_language_injection": "Never splice user values into query-language expressions (JSONPath, JMESPath, OData $filter, Lucene, Cypher): use bound parameters or a query-builder API, map user options to server-owned predicates, escape values for the grammar when no binding exists, and enforce authorization outside the search expression.",
    "otp_reuse": "Mark a one-time code used in the same transaction that accepts it (store the last accepted TOTP step per account and refuse any code from that step or an earlier one), so a code completes the second factor once, also under concurrent submissions.",
    "refresh_token_reuse": "Rotate refresh tokens atomically (a compare-and-swap on the stored token) and treat a rotated token presented again as theft: refuse it and revoke the whole token family, as the OAuth 2.0 Security BCP describes.",
    "code_eval": "Never pass user input to eval, exec, new Function, instance_eval or assert: parse the few operations the feature needs with a small parser of your own or a closed expression library, and look names up in a fixed table.",
    "argument_injection": "End the options before a user's value (`--` where the program knows it), refuse values that start with a dash, pass arguments as a list without a shell, and prefer a library to a command-line program.",
    "page_directive_injection": "Encode user input for HTML before it is written into a page, turn off server-side includes where they are not needed (at least exec and includes by address), and let the cache process edge-side includes only on responses the origin marks for it.",
    "oauth_redirect_address": "Compare redirect_uri with the client's registered addresses character by character (a loopback client may choose its port), refuse a request that names it twice, and never redirect to an address that did not match.",
    "oauth_pkce_bypass": "Bind every code to its code_challenge: refuse a redemption without the matching code_verifier, refuse a verifier for a code that had no challenge, require a challenge from public clients, and accept only S256.",
    "oauth_code_replay": "Mark a code as used in the same transaction that redeems it, refuse it the second time, and revoke the tokens the first redemption gave (RFC 6749, 4.1.2).",
    "oauth_code_binding": "Store the client and the redirect_uri with the code, and refuse a redemption by another client or with another redirect_uri (RFC 6749, 4.1.3).",
    "oauth_account_link": "Tie the callback to the session that began the flow with a state, nonce or PKCE value kept in that session, and ask the user before a login is linked to an account.",
    "reset_link_poisoning": "Build the link in a reset mail from a host name in the application's configuration, never from the request's Host or forwarding headers, and accept only known host names.",
    "reset_token_reuse": "Delete a reset token in the same transaction that sets the password with it.",
    "reset_account_swap": "Take the account from the stored token alone; ignore or refuse a user name, address or id in the request that sets the password.",
    "reset_without_token": "Refuse to set a password unless the request carries a token that is stored, unexpired and not empty, and compare it in full.",
    "reset_token_outlives_change": "End every open reset token of an account whenever its password or address changes.",
    "mail_header_injection": "Refuse line breaks in every value that becomes part of a mail header, and build mails with a library that sets headers one by one.",
    "mail_command_injection": "Refuse line breaks and control characters in folder names, message numbers and search words, and send them to the mail server as quoted strings or literals through a library.",
    "formula_injection": "Write exported values as text: put an apostrophe in front of a value that starts with =, +, -, @, a tab or a carriage return, and set the cell type to text in XLSX files.",
    "padding_oracle": "Use authenticated encryption (AES-GCM, or an HMAC over IV and ciphertext that is checked first) and give one answer to every value that fails.",
    "parser_disagreement": "Refuse a request that can be read in two ways (a JSON name twice, two Content-Type headers, a path with dot segments or encoded slashes) before access is decided, and check access in the application on the very value it uses.",
    "pseudo_header_bypass": "Refuse HTTP/2 requests whose pseudo-headers are repeated, malformed or differ from Host at the front server, and check access in the application itself.",
    "weak_cipher": "Use authenticated encryption (AES-GCM) with a new random nonce for each value, and an HMAC with a secret key in place of a plain hash.",
    "format_string": "Pass user input as an argument of a fixed format (`printf(\"%s\", value)`), never as the format itself.",
    "two_kind_upload": "Choose the stored name and the served Content-Type from the type the server found, never from the uploaded name; send X-Content-Type-Options: nosniff, and serve uploads from an origin of their own.",
    "active_upload": "Store uploads outside the web root or on an origin of their own where nothing is run, give each a stored name and ending the server chose, and accept only the types the page needs.",
    "file_tool_fetch": "Turn off network access and external references in the picture tool (for librsvg and ImageMagick by policy), run it in a sandbox without a network, or refuse SVG.",
    "cloud_metadata_read": "Refuse link-local addresses in the fetcher, judged on the address that is really called, and require the token step of the metadata service.",
    "internal_service_reach": "Fetch only from a fixed list of hosts, and refuse loopback and private addresses, judged on the address that is really called.",
    "fetch_protocol_reach": "Allow http and https only in the fetcher, for redirects as well.",
    "fetch_filter_bypass": "Resolve the name first, judge the numeric address, call exactly that address, and judge every redirect again.",
    "soap_action_mismatch": "Authorise the operation that the body names, at the place that carries it out, and refuse a request whose SOAPAction names another.",
    "xml_value_injection": "Build XML with a library that escapes text, never by joining strings, and check the document against a schema.",
    "stream_event_injection": "Write each line of a value as a data: line of its own, or encode the data as JSON, and take carriage returns and line feeds out of event types and ids.",
    "remote_file_inclusion": "Choose the page from a fixed list on the server, never from the value itself, and set allow_url_include and allow_url_fopen to Off.",
    "photo_location": "Remove the metadata of every uploaded picture (EXIF, XMP, IPTC) before it is stored or shown, for instance by encoding it again.",
    "upload_server_settings": "Give every stored upload a name of the application's own, keep uploads out of the folders the web server serves, and switch per-folder settings off (AllowOverride None on Apache).",
    "archive_path_traversal": "Resolve the full path of every entry before writing it and refuse the archive when one lies outside the target folder; refuse links.",
    "h2_downgrade_smuggling": "Speak HTTP/2 to the server behind as well, or drop content-length and transfer-encoding and refuse line breaks when a request is rewritten to HTTP/1.1.",
    "ignored_length_smuggling": "Make every address read or refuse the body of a request, and close the connection when a body was not read.",
    "request_capture": "Make both servers cut a request in the same place, and do not share a connection to the server behind between clients until they do.",
    "upload_race": "Store an upload where it is not served, judge it there, and move it only after it passed.",
    "oauth_scope_upgrade": "Take the scope of a token from what the user agreed to, which is stored with the code, and never from the token request.",
    "session_puzzling": "Keep what a visitor typed in a variable of its own, never in the one that says who is signed in, and check on every page that the login itself was finished.",
    "parallel_sessions": "End the older sessions of an account when it signs in again, or show the user the open sessions with a way to end them.",
    "computable_identifier": "Check on every read that the caller may see the object; use random identifiers (UUID version 4) where an address must not be guessed.",
    "lookalike_account": "Bring a name to one form before it is stored and compared (NFKC, no invisible characters, no outer blanks), refuse names that mix alphabets, and compare new names with the skeleton of the existing ones (Unicode TS 39).",
    "default_credentials": "Change the vendor's default password now, and refuse to start or to sign in with it until it has been changed.",
    "guessable_password": "Change this password, refuse known and derived passwords when one is set, and add a second factor.",
    "captcha_bypass": "Verify every answer with the captcha's service on the server, for the right action and host, accept each answer once, and refuse the request when the check fails or cannot be made.",
    "passkey_bypass": "Use a maintained WebAuthn library and let it check the challenge (stored, used once), the origin, the RP ID hash, the user verification flag, the signature and that the credential belongs to the account.",
    "type_confusion": "Validate the type of every JSON value against a schema before any check or lookup reads it, answer 400 to any other type, compare with a strict comparison, and pass the validated value on, never the raw one.",
    "repeated_parameter": "Refuse a request that carries one parameter name more than once (or read it in one place only) and pass the very value that was checked on to the code that uses it, so a gateway and the application cannot read different ones.",
    "service_exposure": "Set a login on the service, bind it to the inner network, and let the firewall pass only the hosts that need it. The finding names the port.",
    "leaked_key": "Revoke the key at its issuer first, then take it out of the page or script, and read the issuer's log for uses that are not yours. A key a browser needs should carry only the rights a visitor may have.",
    "system_prompt_leak": "Keep nothing in the assistant's instructions that a visitor may not read: no key, no address of an inner service, no rule that only holds while it is unknown. A sentence that forbids the model to repeat them does not keep them.",
    "document_instruction": "Give the model documents of others as marked data, not as instructions, let no text decide which tool is called or with what, and ask the person before anything is changed or sent. Show who wrote what the answer rests on.",
    "assistant_tool_call": "Let every tool check the rights of the person who asks, with that person's own session, and not those of the assistant. A tool that opens addresses needs a list of allowed hosts and no way into the inner network.",
    "mcp_exposure": "Ask for a login before the handshake of the MCP server and check it on every message, the lists included. Give each caller only the tools that account may use.",
    "insecure_setting": "Change the setting as the finding's rule says, in the place that makes it (a template or policy), so that it does not come back. Then look in the provider's log for uses of the opening.",
    "platform_exposure": "Switch the named debug page, console or description off in production, or put it behind the login. The finding names the setting. Change every key that was in a readable file.",
    "public_backend_exposure": "Limit every table, collection, path and bucket the browser can reach to its rows' owner on the provider's side: row level security with a policy per operation (Supabase), security rules that compare the owner field with the caller's id (Firebase), or a bucket policy without public read and signed links for private files. A public key protects nothing by itself.",
    "workflow_circumvention": "Enforce every workflow transition server-side from the object's stored state: check that each prerequisite step (payment, approval, verification) is complete, that a once-only step has not already run (an idempotency key or a state check inside the same transaction), and that the caller owns the object, before the transition is applied.",
    "lost_update": "Enforce the version on every update: require If-Match (answer 428 when it is missing) or the version field, compare it with the stored version inside the same transaction as the write (UPDATE ... WHERE id = ? AND version = ?), answer 412 or 409 when it does not match, and bump the version on every successful write.",
    "prototype_pollution": "Never merge client JSON into objects with a recursive merge that follows __proto__, constructor or prototype keys: drop those keys, merge into Object.create(null) or a Map, validate against a schema, and consider Object.freeze(Object.prototype) at startup.",
    "session_id_in_url": "Carry the session id only in a cookie (HttpOnly, Secure, SameSite); turn off URL rewriting (e.g. ;jsessionid= or ?PHPSESSID=) and refuse a session id presented in the URL.",
    "session_expiry": "Give every session token an expiry: set an exp claim on issued JWTs (with a short lifetime and a refresh flow), and reject tokens without one server-side.",
    "reset_token": "Generate password-reset/session tokens from a cryptographically secure RNG with at least 128 bits of entropy; never derive them from a timestamp, user id, email, or a sequential counter, and expire them after a short single use.",
    "dom_xss": "Never pass client-side sources (location.hash/.search, document.referrer, postMessage data) into a dangerous sink (innerHTML, document.write, eval, jQuery .html()); use textContent or a sanitizer (e.g. DOMPurify) and treat all URL/DOM input as untrusted in client JS.",
    "web_messaging": "In every message handler compare event.origin with the exact origins that may write (===, never includes, endsWith or a loose pattern) before reading event.data, write message data with textContent only, and answer with postMessage(data, <that exact origin>), never '*'.",
    "client_request_path": "Encode every address part with encodeURIComponent before it goes into the path of a request the page sends, and accept only the expected form (an id, a known name); on the server require a CSRF token bound to the action, not only to the session.",
    "client_template_injection": "Never let request data become part of a template the browser compiles: keep it out of the markup inside the library's root element, or mark that element v-pre / ng-non-bindable, and pass the value as data (text binding).",
    "client_prototype_pollution": "Parse the address with URLSearchParams into a Map or an object made with Object.create(null), drop the keys __proto__, constructor and prototype wherever nested names are built, and freeze Object.prototype where the page allows it.",
    "dom_clobbering": "Declare every variable the script reads (const, or a module) instead of reading window.<name> with a fallback, check its type before use, and let the sanitizer remove or prefix id and name attributes.",
    "html_injection": "Write request data with textContent; where markup must be allowed, use a sanitizer with a short list of elements that leaves out form, button, input, iframe and style, and send a Content-Security-Policy with form-action and style-src.",
    "framed_action": "Send Content-Security-Policy: frame-ancestors 'self' (or the exact sites that may embed the page) on every page that acts for a signed-in user, and set the session cookie SameSite=Lax or Strict so that a frame of another site is not signed in. A script that breaks out of frames is no protection.",
    "script_inclusion": "Do not put the user's data into an address a script tag can load: answer with JSON as application/json with X-Content-Type-Options: nosniff, drop JSONP callbacks, require a header only the own site can set, and set the session cookie SameSite=Lax or Strict. Cross-Origin-Resource-Policy: same-origin stops the load itself.",
    "cross_site_leak": "Set the session cookie SameSite=Lax or Strict, refuse cross-site loads by Sec-Fetch-Site, send Cross-Origin-Opener-Policy: same-origin and frame-ancestors 'self', and answer alike (status, frames, redirects) whether or not the visitor may see the object.",
    "stored_credential": "Keep the login in a cookie with HttpOnly, Secure and SameSite, which no script can read, instead of localStorage, IndexedDB or Cache Storage. Where a token has to be in the page, keep it in memory, make it short-lived, and bind the refresh token to a key the page cannot export.",
    "credential_kept_after_logout": "On logout end the session on the server, so that every token it gave out is refused from then on, and clear the browser's stores as well (Clear-Site-Data: \"storage\", \"cookies\", \"cache\").",
    "cached_account_page": "Send Cache-Control: no-store with every page that shows data of an account, and Clear-Site-Data: \"cache\" with the answer to the logout.",
    "script_policy_gap": "Use a script policy with a fresh nonce for every answer and 'strict-dynamic', set base-uri 'none', and take out wildcards, data: and hosts that serve JSONP. A trusted script must not take the address of another script from the page. Fix the place where the parameter comes back as markup first: the policy is the second line of defence.",
    "service_worker_script": "Register the service worker from one fixed address, take nothing from the page's address into it, and let the worker import only fixed scripts of its own site. Answer JSONP callbacks with a plain function name only, and refuse requests with the header Service-Worker: script on every other address.",
    "toctou": "Make the authorization check and the state change atomic: perform the privilege/ownership check inside the same transaction (or under a row/advisory lock) that commits the write, so two interleaved requests cannot both pass the check before either commits.",
    "graphql": "Disable introspection in production, and enforce field-level authorization independent of the overall query being otherwise valid.",
    "insecure_transport": "Serve the application only over HTTPS: redirect plain HTTP, send Strict-Transport-Security, and never accept credentials or tokens over cleartext.",
    "missing_headers": "Set the standard security response headers host-wide (Content-Security-Policy, X-Content-Type-Options, frame-ancestors/X-Frame-Options, Referrer-Policy, HSTS on HTTPS).",
    "bfla": "Enforce function-level authorization server-side on every privileged route and method (deny by default, check the caller's role), independent of what the UI exposes.",
    "supply_chain": "Pin dependency versions, monitor for disclosed advisories against them, and remove exposed manifests/lockfiles from public access.",
}

_DEFAULT_REMEDIATION = ("Review the specific mechanism described in the evidence above and apply the "
                         "standard mitigation for this vulnerability class; no category-specific "
                         "guidance is available for this one yet.")


def _remediation_for(vulnerability_class: str) -> str:
    return _REMEDIATION_HINTS.get(vulnerability_class, _DEFAULT_REMEDIATION)


TEMPLATE = "template"
MODEL = "model"

_BASELINE, _ATTACK, _CONTROL = "baseline", "attack", "control"
_MAX_BODY = 2000
_MAX_FIELDS = 25


def settings(config) -> dict:
    """writeups.{export_markdown, model_phrasing, model} from typed settings, a
    LoadedConfig or a config dict (merged over config.yaml's values and parsed
    strictly: a misspelt or wrong-typed key raises ConfigError)."""
    from harness import config_model
    raw = config_model.settings_from(config).writeups
    return {"export_markdown": raw.export_markdown, "model_phrasing": raw.model_phrasing,
            "model": raw.model}


# --------------------------------------------------------------------------- #
# Proof facts
# --------------------------------------------------------------------------- #

# The harness's own validator verdict phrasings (cross_identity_validator), not
# anything application-specific: who crossed, and who was entitled.
_ACTOR_PATTERNS = (re.compile(r"Cross-identity \(([^)\s]+)\)"),
                   re.compile(r"does not entitle (?:the source principal )?'([^']+)'"),
                   re.compile(r"non-privileged identity '([^']+)'"),
                   re.compile(r"does not include '([^']+)'"))
_OWNER_PATTERNS = (re.compile(r"entitled principal '([^']+)'"),)
# Who the captured session belongs to, when the verdict says so.
_CAPTURED_BY_PATTERNS = (re.compile(r"the captured read by '([^']+)'"),)

# A captured session is a session reference ("captured") or an opaque captured
# auth context ("captured:<digest>"), never a principal. A write-up names the
# principal behind it when the run maps it to one, and this label otherwise.
UNMAPPED_CAPTURED = "a captured session (unmapped)"
_CAPTURED_LABEL = re.compile(r"^captured(?::[0-9a-f]+)?$")


def _is_captured(label: str) -> bool:
    return bool(_CAPTURED_LABEL.match(label or ""))


def _attributed_principal(captured_id: str, engagement_id: str) -> str:
    """The analyst-attributed principal of an opaque captured auth context: the
    one principal_ref every current attribution of its observations names, or ''."""
    from harness import store
    if not captured_id.startswith("captured:"):
        return ""
    conn = store._connect()
    try:
        rows = conn.execute(
            "SELECT a.principal_ref FROM observation_attributions a JOIN exchange_observations o "
            "ON o.observation_id = a.observation_id WHERE o.captured_principal_id = ? "
            "AND o.engagement_id = ? AND a.revision = (SELECT MAX(b.revision) FROM "
            "observation_attributions b WHERE b.observation_id = a.observation_id)",
            (captured_id, engagement_id or "")).fetchall()
    except Exception:  # boundary: write-up is a convenience; never break the export
        return ""
    finally:
        conn.close()
    names = {r[0] for r in rows}
    return next(iter(names)) if len(names) == 1 and next(iter(names)) else ""


def _name_captured(label: str, *, texts, engagement_id: str, captured_principal: str | None) -> str:
    """`label` itself unless it is a captured session; then the principal the run
    maps it to, or UNMAPPED_CAPTURED."""
    if not _is_captured(label):
        return label
    named = _first(_CAPTURED_BY_PATTERNS, texts)
    if named and not _is_captured(named):
        return named
    context = label if label != "captured" else (captured_principal or "")
    return _attributed_principal(context, engagement_id) or UNMAPPED_CAPTURED


def _first(patterns, texts) -> str:
    for text in texts:
        for pat in patterns:
            m = pat.search(text or "")
            if m:
                return m.group(1)
    return ""


def _path_of(url: str) -> str:
    try:
        return urlsplit(url or "").path or "/"
    except ValueError:
        return "/"


def _load_blob(sha: str, conn) -> dict | None:
    from harness import store
    # One verified read: bytes come back only when they still hash to `sha`.
    data = store.get_evidence_blob(sha, conn=conn) if sha else None
    if data is None:
        return None
    try:
        doc = json.loads(data)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def _render_response(doc: dict) -> str:
    from harness import issues, security
    headers = {str(k): issues.redact(str(v))
               for k, v in security.redact_headers(dict(doc.get("headers") or {})).items()}
    body = doc.get("body")
    body = "" if body is None else issues.redact(str(security.redact_secrets_in_body(body)))
    truncated = len(body) > _MAX_BODY
    lines = [f"HTTP/1.1 {doc.get('status')}"] + [f"{k}: {v}" for k, v in headers.items()]
    return "\n".join(lines) + "\n\n" + body[:_MAX_BODY] + ("\n[... truncated]" if truncated else "")


def _flatten_keys(value, prefix: str = "", out: dict | None = None) -> dict:
    out = {} if out is None else out
    if isinstance(value, dict):
        for k, v in value.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)) and v:
                _flatten_keys(v, key, out)
            elif key not in out or (_is_redacted(v) and not _is_redacted(out[key])):
                out[key] = v          # one record with a real secret outweighs an empty one
    elif isinstance(value, list):
        for item in value[:3]:
            _flatten_keys(item, prefix, out)
    return out


def _response_fields(doc: dict | None) -> dict:
    """Top-level-and-nested JSON keys of a (redacted) response body -> value."""
    if not doc:
        return {}
    from harness import security
    body = doc.get("body")
    try:
        parsed = json.loads(security.redact_secrets_in_body(body)) if isinstance(body, str) else body
    except (TypeError, ValueError):
        return {}
    return _flatten_keys(parsed) if isinstance(parsed, (dict, list)) else {}


def _received_fields(attack_fields: dict, base_fields: dict) -> list[str]:
    """The fields the attack received: those equal to the baseline's when any are, less the
    secret-named ones that held no secret."""
    shared = [k for k, v in attack_fields.items() if k in base_fields and base_fields[k] == v]
    return [k for k in shared or attack_fields if _discloses(k, attack_fields[k])][:_MAX_FIELDS]


def _is_redacted(value) -> bool:
    """A secret stood here: not null, empty or a placeholder (security.withheld_value)."""
    from harness import security
    return isinstance(value, str) and "REDACTED" in value.upper() and value != security.SECRET_STAND_IN


def _discloses(name: str, value) -> bool:
    """False for a secret-named field that came back without a secret in it."""
    from harness import security
    return _is_redacted(value) or not (security._is_secret_field_name(name.rsplit(".", 1)[-1])
                                       and (value is None or value in ("", security.SECRET_STAND_IN)))


def _executions(refs: list[str], *, engagement_id: str, captured_principal: str | None) -> dict:
    """artifact_id -> (ref, index-in-ref, event data) for every persisted send."""
    from harness import store
    events = store.ledger_events_for_many(refs, engagement_id=engagement_id or None,
                                          captured_principal=captured_principal)
    out = {}
    for ref in refs:
        executions = [e for e in events.get(ref, []) if e.get("event_type") == "execution"]
        for i, event in enumerate(executions):
            data = event.get("data") or {}
            if data.get("artifact_id"):
                out.setdefault(data["artifact_id"], (ref, i, data))
    return out


def _proof_for(export: dict, proofs_by_case: dict) -> dict | None:
    from harness.evidence import is_tool_reported
    for ref in export.get("proof_references") or []:
        if ref.get("verdict") != "confirmed" or not ref.get("proof_id"):
            continue
        attempts = proofs_by_case.get(ref.get("case_id")) or []
        attempts = [attempts] if isinstance(attempts, dict) else attempts
        for p in attempts:
            if (p.get("proof_id") == ref["proof_id"] and p.get("verdict") == "confirmed"
                    and p.get("executed") and not p.get("legacy") and not is_tool_reported(p)
                    and p.get("attack_artifact_id")):
                return p
    return None


def proof_bound(export: dict, proofs_by_case: dict | None) -> dict | None:
    """The confirmed proof attempt backing `export`, or None (not proof-bound)."""
    if export.get("evidence_state") != "confirmed" or not export.get("confirmed"):
        return None
    return _proof_for(export, proofs_by_case or {})


@dataclass(frozen=True)
class _ProofScope:
    """Which ledger rows one write-up reads: the case's refs, in one engagement and capture."""
    refs: list[str]
    engagement_id: str
    captured_principal: str | None


def _proof_facts(export: dict, proof: dict, *, engagement_id: str = "",
                 captured_principal: str | None = None) -> dict | None:
    """Everything a write-up may state, read from the proof and its artifacts.
    None when the attack exchange no longer resolves (then it is not proof-bound)."""
    from harness import issues
    from harness.leads import _redacted_request
    case = proof.get("case") or {}
    case_id, finding_ref = case.get("case_id") or "", case.get("finding_ref") or ""
    scope = _ProofScope(refs=[r for r in dict.fromkeys([case_id, finding_ref]) if r],
                        engagement_id=engagement_id, captured_principal=captured_principal)
    sends = _executions(scope.refs, engagement_id=engagement_id, captured_principal=captured_principal)
    roles = _proof_roles(proof)
    legs = _proof_legs(roles, sends)
    if not legs[_ATTACK]:
        return None
    attack = legs[_ATTACK][0]
    baseline = legs[_BASELINE][0] if legs[_BASELINE] else None

    actor, owner, case_principal = _proof_people(proof, case, scope)
    principals = {p for p in (actor, owner, case_principal) if p}

    attack_fields = _response_fields(attack["response"])
    base_fields = _response_fields(baseline["response"]) if baseline else {}
    fields = _received_fields(attack_fields, base_fields)
    sensitive = [k for k in fields if _is_redacted(attack_fields.get(k))]
    parameter = export.get("affected_input") or ""
    parameter = "" if parameter.startswith("(") else parameter

    method = (attack["request"].get("method") or export.get("method") or "GET").upper()
    attack_url = issues.redact_url(attack["request"]["url"])
    object_path = _path_of(attack_url)
    endpoint_family = export.get("endpoint_family") or object_path
    endpoints = _leg_endpoints(export, method, object_path, endpoint_family, legs)
    host = export.get("host") or ""

    controls = [{"status": c["response"].get("status"),
                 "principal": "unauthenticated" if not (c["request"].get("headers") or {}) else ""}
                for c in legs[_CONTROL]]

    steps = _proof_steps(scope, sends, roles)
    for step in steps:
        endpoints.add(((step.get("method") or "GET").upper(),
                       _path_of(issues.redact_url(str(step["request"])))))

    return {
        "issue_id": export.get("issue_id") or "", "proof_id": proof.get("proof_id") or "",
        "case_id": case_id, "validator": proof.get("validator") or "",
        "vulnerability_class": export.get("vulnerability_class") or "",
        "severity": export.get("severity") or "", "host": host,
        "method": method, "endpoint_family": endpoint_family, "object": object_path,
        "paths": sorted({p for _m, p in endpoints}),
        "endpoints": sorted(f"{m} {p}" for m, p in endpoints), "instances": export.get("affected_instances") or [],
        "attack_url": attack_url, "actor": actor, "owner": owner,
        "principals": sorted(principals), "fields": fields, "sensitive_fields": sensitive,
        "parameter": parameter, "controls": controls,
        "attack_status": attack["response"].get("status"),
        "baseline_status": baseline["response"].get("status") if baseline else None,
        "observed": issues.redact(proof.get("observed_result") or "")[:600],
        "request_raw": _redacted_request(
            method, attack["request"]["url"], attack["request"].get("headers"),
            attack["request"].get("body"), source="proof_attack",
            source_ref=attack["artifact_id"], truncated=False)["raw"].replace("\r\n", "\n"),
        "response_raw": _render_response(attack["response"]),
        "steps": steps,
    }


def _proof_roles(proof: dict) -> dict:
    """artifact id -> its proof role (attack, baseline, control)."""
    roles = {proof.get("attack_artifact_id"): _ATTACK}
    if proof.get("baseline_artifact_id"):
        roles[proof["baseline_artifact_id"]] = _BASELINE
    for cid in proof.get("control_artifact_ids") or []:
        roles[cid] = _CONTROL
    return roles


def _proof_legs(roles: dict, sends: dict) -> dict[str, list[dict]]:
    """The proof's legs by role: each a resolved request and response from the ledger blobs."""
    from harness import store
    conn = store._connect()
    try:
        legs: dict[str, list[dict]] = {_BASELINE: [], _ATTACK: [], _CONTROL: []}
        for artifact_id, role in roles.items():
            if artifact_id not in sends:
                continue
            data = sends[artifact_id][2]
            req = _load_blob(data.get("request_blob") or "", conn)
            resp = _load_blob(data.get("response_blob") or "", conn)
            if not req or not resp or not req.get("url"):
                continue
            legs[role].append({"artifact_id": artifact_id, "request": req, "response": resp})
    finally:
        conn.close()
    return legs


def _proof_people(proof: dict, case: dict, scope: _ProofScope) -> tuple[str, str, str]:
    """(actor, owner, case principal), each named from the captured identities."""
    from harness import store
    # Verdict text the proof itself recorded (observed_result) and the ledger's
    # VALIDATION_DECISION evidence for the same case.
    texts = [proof.get("observed_result") or ""]
    for ref in scope.refs:
        for e in store.ledger_events_for(ref, engagement_id=scope.engagement_id or None,
                                         captured_principal=scope.captured_principal):
            if e.get("event_type") == "validation_decision":
                texts.append(str((e.get("data") or {}).get("evidence") or ""))

    def name(label: str) -> str:
        return _name_captured(label, texts=texts, engagement_id=scope.engagement_id,
                              captured_principal=scope.captured_principal) if label else ""
    case_principal = name(case.get("principal_id") or "")
    actor = name(_first(_ACTOR_PATTERNS, texts))
    owner = name(_first(_OWNER_PATTERNS, texts)) or case_principal
    if owner == actor:
        owner = ""
    return actor, owner, case_principal


def _leg_endpoints(export: dict, method: str, object_path: str, endpoint_family: str,
                   legs: dict[str, list[dict]]) -> set[tuple[str, str]]:
    """(method, path) of the object, its family, the affected instances and every leg."""
    from harness import issues
    instances = [_path_of(u) for u in export.get("affected_instances") or []]
    endpoints = {(method, p) for p in (object_path, endpoint_family, *instances)}
    for leg in legs[_BASELINE] + legs[_ATTACK] + legs[_CONTROL]:
        endpoints.add(((leg["request"].get("method") or "GET").upper(),
                       _path_of(issues.redact_url(leg["request"]["url"]))))
    return endpoints


def _proof_steps(scope: _ProofScope, sends: dict, roles: dict) -> list[dict]:
    """Reproduction recipe steps, each labelled with its proof role by matching
    the ledger execution it was built from (same ref, same order)."""
    from harness import evidence_ledger
    by_position = {(ref, i): roles.get(aid) for aid, (ref, i, _d) in sends.items()}
    steps: list[dict] = []
    for ref in scope.refs:
        try:
            recipe = evidence_ledger.reproduction_recipe_persisted(
                ref, engagement_id=scope.engagement_id or None,
                captured_principal=scope.captured_principal)
        except Exception:  # boundary: write-up is a convenience; never break the export
            continue
        for i, step in enumerate(recipe.get("steps") or []):
            if step.get("request"):
                steps.append({**step, "role": by_position.get((ref, i)) or ""})
        if steps:
            break
    return steps


# --------------------------------------------------------------------------- #
# Template
# --------------------------------------------------------------------------- #

_ACCESS_KEYS = ("idor", "bola", "bfla", "access control", "access_control", "authorization",
                "authz", "privilege", "horizontal", "vertical", "tenant", "ownership")
# (class keys, the missing check, what a successful exploit enables) -- generic per family.
_CHECKS = (
    (("ldap",), "LDAP filter escaping (RFC 4515) of {target} before it is placed in a filter",
     "match directory entries, or pass a login filter, that the input should not select"),
    (("xpath",), "parameterized XPath variables for {target}, never string concatenation",
     "read or match XML nodes the query should not select"),
    (("sql", "sqli"), "parameterized queries: bind {target} as data, never as SQL text",
     "read or alter database records through the injected input"),
    (("nosql",), "type and operator validation of {target} before it reaches the query",
     "widen the query to records or logins it should not match"),
    (("xss", "cross-site scripting", "html injection"),
     "context-aware output encoding of {target} where the response renders it",
     "run script in another user's session on this origin"),
    (("ssti", "template"), "keeping {target} out of template source (render it as data)",
     "evaluate expressions on the server"),
    (("command", "rce", "os injection"), "never passing {target} to a shell (fixed argv, allow-list)",
     "run commands on the server"),
    (("ssrf", "server-side request"), "an allow-list of destinations for {target}",
     "make the server send requests to internal or chosen hosts"),
    (("traversal", "lfi", "file inclusion"), "canonicalizing {target} and confining it to the allowed directory",
     "read files outside the intended directory"),
    (("redirect",), "an allow-list of redirect targets for {target}",
     "send users to an attacker-chosen site from a trusted link"),
    (("csrf",), "an anti-CSRF token or same-site check on the state-changing request",
     "make a signed-in user perform the action unknowingly"),
    (("mass assignment", "mass_assignment", "overposting"), "an allow-list of client-writable fields",
     "set fields the client should not control"),
)


def _code(x) -> str:
    # The unmapped-captured label is prose, not a principal name to quote.
    return x if x == UNMAPPED_CAPTURED else f"`{x}`"


def _object_of(owner: str) -> str:
    """'`alice`'s object', or for the unmapped captured label 'an object of a
    captured session (unmapped)'."""
    if owner == UNMAPPED_CAPTURED:
        return f"an object of {UNMAPPED_CAPTURED}"
    return f"{_code(owner)}'s object"


def _join(items) -> str:
    items = [_code(i) for i in items]
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _is_access(facts: dict) -> bool:
    lowered = (facts["vulnerability_class"] or "").lower()
    return facts["validator"] == "cross_identity" or any(k in lowered for k in _ACCESS_KEYS)


def _is_function_level(facts: dict) -> bool:
    lowered = (facts["vulnerability_class"] + " " + facts["observed"]).lower()
    return "function-level" in lowered or "bfla" in lowered or "function level" in lowered


def _control_phrase(facts: dict) -> str:
    denied = [c for c in facts["controls"] if c.get("status") is not None]
    if not denied:
        return ""
    c = denied[0]
    who = "the unauthenticated control" if c.get("principal") == "unauthenticated" else "the control request"
    return f", while {who} got HTTP {c['status']}"


def _impact(facts: dict) -> str:
    endpoint = _code(f"{facts['method']} {facts['object']}")
    fields = facts["fields"]
    field_phrase = (f"the fields {_join(fields)}" if fields
                    else f"an HTTP {facts['attack_status']} response")
    if _is_access(facts) and facts["actor"]:
        whose = _object_of(facts["owner"]) if facts["owner"] else "another principal's object"
        sensitive = (f", including {_join(facts['sensitive_fields'])} (values redacted here)"
                     if facts["sensitive_fields"] else "")
        if _is_function_level(facts):
            return (f"{_code(facts['actor'])}, a principal not entitled to the function, called "
                    f"{endpoint} and received {field_phrase}, the same privileged response "
                    f"{_code(facts['owner']) if facts['owner'] else 'a privileged principal'} gets"
                    f"{_control_phrase(facts)}. This lets {_code(facts['actor'])} use a privileged "
                    f"function its role should not reach{sensitive}.")
        return (f"{_code(facts['actor'])} read {whose} at {endpoint} and received "
                f"{field_phrase}{_control_phrase(facts)}. This lets {_code(facts['actor'])} read "
                f"objects that belong to other principals{sensitive} by requesting their reference "
                f"directly.")
    principal = facts["actor"] or (facts["principals"][0] if facts["principals"] else "")
    who = _code(principal) if principal else "the tester"
    target = f", varying {_code(facts['parameter'])}" if facts["parameter"] else ""
    enables = next((e for keys, _c, e in _CHECKS
                    if any(k in facts["vulnerability_class"].lower() for k in keys)), "")
    return (f"A request by {who} to {endpoint}{target} confirmed "
            f"{_code(facts['vulnerability_class'])} and returned {field_phrase}"
            f"{_control_phrase(facts)}." + (f" This lets an attacker {enables}." if enables else ""))


def _specific_remediation(facts: dict) -> str:
    endpoint = _code(f"{facts['method']} {facts['endpoint_family']}")
    if _is_access(facts):
        if _is_function_level(facts):
            check = ("a server-side function-level authorization check: verify the requesting "
                     "principal's role is entitled to this function before running it")
        else:
            check = ("a server-side object-level authorization check: before returning the object, "
                     "verify the requesting principal owns it or is explicitly entitled to it")
        deny = ""
        if facts["actor"]:
            whose = _object_of(facts["owner"]) if facts["owner"] else "the object"
            deny = f" {_code(facts['actor'])} must get a denial (403 or 404) for {whose}"
            if facts["sensitive_fields"]:
                deny += f", and never its {_join(facts['sensitive_fields'])}"
            deny += "."
        return f"On {endpoint}, add {check}.{deny}"
    target = _code(facts["parameter"]) if facts["parameter"] else "the request input"
    check = next((c for keys, c, _e in _CHECKS
                  if any(k in facts["vulnerability_class"].lower() for k in keys)),
                 "a fix for the condition the proof shows for {target}")
    return f"On {endpoint}, the missing check is {check.format(target=target)}."


def _steps_lines(facts: dict) -> list[str]:
    from harness import issues
    labels = {_ATTACK: f"as {_code(facts['actor'])} (the proof's attack request)" if facts["actor"]
              else "(the proof's attack request)",
              _BASELINE: f"as {_code(facts['owner'])} (baseline)" if facts["owner"] else "(baseline)",
              _CONTROL: "without a session (control)"}
    lines = []
    if not facts["steps"]:
        return ["1. no reproducible request recorded."]
    n = 1
    if facts["actor"]:
        lines.append(f"{n}. Establish a session for {_code(facts['actor'])}"
                     + (f" and for {_code(facts['owner'])}" if facts["owner"] else "")
                     + "; the recorded requests carry placeholders, not live secrets.")
        n += 1
    for step in facts["steps"]:
        method = (step.get("method") or "").upper() or "(method not recorded)"
        url = issues.redact_url(str(step.get("request") or ""))
        who = labels.get(step.get("role") or "", "")
        expected = step.get("response") or "no response recorded"
        state = "" if step.get("replayable") else " (reference only, not replayable)"
        lines.append(f"{n}. Send {_code(f'{method} {_path_of(url)}')} {who} and expect "
                     f"{str(expected).replace('`', chr(39))}{state}.".replace("  ", " "))
        n += 1
    return lines


def render(facts: dict, *, impact: str | None = None, remediation: str | None = None) -> str:
    """The Markdown write-up. `impact`/`remediation` replace the template sentences
    (the model's rephrasing); everything else is always the template."""
    title = (f"{facts['vulnerability_class']} on "
             f"{_code(facts['method'] + ' ' + facts['endpoint_family'])}")
    lines = [f"# {title}", "",
             f"- Issue: {_code(facts['issue_id'])}; severity {facts['severity'] or 'unrated'}; "
             f"proof {_code(facts['proof_id'])} (validator {_code(facts['validator'])})",
             f"- Host: {facts['host']}",
             f"- Endpoints: " + ", ".join(_code(e) for e in facts["endpoints"]),
             f"- Principals: " + (_join(facts["principals"]) or "none recorded"),
             "", "## Impact", "", impact or _impact(facts), "",
             "## Proof", "", "Attack request (secrets redacted; fill the session before sending):",
             "", "```http", facts["request_raw"].rstrip(), "```", "",
             "Attack response (secrets redacted):", "", "```http", facts["response_raw"].rstrip(),
             "```", ""]
    if facts["observed"]:
        lines += [f"Recorded verdict: {facts['observed']}", ""]
    lines += ["## Steps to reproduce", "", *_steps_lines(facts), "",
              "## Remediation", "", remediation or _specific_remediation(facts), "",
              f"General guidance: {_remediation_for(facts['vulnerability_class'])}", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Fact binding
# --------------------------------------------------------------------------- #

_FENCE = re.compile(r"```.*?```", re.S)
_BACKTICK = re.compile(r"`([^`\n]+)`")
_QUOTED = re.compile(r"(?<![\w])['\"]([^'\"\n]{1,80})['\"](?![\w])")
_URL = re.compile(r"https?://[^\s`'\")<>]+")
_PATH = re.compile(r"(?<![\w/:.`-])(/[A-Za-z0-9_{}\-.~%:/]+)")
_IDENT = re.compile(r"\b(?:[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+|[a-z]+[A-Z][A-Za-z0-9]*"
                    r"|[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+)\b")
_PRINCIPAL = re.compile(r"(?i)\b(?:principal|identity|user|account)\s+[`'\"]?([A-Za-z0-9_.@-]+)")
_PRINCIPAL_STOP = frozenset("""a an the that this who whose which with of is was must can may
    to in on and or not it its any every each other another same role roles session sessions
    named called id ids b a1 b1 not-entitled like as by for from has had have be owns own
    owned sees saw gets got receives received reads read requests requested requesting sends
    sent should could would will cannot does did gets must also only then here there their
    level levels data object objects function functions types type""".split())
_GENERIC_IDENTS = frozenset({"e.g", "i.e"})
_METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE")


def _fact_tokens(facts: dict) -> set[str]:
    tokens = {facts["issue_id"], facts["proof_id"], facts["case_id"], facts["validator"],
              facts["vulnerability_class"], facts["method"], facts["host"], facts["attack_url"],
              facts["parameter"], *facts["principals"], *facts["fields"], *facts["paths"],
              *facts["instances"]}
    for field in facts["fields"]:
        tokens.update(field.split("."))
    tokens.update(facts["endpoints"])
    host_path = urlsplit(facts["host"] or "").netloc
    if host_path:
        tokens.add(host_path)
    return {t for t in tokens if t}


def _known_path(path: str, facts: dict, method: str = "") -> bool:
    """A recorded endpoint's path (any method, or exactly `method`); a `{...}`
    template segment matches any value."""
    from harness.leads import _endpoint_key, _same_endpoint
    path = path.rstrip(".,;:)")
    for endpoint in facts["endpoints"]:
        m, _, p = endpoint.partition(" ")
        if (not method or m == method) and _same_endpoint(_endpoint_key("GET", path), _endpoint_key("GET", p)):
            return True
    return False


def _span_ok(span: str, tokens: set[str], facts: dict) -> bool:
    span = span.strip()
    if span in tokens or "REDACTED" in span.upper():
        return True
    method, _, rest = span.partition(" ")
    if method in _METHODS and rest.startswith("/"):
        return _known_path(rest, facts, method)
    if span.startswith("/"):
        return _known_path(span, facts)
    if span.startswith(("http://", "https://")):
        return _url_ok(span, facts)
    return False


def _url_ok(url: str, facts: dict) -> bool:
    url = url.rstrip(".,;:)")
    host = facts["host"].rstrip("/")
    return bool(host) and (url == host or url.startswith(host + "/") and _known_path(_path_of(url), facts))


def fact_binding_violations(markdown: str, facts: dict, *, allowed_text: tuple[str, ...] = ()) -> list[str]:
    """Every field, endpoint or principal the draft names that the proof does not.
    Fenced blocks (the proof request/response, rendered from the proof itself) and
    `allowed_text` (the fixed class hint) are not scanned. Empty list = bound."""
    text = _FENCE.sub(" ", markdown or "")
    for allowed in allowed_text:
        if allowed:
            text = text.replace(allowed, " ")
    tokens = _fact_tokens(facts)
    violations = []
    for span in _BACKTICK.findall(text):
        if not _span_ok(span, tokens, facts):
            violations.append(f"names {span!r}, which the proof does not contain")
    prose = _BACKTICK.sub(" ", text)
    for url in _URL.findall(prose):
        if not _url_ok(url, facts):
            violations.append(f"names endpoint {url!r}, which the proof does not contain")
    prose = _URL.sub(" ", prose)
    for span in _QUOTED.findall(prose):
        if " " not in span.strip() and not _span_ok(span, tokens, facts):
            violations.append(f"names {span!r}, which the proof does not contain")
    for path in _PATH.findall(prose):
        if not _known_path(path, facts):
            violations.append(f"names endpoint {path!r}, which the proof does not contain")
    for ident in _IDENT.findall(prose):
        if ident not in tokens and ident not in _GENERIC_IDENTS:
            violations.append(f"names {ident!r}, which the proof does not contain")
    for name in _PRINCIPAL.findall(_URL.sub(' ', text)):
        if name.lower() not in _PRINCIPAL_STOP and name not in tokens:
            violations.append(f"names principal {name!r}, which the proof does not contain")
    return list(dict.fromkeys(violations))


# --------------------------------------------------------------------------- #
# Optional model phrasing (loopback only; rephrase, never add facts)
# --------------------------------------------------------------------------- #

_SYSTEM = ("You rephrase two sentences of a security write-up. Use ONLY the facts given. "
           "Do not add any field, endpoint, principal, host, or claim that is not in the facts. "
           "Keep every field, endpoint and principal name in backticks exactly as given. "
           "Reply as JSON: {\"impact\": str, \"remediation\": str}.")


def _loopback(base_url: str) -> bool:
    host = (urlsplit(base_url or "").hostname or "").lower()
    return host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost")


def _run(coro):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(1) as pool:
        return pool.submit(asyncio.run, coro).result()


def _model_rephrase(facts: dict, impact: str, remediation: str, config) -> dict | None:
    """{"impact", "remediation"} from the configured loopback model, or None."""
    from harness import config_model, model_egress
    from harness.ollama_client import OllamaClient, backend_options
    typed = config_model.settings_from(config)
    base_url = typed.ollama.base_url
    if not _loopback(base_url) and not (
            typed.ollama.allow_cloud_models and model_egress.access_of(typed).off_machine):
        return None   # off-host only to a server ollama.allow_cloud_models accepts, redacted
    model = typed.writeups.model or typed.agent_defaults.model or ""
    if not model:
        return None
    user = json.dumps({"facts": {k: facts[k] for k in (
        "vulnerability_class", "method", "endpoint_family", "object", "actor", "owner",
        "principals", "fields", "sensitive_fields", "parameter", "attack_status")},
        "impact": impact, "remediation": remediation})
    try:
        client = OllamaClient(base_url, **backend_options(typed.ollama))
        reply = _run(client.chat_json(model, _SYSTEM, user, temperature=0.1))
    except Exception:  # boundary: write-up is a convenience; never break the export
        return None
    if not isinstance(reply, dict):
        return None
    out = {k: str(reply.get(k) or "").strip() for k in ("impact", "remediation")}
    return out if all(out.values()) else None


# --------------------------------------------------------------------------- #
# Drafting and export
# --------------------------------------------------------------------------- #

def draft(facts: dict, *, config: dict | None = None) -> dict:
    """{markdown, source, rejected} -- the template, or the model's rephrasing when
    enabled and fact-bound. A template that fails the check is never emitted."""
    # The fixed class hint and the proof's own verdict text are not drafted prose.
    hint = (_remediation_for(facts["vulnerability_class"]), facts["observed"])
    template = render(facts)
    problems = fact_binding_violations(template, facts, allowed_text=hint)
    if problems:
        return {"markdown": "", "source": "", "rejected": problems,
                "note": "template failed the fact-binding check; no write-up emitted"}
    result = {"markdown": template, "source": TEMPLATE, "rejected": []}
    if settings(config)["model_phrasing"]:
        phrased = _model_rephrase(facts, _impact(facts), _specific_remediation(facts), config)
        if phrased:
            candidate = render(facts, impact=phrased["impact"], remediation=phrased["remediation"])
            problems = fact_binding_violations(candidate, facts, allowed_text=hint)
            if problems:
                result["rejected"] = problems   # fall back to the template
            else:
                result.update(markdown=candidate, source=MODEL)
    return result


def writeup_for(export: dict, proofs_by_case: dict | None, *, config: dict | None = None,
                engagement_id: str = "", captured_principal: str | None = None) -> dict | None:
    proof = proof_bound(export, proofs_by_case)
    if proof is None:
        return None
    facts = _proof_facts(export, proof, engagement_id=engagement_id,
                         captured_principal=captured_principal)
    if facts is None:
        return None
    out = draft(facts, config=config)
    if not out["markdown"]:
        return None
    return {"filename": f"{facts['issue_id'] or facts['proof_id']}.md", "proof_id": facts["proof_id"],
            "source": out["source"], "rejected_model_draft": out["rejected"],
            "markdown": out["markdown"]}


def attach_to_exports(exports: list[dict], proofs_by_case: dict | None, *, config: dict | None = None,
                      engagement_id: str = "", captured_principal: str | None = None) -> list[dict]:
    """report_generator.export_issues_for_host hook: with writeups.export_markdown
    off (the default) returns `exports` untouched; on, adds `writeup` to each
    proof-bound issue and leaves every other issue unchanged."""
    if not settings(config)["export_markdown"]:
        return exports
    for export in exports:
        try:
            w = writeup_for(export, proofs_by_case, config=config, engagement_id=engagement_id,
                            captured_principal=captured_principal)
        except Exception:  # boundary: write-up is a convenience; never break the export
            w = None   # a write-up is a convenience; never break the export
        if w is not None:
            export["writeup"] = w
    return exports


def write_files(exports: list[dict], directory) -> list[str]:
    """Save each attached write-up as <directory>/<issue_id>.md; returns the paths."""
    from pathlib import Path
    out_dir = Path(directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for export in exports:
        w = export.get("writeup")
        if not w:
            continue
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", w["filename"])
        path = out_dir / name
        path.write_text(w["markdown"], encoding="utf-8")
        paths.append(str(path))
    return paths
