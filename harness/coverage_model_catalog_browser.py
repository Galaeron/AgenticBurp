"""The catalog rows proven inside the browser (browser_messages, client_injection); the last
rows of CHECK_CATALOG. Import from harness.coverage_model, the facade, not from this module.
"""
from __future__ import annotations

from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import Check, ExternalRef, _is_page_read

BROWSER_CHECKS: tuple[Check, ...] = (
    # browser-messages-20261228: three ways into a page that no answer of the server shows.
    # One leg, one row per proof; every load is a read, and it is off by default.
    Check("WSTG-CLNT-11", "Web messages from any origin", Phase.ENDPOINT,
          "web_messaging", _is_page_read, "browser_messages",
          "Read what the page's message handlers take, send messages of that shape from a page "
          "at another origin, and confirm only when a computed marker runs in the target's own "
          "origin, in two browser contexts, and not with a harmless value; a page that answers "
          "any origin with the user's data is low severity",
          "DOM-based vulnerabilities (web messages)",
          external_refs=(
              ExternalRef("CWE", "CWE-346", "https://cwe.mitre.org/data/definitions/346.html",
                          "Origin Validation Error"),
          ),
          specific_classes=(
              "web_messaging", "web messaging", "postmessage", "insecure postmessage",
          )),
    Check("AV-CLNT-PATH-01", "Client-side path traversal (the page's own request moved)",
          Phase.ENDPOINT, "client_request_path", _is_page_read, "browser_messages",
          "Put a random word, then the same with a step up, into each address part that shows up "
          "in the path of a request the page sends; confirm only a write that carries the user's "
          "credentials and goes to another path, held in the browser and never sent; a moved "
          "read is a lead",
          "DOM-based vulnerabilities",
          external_refs=(
              ExternalRef("CWE", "CWE-352", "https://cwe.mitre.org/data/definitions/352.html",
                          "Cross-Site Request Forgery (CSRF)"),
          ),
          specific_classes=(
              "client_request_path", "client-side path traversal", "client side path traversal",
              "client_side_path_traversal", "cspt",
          )),
    Check("AV-CLNT-REDIRECT-01", "Redirect by the page's own script", Phase.ENDPOINT,
          "open_redirect", _is_page_read, "browser_messages",
          "Put a random host into each address part the page's script may navigate to; confirm "
          "only when the top window goes to exactly that host, in two browser contexts, and not "
          "with a harmless value; the navigation is stopped in the browser",
          "DOM-based open redirection",
          external_refs=(
              ExternalRef("CWE", "CWE-601", "https://cwe.mitre.org/data/definitions/601.html",
                          "URL Redirection to Untrusted Site ('Open Redirect')"),
          ),
          specific_classes=(
              "client-side redirect", "client_side_redirect", "client side redirect",
              "dom-based open redirect", "dom based open redirect",
          )),
    # client-injection-20261228: injection without script of ours. One leg, one row per proof;
    # every load is a read, and it is off by default.
    Check("WSTG-CLNT-03", "Markup without script (HTML and CSS injection)", Phase.ENDPOINT,
          "html_injection", _is_page_read, "client_injection",
          "Put an inert element, a form whose target is ours, a frame and a style with a random "
          "custom property into each query and fragment input; confirm only when the browser's own "
          "tree holds the form, frame or style as an element, in random order against the same "
          "markup escaped; harmless markup alone, or markup with event handlers, is a lead",
          "Cross-site scripting (dangling markup)",
          external_refs=(
              ExternalRef("CWE", "CWE-80", "https://cwe.mitre.org/data/definitions/80.html",
                          "Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)"),
              ExternalRef("WSTG", "WSTG-CLNT-05",
                          "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/05-Testing_for_CSS_Injection",
                          "Testing for CSS Injection"),
          ),
          specific_classes=(
              "html_injection", "html injection", "css_injection", "css injection", "markup injection",
          )),
    Check("WSTG-CLNT-15", "Client-side template injection", Phase.ENDPOINT,
          "client_template_injection", _is_page_read, "client_injection",
          "Where the page loads a library that computes templates, put a product of two random "
          "numbers in its delimiters into each query and fragment input; confirm only when the page "
          "holds the product and no raw answer of the server does, in random order against a colon "
          "in place of the star",
          "Cross-site scripting (client-side template injection)",
          external_refs=(
              ExternalRef("CWE", "CWE-1336", "https://cwe.mitre.org/data/definitions/1336.html",
                          "Improper Neutralization of Special Elements Used in a Template Engine"),
          ),
          specific_classes=(
              "client_template_injection", "client-side template injection",
              "client side template injection", "csti",
          )),
    Check("WSTG-CLNT-16", "DOM clobbering", Phase.ENDPOINT,
          "dom_clobbering", _is_page_read, "client_injection",
          "Where a script of the page reads a global that nothing defined, put an element with that "
          "name into each query and fragment input; confirm only when the script uses our address "
          "(a request held in the browser, or a changed element), in random order against the same "
          "element under another name; the element alone is a lead",
          "DOM-based vulnerabilities (DOM clobbering)",
          external_refs=(
              ExternalRef("CWE", "CWE-79", "https://cwe.mitre.org/data/definitions/79.html",
                          "Improper Neutralization of Input During Web Page Generation "
                          "('Cross-site Scripting')"),
          ),
          specific_classes=("dom_clobbering", "dom clobbering", "html id clobbering")),
    Check("AV-CLNT-PROTO-01", "Client-side prototype pollution", Phase.ENDPOINT,
          "client_prototype_pollution", _is_page_read, "client_injection",
          "Put a random name below __proto__ and constructor[prototype] into the fragment and the "
          "query; confirm only when a fresh object of the page has the property, in random order "
          "against the name misspelt; a way to use it is a lead",
          "Prototype pollution (client side)",
          external_refs=(
              ExternalRef("CWE", "CWE-1321", "https://cwe.mitre.org/data/definitions/1321.html",
                          "Improperly Controlled Modification of Object Prototype Attributes "
                          "('Prototype Pollution')"),
          ),
          specific_classes=(
              "client_prototype_pollution", "client-side prototype pollution",
              "client side prototype pollution", "dom-based prototype pollution",
          )),
)
