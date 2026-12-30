# P35, P36, P37 and P34: outside tools, ports, keys and names

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default. Round 9, one session: P35 first, then P36, P37, P34. Push after each. Token limit of the session: 350k, so no handover before that.

## P35: one contract for a tool
Extends `tool_runner.py`, `egress_proxy.py`, `tool_catalog.py`; look at how `ffuf_runner.py` and `validators/sqlmap.py` do it before you write.
A tool is an entry: image with digest, the argument list as code builds it (never a text of a model), what it may send (reads, or writes with a number), its category for the terms, time and output limits, and a reader of its report. Every request leaves through the egress proxy: scope, terms, listed logins, the address rule, the run's marker header, the budget and the pace hold there and not in the tool's options.
**A report is a lead.** It becomes a finding with the tool's name, its request and the class; an existing check then decides. No tool confirms. A report is read as data: size limit, no path of it opened, no link followed.
First tools: Nuclei (only templates of the kinds http, dns, ssl; no `code`, `javascript`, `headless`, `file`; no template that writes, tries passwords or loads the target; its own callback service off, ours in its place), Nikto, Wapiti (modules that read), testssl.
A Dockerfile a tool under `tools/`, versions pinned.

## P36: more tools
Dalfox (its own callback off), Commix (find only, nothing is run through it), OpenVAS and Metasploit **through an installation of the operator's**: the harness reads their report, and of Metasploit only `check` of modules on a list. The rest of HexStrike's tools: a table in the handoff, which would add something the harness lacks. No entry without a use.

## P37: ports, services, leaked keys
1. **Ports**: connect scan of hosts in scope by code of our own over `admitted_socket`, a short list of ports, slow, each open port seen twice; the greeting names the service. Nothing is sent to a service but what makes it greet. An open port is an observation; an unprotected service is a finding only where a harmless read of the service shows it.
2. **Leaked keys** (D7): only for issuers named in the terms (`engagement_terms.key_issuers`, empty). One read a key and issuer that says who the key belongs to and changes nothing; the fixed address of the issuer stands in the code. Kept: issuer, live or not, kind and scopes; never the key or the account's data. Not named, not asked. First: GitHub, GitLab, Slack, Stripe (only test keys and restricted ones; a live secret key is not used, it is reported as found), AWS (`GetCallerIdentity`).

## P34: names seen from outside (D3)
Off, one switch a service, and each service has to be named in the terms (`engagement_terms.outside_services`, empty), because it learns who is tested. Certificate logs, DNS, web archive, GitHub search, a breach service (count and names of breaches, no passwords), abandoned infrastructure (a name that points to a service where the target is free to take: a lead, **nothing is registered**), and which firewall stands in front (from captures and one harmless request; for politeness, not to get round it).
Every name found is resolved and asked of the scope. Out of scope: listed, never contacted.
Services are fake servers in the tests; none is called for real.

## Limits
`active_enabled`; forced off by passive-only; terms' phases and tool categories; `max_requests` and `max_seconds` a tool; each number in config.yaml.

## Look-alikes that stay unconfirmed
A tool that reports everything; a report with the address of another host in it; a report with instructions in it; a tool that tries an address out of scope (stopped and named); a greeting that quotes another service's name; an issuer that answers 200 for every key; a revoked key; a certificate name that points elsewhere.

## Check against the real thing
Nuclei and Dalfox by the Go proxy, Wapiti from PyPI, Nikto and testssl from GitHub releases or packages: in your scratch folder, through the harness's proxy, against a server of yours on 127.0.0.1. Docker may not run in your container: then the container part is tested with the runner's fakes, and the handoff says so. The suite must not need any of it.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
