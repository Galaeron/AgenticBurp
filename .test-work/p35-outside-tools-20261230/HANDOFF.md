# Handoff: P35, P36, P37 and P34 (branch `claude/r9a-outside-tools`)

All four parts are built and off as shipped. The result of the full suite is in the report to the verifier, not here.

## Commits
P35 `2b44464`, P36 `2c6df41`, P37 `c11e88b`, P34 the commit after it.

## What was built
- **P35** `harness/outside_tools/` (contract, readers, entries, launch, stage), `harness/tool_tunnel.py`, outside-tool mode in
  `egress_proxy.py`, `judge` in `tool_proxy.py`, `EgressPolicy.always_proxied/destinations/chain`, `tools/nuclei_templates.py`,
  one Dockerfile a tool. Leads go to the engagement leg of their class, else to at most three registered checks that only read.
- **P36** Dalfox, Commix (`only_markers`), `operator_reports.py` for OpenVAS and Metasploit.
- **P37** `validators/service_exposure_validator.py`, `validators/leaked_key_validator.py`, `outside_lookup.py`,
  `engagement_terms.key_issuers`, `engagement_extras.py` (runs P37 and P34 once an engagement).
- **P34** `outside_names.py`, `engagement_terms.outside_services`.

## Requests and writes
| Case | At most, as set in config.yaml | Writes |
|---|---|---|
| A tool | `max_requests` each: nuclei 12000, nikto 15000, wapiti 3000, testssl 1500 connections, dalfox 5000, commix 1500 | none; a write is refused in the proxy |
| A lead | one GET when its address was not captured, then what its check sends | what the check may |
| Ports | 150 connections, all hosts together | none |
| A leaked key | one read a key, one more an issuer (made-up key) | none |
| Names | 20 questions, one DNS question a name, one GET for the firewall | none |

## Checked against the real programs
Nuclei 3.11.1, Nikto 2.5.0, Wapiti 3.3.8, testssl 3.2.4, Dalfox 2.13.2 and Commix 4.2 ran in the scratch folder with the
entries' own arguments through the real egress proxy (tool mode) and `ToolProxy` or `ToolTunnel`, against a server on
127.0.0.1. Nuclei ran with the folder `exposures/configs` of the picked templates, not with all 6258.

## Not tested
- No Docker daemon was there: no image was built, no container started, the write paths in the sandbox profiles are assumed.
  The container argv is tested with fakes.
- OpenVAS and Metasploit: files made by hand. No report of a real installation was at hand.
- The issuers (P37) and the outside services (P34): fakes only. The form of their answers is from their public
  documentation as remembered, not from a call.
- MongoDB, Memcached, Elasticsearch, Redis and Docker API: fakes only.

## Deviations from the brief
- Nuclei runs http templates only. Its dns and ssl kinds cannot go through the proxy with scope and budget; testssl and
  `outside_names.dns` cover the two subjects.
- "Ours in its place": the tools get no callback address at all. Where a callback proves something, the harness's own check
  uses its listener on the lead.
- OpenVAS and Metasploit send from the operator's machine; the harness's scope, budget and pace do not hold there.
- GitHub search reads public repository names. Code search needs a token, and none is used.
- No page was added to the clean twin: the look-alikes are TCP services, reports and issuers, and stand in the tests.
- `tools/wapiti.Dockerfile` names its base image by tag, as `sqlmap.Dockerfile` does; the others have digests.

## The rest of HexStrike's tools
From memory of its list; what the harness has was compared with this checkout.

| Tools | Would they add something? |
|---|---|
| sqlmap, ffuf, nuclei, nikto, wapiti, dalfox, commix, testssl | in use |
| gobuster, feroxbuster, dirsearch, dirb, wfuzz | no: ffuf and the harness's discovery |
| arjun, paramspider, x8 | no: `engagement.hidden_inputs` |
| nmap, rustscan, masscan, naabu | version detection by nmap; the rest is `service_exposure`. Raw sockets do not pass our proxy |
| amass, subfinder, fierce, dnsenum | more sources of names than `outside_names`; each source would need its name in the terms |
| katana, gospider, hakrawler, gau, waybackurls | no: the crawler; old addresses of the web archive could seed it (not built) |
| wpscan | its plugin database, which needs a key; the WordPress pack covers the basics |
| jwt_tool, xsser, nosqlmap, tplmap | no: the harness's own checks confirm |
| wafw00f | no: `outside_names.firewall` |
| hydra, john, hashcat, medusa, patator | no: password guessing is bound to `password_accounts` |
| netexec, enum4linux, responder, evil-winrm | P43 |
| prowler, scout suite, trivy, kube-hunter, kube-bench, checkov | P39, P41, P42 |
| ghidra, radare2, gdb, binwalk, volatility, steghide | no web target |

## Changelog lines
- `outside_tools` (off): Nuclei, Nikto, Wapiti, testssl, Dalfox and Commix run in containers behind the egress proxy and
  through the run's budget and scope; OpenVAS and Metasploit reports of the operator are read. A report is a lead; only an
  existing check confirms. The egress proxy image must be rebuilt and proved again.
- `validators.service_exposure` (off): open ports of the tested hosts, and services that answer without a login.
- `validators.leaked_key` (off): asks the issuers named in `engagement_terms.key_issuers` whether a found key works.
- `outside_names` (off): names of the target known to the services in `engagement_terms.outside_services`, breaches,
  hosted targets that are gone, and the firewall in front.

## Questions for the owner
1. Build the images on a Docker host and measure their write paths (`docker diff`). Recommended before the first use.
2. GitHub code search with a token of its own? Recommended: no, until a client asks for it.
3. Addresses from the web archive as seeds of the crawl, in scope only? Recommended: yes, as a small later batch.
