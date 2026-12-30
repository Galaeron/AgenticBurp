# Handoff: P35, P36, P37 and P34 (branch `claude/r9a-outside-tools`)

All four parts are built and off as shipped. The result of the full suite is in the report to the verifier, not here.

## Commits
P35 `2b44464`, P36 `2c6df41`, P37 `c11e88b`, P34 `0c9f157`; repairs after the check of each part: the last code commit.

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
127.0.0.1. Nuclei ran with every picked template (3321 requests, 73 seconds without a pace).

## What the scanners may ask
`outside_tools/payload_rules.py` refuses shell commands, code, expression languages, delays and writes in the path, every
parameter, cookie and header, as written and decoded once and twice. It picks what the images hold and is asked again by the
proxy for each request of Nuclei and Nikto. `tools/payload_rules.py` is a copy; a test keeps the two equal.

nuclei-templates 10.5.0: **5886 kept, 5769 left out**. The reasons:
has flow 1126; has self-contained 931; a raw request that is no plain read of the target 728; tagged osint 406; tagged rce 393; a request with payloads 316; tagged default-login 295; tagged intrusive 267; tagged oast 188; calls a service of others or changes the connection 161; tagged time-based-sqli 142; tagged fileupload 72; a request with body 71; asks for code 67; asks for a shell command 66; tagged file-upload 62; tagged deserialization 55; tagged injection 46; tagged jndi 44; tagged cloud 42; a request with attack 29; tagged fuzz 26; hands the target an address of others 26; a request with unsafe 21; tagged backdoor 20; a request that writes 15; tagged network 13; a request with a login, another host or another method 12; a raw request with a login 12; a request to another host 11; tagged file 11; asks for an action 9; asks for a write 9; asks for an expression 8; tagged ssti 6; tagged time-based 6; tagged ognl 5; a raw request to another host 5; tagged javascript 5; tagged dos 4.
A hundred of the kept requests, drawn at random from those with a query or a header of their own, were read by eye. Three
kinds seen there were then taken out as well: an address of others handed to the target, a known default secret, and a GET
that creates, deletes or sends something. The rest were XSS markers, reads of known files, UNION reads and plain pages.

Nikto's `db_tests`: kept 4309, left out {'asks for a shell command': 267, 'asks for code': 11, 'unreadable': 5, 'names another address': 2361, 'writes': 36, 'asks for an action': 7, 'asks for a write': 1}. The five "unreadable" rows are cut short in the original.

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
