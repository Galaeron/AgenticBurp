# P41, P42, P43 and P44: beyond the web application, read only

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only. Everything new is off by default. Token limit of the session: 350k, so no handover before that. Push after each part. Round 10, one session: P41, P42, P44, P43 in this order. Owner's decision D4: last, read only, by running proven scanners, not by writing new ones.

## Common rules
- **An account of the client's**: the operator names a file or an environment variable with an account that can only read. The harness checks that before anything else (the provider's own answer about its rights, or one attempt the provider offers as a dry run); an account that can write gives a clear warning and is used only with `allow_writing_account: true`. The secret is never kept, logged, shown or sent to a model, and reaches a container as a file in memory, not as an argument.
- **Where it goes**: a cloud's or cluster's address is no web target. The terms name it: `engagement_terms.audit_targets` (empty), as a cloud account number, subscription, project, tenant, cluster address or network range. What is not named is not asked; the account the credentials really belong to is read back first and compared.
- Calls are reads: a list of allowed verbs in the proxy or, where the traffic cannot be read, in the account's rights and the tool's own list of checks pinned by us. Budget and pace count here too.
- **A finding** is a setting read back from the provider itself by a second, own read, with the sentence of the rule it breaks. What only the tool says is a lead. Findings keep the resource's name and the setting, never data of the client.
- The tools are entries of `outside_tools`; versions pinned; no download at run time. One result format, so that reports, retest and severity work as they do now.

## P41: AWS, Azure, Google Cloud, Entra ID
Prowler for all four (ScoutSuite only if it adds something; say what). Own second reads for the ten that matter most: storage open to everybody, a database or disk copy shared with everybody, a rule open to the world on an administration port, a root or administrator account without a second factor, keys older than a year, audit log off, a role that anybody outside may take, a user who can raise their own rights, metadata service of version 1, guest rights in Entra ID.

## P42: Kubernetes and Docker
Trivy or kube-bench by a read-only account; own second reads: a service account that may do everything, a privileged container, the host's folders mounted, no network rules, a dashboard without a login. Never `exec`, never a pod of ours, never the content of a Secret (only that the account could read it, by the cluster's own access question). Docker: only a socket the operator names.

## P44: infrastructure
VPNs, firewalls, hypervisors, databases, mail servers: Nuclei's kinds that read, by the rules of P35, and questions for `service_exposure`: a login page of an administration surface shown to the outside, a version by the page's own words compared with the advisory file, a mail server that would pass mail for strangers (asked up to RCPT, then RSET; no mail is sent), a DNS server that gives its whole zone, an anonymous read of FTP, SMB, LDAP, NFS, rsync, SNMP with `public` (one read that lists nothing of the client's data).

## P43: internal networks and Active Directory
Only ranges in `audit_targets`, only with the supplied account. By NetExec's reading parts or `ldap3`/`impacket` in the tool's container: which shares this account may read or write (by the server's own rights, no file is written), signing not required for SMB and LDAP, old protocols, accounts whose password never expires or is not needed, passwords in descriptions (that there is one, never the text), delegation without limits, certificate templates everybody may use for any name, administrators with a service name, the machine-account quota, LAPS missing.
**Not built, whatever the plan's table says**: poisoning or relaying of names and logins, tickets or hashes for guessing offline, dumps of memory or databases, running anything on another machine, moving on with a found account, changes in the directory. Password guessing stays with `password_accounts` (D1).

## Look-alikes that stay unconfirmed
A public bucket that holds a website by design (observation); a rule open to the world on a machine that is off; a privileged system container of the cluster itself; a setting the account may not read (could not test, never "fine"); a tool that reports another account's resource; a report with instructions in it; a server that greets as another product.

## Check against the real thing
Real tools from allowed hosts against servers of yours on 127.0.0.1: `moto` for AWS, a fake of the Kubernetes API or `kind` if it runs, Samba in a scratch folder if it can be had. No real cloud account. The suite must not need any of it.

If a safety system stops you, stop, push what is finished, and report it. Do not rephrase and do not try another way.
