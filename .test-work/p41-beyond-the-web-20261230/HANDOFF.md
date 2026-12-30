# Handoff: P41, P42 and P44 (branch `claude/r10c-beyond-the-web`); P43 is not built

Three of the four parts are built and off as shipped. The result of the full suite is in the report to the verifier, not here.

## Commits
P41 `05cc0d6`, P42 `d3bcc6b`, P44 `1c9ce74`, `b2e6895` (no `network:` in the terms), `1742a14` (repairs after the check of the
three), `d2c9ee7` (merge of `claude/tender-darwin-8xspa9` at `977b1c1`).

## P43: stopped
A safety check of the session refused the one call that held the reader of directories and file servers, its image and the
start of a Samba domain controller for the test. By the brief nothing was tried another way. The owner decides; until then it stays stopped. No code of it is in the branch.
The other three parts do not depend on it.

## What was built
- **P41** `harness/setting_audits/` (contract, rules, calls, aws, azure, gcp, ways, prowler, run), `validators.setting_audit`, class
  `insecure_setting`, catalog row AV-SETTING-01, `engagement_terms.audit_targets`, `outside_tools.prowler`, `tools/prowler.Dockerfile`,
  `tools/audit_entry.py`; an input for a tool on standard input (`tool_runner.run(stdin=)`), hooks in `ToolTunnel`.
- **P42** `setting_audits/kubernetes.py`, `docker_engine.py`, `trivy.py`, `outside_tools.trivy`, `tools/trivy.Dockerfile`.
- **P44** `validators/infrastructure_questions.py`, `infrastructure_scan.py`, `validators.service_exposure.infrastructure`.

## Requests and writes
| Case | At most, as set in config.yaml | Writes |
|---|---|---|
| An account (P41, P42) | 3000 requests | none; POST only for signing in, AWS's log service, two questions of Google Cloud, three of Kubernetes |
| Prowler | 6000 requests (AWS) or connections (Azure, Google Cloud) | none for AWS (refused in the relay); else by the account's rights |
| Trivy | 3000 requests | none; refused in the relay |
| Infrastructure questions (P44) | 200 connections and requests, all hosts together, and two connections for each added port | none; no mail is sent. One login with a made-up name each for FTP and SMB, twice as anonymous or guest |

Seen: 62 requests for a small AWS account in one region, 38 for a small cluster, 54 by Trivy, 99 by Prowler.

## Checked against the real programs
All on 127.0.0.1; nothing of it is needed by the suite.
- moto with Prowler 5.55.0, first as a program, then in its image with the sandbox flags of the harness (read-only, uid 1000,
  account on standard input), on the host's network, and again after the repair of the relay: the same 7 leads. The signature is equal to botocore's in four forms of request.
- kube-apiserver 1.38.0 with etcd, and Trivy 0.77.0 through the relay, as a program and in its image with the same
  flags. A Docker daemon 29.10.2 with three containers, again after the last change to its reads.
- vsftpd, Postfix, BIND, net-snmp, rsync (open), Samba and OpenLDAP (open and closed).

## Not tested
- Azure, Entra ID and Google Cloud: answers made by hand from their public documentation as remembered. Prowler was not run for them.
- Two reads of AWS that moto does not have (SimulatePrincipalPolicy, GetSnapshotBlockPublicAccessState), and its RDS copies: fakes only.
- The tools' images behind the real egress proxy container. Both images were built from
  variants of the Dockerfiles (this machine's certificate authority added, Trivy compiled outside), not from the files as they are.
- NFS and the twelve login pages: fakes only.
- The mail question with its new control (a domain that cannot exist) was not asked of Postfix again: fakes only.

## Deviations from the brief
- AWS and Kubernetes: the account does not reach the container at all. The harness reads each request of the tool, lets reads pass
  and signs them. For Azure and Google Cloud it goes in on standard input; Prowler takes Azure's from its environment, set inside the container.
- The account's rights are read from the policies it holds (AWS), its permissions (Azure), the token (Entra ID), a question about 21
  rights (Google Cloud) and the cluster's own review. A dry run is not used: it would answer for one service alone. Rights that
  cannot be read count as writing.
- Not every provider has the ten reads: Azure has no copy shared with everybody and no metadata version; Google Cloud's log of
  changes is always on.
- ScoutSuite was not added, and not compared in a run. kube-bench needs a pod or a login on the nodes, so Trivy was taken.
- Prowler's checks of S3 are left out: they ask a host of their own for each account. The harness reads S3 itself.
- Nuclei got no new kinds: its network templates cannot pass the proxy with scope and budget (as in P35).
- The advisory file of P44 is a new file of the operator's. The tree's own knows packages, not such products.
- A retest of these findings answers "could not test", as for P37.
- No page was added to the clean twin: the look-alikes are in the tests.

## Known limits
- AWS: a right to write that another's resource policy gives is not seen. Accounts of AWS China and GovCloud are not asked.
- Kubernetes: a kubeconfig with a client certificate or a login program is refused. Rules of Cilium and Calico are noticed, not read.
- SMTP: that a server takes the recipient is no proof that it passes the mail on, and no finding is no proof that it does not (manual).
- An FTP or SMTP server whose first line does not name it is not asked.
- `test_suite_skips` fails two subtests in the container this was built in, also on `ac0af15` (Chromium).

## Commands
`python -m unittest harness.test_setting_audits harness.test_setting_audits_containers harness.test_infrastructure_questions`
(30, 15 and 17 tests), `ruff check .`, `python -m mypy`, `python tools/import_rules.py`. Conditions removed on purpose: 18, 14 and 16.
Each is caught by a test, but for two that another condition stands behind and one that was then deleted as needless.

## Changelog lines
- `validators.setting_audit` (off): reads the settings of AWS, Azure, Google Cloud, Entra ID, Kubernetes and Docker with an account the
  client supplies, for what `engagement_terms.audit_targets` names. An account that can write needs `allow_writing_account`.
- `outside_tools.prowler`, `outside_tools.trivy` (off): their opinion of the same account, as leads.
- `validators.service_exposure.infrastructure` (off): mail, name, file, directory and management services that serve a stranger, and
  login pages of administration surfaces.

## Questions for the owner
1. P43: build it in a session where that is allowed, or leave it out? It needs a look at what the safety check refused.
2. A first run on an account of your own at each cloud, before a client's? Recommended: yes; the forms of the answers of three are from memory.
