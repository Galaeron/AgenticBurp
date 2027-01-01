# Handoff: P38, P39 and P40 (branch `claude/r10b-source-code`)

All three parts are built and off as shipped.

**Full suite**, once, on the merge `ce3ff13` (Linux, Python 3.14, 65 minutes): 824 modules, 12,611 tests, 10 skipped, **3 modules failed, one test each**;
the evaluation tests (445 and 60) passed. All three came from these parts and are repaired in the commit after `a1a7418`:
- `test_prompt_files`: `source_fix.md` was not in the register of templates. It is now, and it is filled in one pass by `prompts.render_section`.
- `test_password_checks`: `source_stage.py` was not in the register of the modules that know the listed logins (it keeps paths away from them).
- `test_execution_proof_table`: a pattern of the source map was written like a payload form the table alone may hold; it is written otherwise now.

The three modules pass since then, and so do the parts' own tests and the register tests. The whole suite was not run again after `ce3ff13`; what changed since is
the image `trivy-source` and these three repairs.

## Commits
P38 `beef283`, P39 `cbd0ba5`, repairs of P38 after its check `d49fa81`, P40 `f0794ff`, repairs of P39 `dcf518b`, repairs
of P40 `542d3ff`, merge of `claude/tender-darwin-8xspa9` (`a3155a3`) `ce3ff13`.

## What was built
- **P38** `harness/source_map/` (folder, readers for Python, JavaScript/TypeScript, Java, PHP, C# and Ruby into one small tree, `rules.py`,
  `flow.py`, `routes*.py`, `build.py`), `harness/source_stage.py`, `engagement.source`, the limits under `source`.
- **P39** `harness/source_tools/`, `tool_runner.read_only_flags`, five Dockerfiles, `source.scanners`, `source.packages`, `source.likelihood`, the tool
  category `source_scan`, four registries in `engagement_terms.outside_services`.
- **P40** `harness/source_fix/`, `source_map --since`, `source.build/test/start`, `source.fix`, `source.text_to_outside_models`, `source.pull_request_repository`.

## Requests and writes
| Case | At most, as set in config.yaml | Writes |
|---|---|---|
| Routes of the source as seeds | 300, inside discovery's own budget and rules | none |
| A path of the source | one GET when no capture shows its input, then what the check of its class sends; 60 paths a run | what the check may; a write only from a capture |
| Scanners | none: no network | none |
| Package names | 200 questions to the registries the terms name | none |
| EPSS, CISA | one file each, no CVE in the question | none |
| `source_fix try` | only to the copy in our container | in the copy |
| `source_fix pull-request` | the operator's `gh` and `git`, after a typed yes | one branch and one request in the named repository |

## Checked against real code
The map over thirteen open projects; paths read by eye, none tried live.

| Project | Routes | Paths | Remark |
|---|---|---|---|
| DVWA | 74 | 35 | `high` and `medium` levels too; an include chosen at run time shows as its own page |
| WebGoat | 335 | 35 | |
| verademo | 24 | 18 | |
| railsgoat | 53 | 8 | |
| NodeGoat | 19 | 6 | NoSQL is no class of the map |
| dvna | 32 | 5 | `mathjs.eval` and XXE are not seen |
| VAmPI, DSVW | 0 | 0 | connexion and plain `http.server` are not read; the map says so |
| microblog, spring-petclinic, Express RealWorld, FastAPI template, Flask itself | 35, 17, 20, 23, 0 | 0 | the projects without known holes: nothing falsely named |

The counts were not compared with a list of all known holes of these projects. Two endless loops and one crash on damaged files were found by changing
files at random and repaired; about 17,000 folders since then ended well.

Opengrep 1.12.1, Bandit 1.9.4, Gitleaks 8.28.0, TruffleHog 3.90.8 and Trivy 0.77.0 ran in the scratch folder with the entries' own arguments.
Trivy opens its database for writing, so `tools/trivy-source.Dockerfile` builds it with one change (open for reading); that build worked against a read-only mount.
Its image is `harness/trivy-source:0.77.0`, apart from the outside tool Trivy.

## Is there one sign that all forms of an attack have?
A program could take that sign out and still be open, so each class was asked. `FiltersAndRepairs` in `harness/test_source_fix.py` runs filters
and real repairs against the running application; every filter is refused, every repair passes.

| Class | Found | Now |
|---|---|---|
| command injection | nearly all forms had `$` or `;` | `expr` and `printf` without `$`, `&`, `&&`, `\|\|`, a new line, tabs for blanks |
| template, code | all had `*` | a sum, minus of a minus, a list, a method, two texts without any digit |
| XSS | all had `<` | out of an attribute, out of a script's text; the page is read with an HTML parser, so a quote in plain text does not count |
| open redirect | no tab or new line | both, and the address is read as a browser reads it |
| SQL injection | every form in quotes had a word (AND, OR, LIKE) | one without words. The quote stays common to them: in quotes, taking it out closes the hole. Not tested: a backslash at the end of one input with a second input behind it |
| path traversal | `/` is common | none added: without `/` no path leaves the folder on POSIX. A backslash alone (Windows) is not tested, the sandbox is Linux |

The run's circuit for routes that only answer with errors stopped the sends of a trial, so the forms after it looked defused. A trial now goes on.
An error the server gave before the patch too is not held against the patch, except for SQL injection.

## Not tested
- No Docker daemon was there: no image was built, no container started. The argv is tested with fakes; P40's containers with a script that plays docker.
- No real model wrote a patch. No real registry, EPSS or CISA address was asked. No real pull request was opened.
- Windows: P40's tests that run the application are skipped there.

## Deviations from the brief
- What a scanner says goes to the report (`crawl_loop.source.scans`), not into the findings: it has no address. Where the map follows an input to the
  same place, the lead names the route.
- P40 proves by forms of its own (`forms.py`) before and after, not by the harness's validators; seven of the nine classes of `rules.py` have
  forms (XSS only where the answer shows it). SSRF, deserialization and every other class are "not known". Without `source.test` nothing is called a fix.
- The operator gives an image too (`source.fix.image`): commands alone are not enough without a network.
- `--since` is an option of the command, not of a run.
- P38 itself sends no source text to any model; the switch came with P40.

## Changelog lines
- `engagement.source` (empty): a map of the application's own source gives routes to discovery and paths to the checks; a confirmed finding names file and line.
  `python -m harness.source_map` prints the map; `--since` says what a change touches.
- `source.scanners`, `source.packages` (off): Opengrep, Bandit, Gitleaks, TruffleHog and Trivy without a network; package names one letter off or unknown to
  their registry; order by EPSS and CISA's list.
- `python -m harness.source_fix`: a patch as text, tried before and after in a sandbox, and a pull request after a typed yes.

## Questions for the owner
1. Build the images on a Docker host, measure their write paths, and run `source_fix try` once with a real application. Recommended before the first use.
2. `tool_runner` now mounts a folder read-only into containers without a network. Is that exception as wanted? Recommended: yes, it is the brief's.
3. Known holes of the open projects as a fixed list, to measure how many the map misses? Recommended: yes, as a small later batch.
