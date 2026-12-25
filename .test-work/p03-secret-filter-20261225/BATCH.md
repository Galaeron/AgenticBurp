# P03: unlabelled secrets are masked before a model on another machine sees them

Base: `claude/p02-model-access`. Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md).

## Problem
`harness/cloud_redaction.py` masks cookies, credential headers, bearer tokens, JWTs, a few key formats and the
run's own session values. A random secret in a field with an ordinary name, in a path or in prose still
reaches a hosted model (USER_MANUAL section 5, `unlisted-names` and `unlabelled-values`).

## Requirements
1. **Where.** Only in the redaction for off-machine destinations (`redact_pair`), for every role. A prompt to a
   model on this machine or on an `own_hosts` server is unchanged, byte for byte.
2. **What is masked.** Strings that look random by length, character mix and entropy, plus the published
   formats of common key issuers and PEM private keys. One placeholder per value, numbered as today, so a
   repeated value stays recognisable.
3. **What stays readable.** What the agents reason with: UUIDs and numeric ids used as object ids, content
   hashes in file names and ETags, CSS class and bundle names, base64 or serialised objects that decode to
   something readable (a deserialisation agent needs their type and shape: keep the structure and mask
   only the random parts inside), payloads the harness itself sent, and the harness's own finding ids. Write
   the rule for each down, with an example.
4. **Tune on measured text.** Build a labelled sample from fixtures in the repository plus generated secrets.
   Report caught and wrongly masked counts per kind in the handoff. Target: every generated secret of 20 or
   more random characters is masked; at most 1 in 100 ordinary tokens is. Hold back a third of the sample until
   the rule is final and report that part separately. If both targets cannot be met, report the trade-off.
5. **Switch.** `ollama.mask_unlabelled_secrets: true`. Off gives exactly today's masking. The per-kind counts go
   where today's redaction counts go; values never do.
6. **Speed.** Linear in the prompt's length; a 1 MB prompt takes under one second. No pattern that backtracks.
7. The model's answer may contain a placeholder. It must not end up in a request to the target: show what
   happens today when an agent proposes a payload or a header with one, and refuse to send it if it would go out.
8. **Docs.** USER_MANUAL's table, SECURITY.md, the setting's comment, the settings stub. Personal data (names,
   e-mail addresses, card numbers) is still sent: say so where the new switch is explained.

## Tests
- seeded random secrets in JSON values, headers with ordinary names, paths, prose, HTML attributes and
  JavaScript never reach a loopback stand-in for the service, for all roles including the unsafe agent;
- everything in requirement 3 arrives unchanged, or with its structure kept;
- the same prompt to a local model is unchanged;
- a value split over a line break or percent-encoded;
- the placeholder rule of requirement 7, with a control that an ordinary payload still goes out.
