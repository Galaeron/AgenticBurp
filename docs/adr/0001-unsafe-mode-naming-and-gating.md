# 0001 Unsafe mode: one name, off by default, gated

Date: 2026-12-21. Status: accepted.

## Context

The four-way comparison review proposed an "exploratory mode": a looser, model-driven way of
testing beside the harness's bounded legs. Separate names in the config, the API, the web UI,
the Burp panel and the report would hide from an operator that one switch changes what the
harness may send.

## Decision

- The mode has one name, **unsafe mode**, everywhere the operator sees it: the `unsafe_mode`
  config section, the API's `unsafe_mode` request field, the web UI, the Burp panel and the
  report banner.
- Defaults stay safe. `harness/config.yaml` ships it off (`enabled: true` there is a config
  error); only `harness/config.local.yaml` can enable it; an `operating_profile` can never set
  it; a run asks for it per request and is refused (403) unless the switch is on and the
  acknowledgement ([0002](0002-unsafe-mode-acknowledgement-in-config-local.md)) is valid at
  run start.
- An unsafe run is marked: its run manifest records the acknowledgement, an index lists it,
  every report for its target opens with a red UNSAFE MODE banner, and the GUI shows a
  persistent banner on such runs.
- Only the harness confirms a finding. Unsafe-mode output is a lead until a harness proof
  reproduces it ([0004](0004-tier-name-unsafe-reproduced.md)).
- Out of scope whatever the mode: stealth or detection evasion, post-exploitation, brute force
  by default, automatic scope widening, docker.sock mounts, and AGPL code or prompt text.

## Consequences

- `harness/unsafe_mode.py` holds the switch, the run-start check and the marks. An admitted
  unsafe run currently behaves exactly like a safe run; unsafe behaviour arrives with the
  sandbox and egress proxy, which extends `tool_runner.ToolBroker`.
- A test that enables the mode must supply a full, unexpired acknowledgement.
