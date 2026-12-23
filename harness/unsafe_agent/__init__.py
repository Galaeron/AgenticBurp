"""The unsafe-mode agent loop: one entry point, `run.run_unsafe_agent`.

It refuses to start unless unsafe mode is on with a valid acknowledgement and
the target is the acknowledged one (precondition). The harness pins the host;
every send goes through the run's TargetTransport; every step goes through one
gate (executor.Executor); a finding exists only when `lead_proof.prove`
promoted a lead. The operator's controls (approvals.py, operations.py) only
tighten or inform: approval rules, an approver, a steer box, a pause on an
environment failure with a resumable state. `python -m harness.unsafe_agent`
is the command-line form; harness.server_routes_unsafe_agent the server routes
(they drive a run through an operations.RunHandle).
"""
