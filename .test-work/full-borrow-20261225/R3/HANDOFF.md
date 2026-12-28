# R3: one admission step for the unsafe agent

- Every request of an unsafe agent run passes `harness/unsafe_agent/admission.py` just before it leaves: pause and
  cancel, phase, the operator's rules, the operator's answer, one send of the budget. The transport, `wire_raw`,
  `admitted_socket`, the browser router and the CSRF check's page ask it; the egress proxy applies the rules to
  shell requests. `harness/request_meaning.py` reads methods (overrides included) and paths for both.
- Approvals show the whole request or command (`request_view.py`); `GET .../approvals/{request_id}` leaves nothing out.
- Model patterns run in their own process (`patterns.py`). A cancel reports once the run's tools are proved ended.
- `test_unsafe_agent_network_census.py` lists every function that opens a channel. A new one must be added there.

After merge: build and prove the egress proxy image again (`python tools/egress_proxy_live_proof.py --build`); an
older image is refused, and with it the shell tools. Upgrade the Burp jar and the server together.

Not verified: real Docker, the rebuilt proxy image and its live proof, Windows, `gradle shadowJar`, the jar in Burp.
Java tests ran with Java 21 and JUnit 5.14.1 in a copy without the shadow plugin.

Tests: `python -m unittest harness.test_unsafe_agent_admission harness.test_unsafe_agent_network_census`.
