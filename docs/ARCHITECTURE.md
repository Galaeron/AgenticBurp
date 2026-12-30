# Architecture and source ownership

All paths below are relative to `harness/` unless noted. `orchestrator.py` assembles
mixins; searching only that file misses the implementation.

| Behavior | Production owner | First useful test |
|---|---|---|
| Captured exchange to findings | `orchestrator_detect.py`, `analysis_pipeline.py`, `agent_manager.py` | `test_smoke_detection.py` |
| Discovered routes to confirmed findings | `orchestrator_chain.py`, `engagement_builder.py`, `worklist_investigator.py` | `test_pipeline_gate.py` |
| Validator dispatch/proof binding | `orchestrator_confirm.py`, `validators/registry.py`, `evidence_ledger.py` | `test_evidence_ledger.py`, `test_oracle_wiring.py` |
| Endpoint shape warrants a confirmation attempt | `orchestrator_helpers.py`, `orchestrator_chain_legs.py` | `test_smoke_shape_precondition.py`, `test_orchestrator_precondition.py` |
| Discovery and request templates | `api_surface_discovery.py`, `role_crawl.py`, `openapi_ingest.py` | `test_api_surface_discovery.py`, `test_role_crawl.py` |
| A run from a recorded session | `session_import.py` (scope, limits, preview, command), `session_import_readers.py`, `session_import_postman.py`, `burp_sitemap.py` (formats), `session_import_identity.py` (who sent what), `server_routes_import.py` | `test_session_import.py`, `test_session_import_run.py` |
| Files of the application, read offline (`python -m harness.app_files`) | `app_files/`: `box.py` (limits, containers), `reading.py` (what is what, which reader takes it), `texts.py` (routes, secrets), `report.py`, `crawl.py` (the start of a run), one module a kind of file | `test_app_files.py`, `test_app_files_devices.py`, `test_app_files_worst.py` |
| The application's source (`python -m harness.source_map`, `engagement.source`) | `source_map/`: `folder.py` (what is read, limits), `python_reader.py`, `tokens.py` + `value_reader.py` + `sign_reader.py` + `ruby_reader.py` (languages into `tree.py`), `rules.py` (inputs, dangerous calls, clean-ups), `flow.py` (paths), `routes*.py`, `build.py`; `source_stage.py` (what a run does with it) | `test_source_map.py`, `test_source_stage.py` |
| Scanners over the source, package names (`source.scanners`, `source.packages`) | `source_tools/`: `launch.py` (containers without a network), `readers.py`, `contract.py` (one lead a place), `packages.py`, `likelihood.py`, `stage.py`; `tool_runner.read_only_flags` | `test_source_tools.py` |
| From a finding to a fix, by the operator's command (`python -m harness.source_fix`) | `source_fix/`: `change.py` (`--since`), `write.py` (a model's patch), `sandbox.py` (containers without a network), `forms.py` (forms of an attack), `judge.py`, `pull_request.py` | `test_source_fix.py`, `testing_fixtures/fake_docker.py` |
| Inputs no page shows (`engagement.hidden_inputs`, off) | `hidden_inputs.py`; the searches in `hidden_params.py`, `learned_bodies.py`, `virtual_hosts.py`; the proof in `answer_difference.py` | `test_hidden_inputs.py` |
| Odd types and repeated names (`validators.type_confusion`, `validators.repeated_parameters`, `validators.parser_disagreement`, off) | `validators/type_confusion_validator.py`, `repeated_parameters_validator.py`, `parser_disagreement_validator.py`; gates and sender in `probe_leg.py`, inputs in `probe_inputs.py`, whose record an answer holds in `foreign_records.py` | `test_type_confusion.py`, `test_repeated_parameters.py`, `test_odd_inputs_chance.py` |
| The password-reset flow (`validators.reset_flow`, off) and the run's mailbox (`mail_sink`, off) | `validators/reset_flow_validator.py` (the leg), `reset_flow.py` (the walk, the proofs, putting back), `reset_known.py` (shapes of the captures, the token in a mail); `mail_sink.py` (SMTP receiver, `.eml` folder, Mailpit; one budget of mails a run) | `test_reset_flow.py`, `test_mail_sink.py`, `test_reset_flow_drive.py` |
| Values that change a mail, a mail command, an export or an output format (`validators.mail_header`, `mail_command`, `export_formula`, `format_string`, off) | `validators/mail_header_validator.py`, `mail_command_validator.py`, `export_formula_validator.py` with `export_cells.py` (CSV and XLSX read as files), `format_string_validator.py` | `test_output_checks.py`, `test_output_checks_chance.py`, `test_output_checks_drive.py` |
| What an uploaded file really does (`validators.upload_depth`, off) | `validators/upload_leg.py` (the gates, the upload, finding the file again, the removal), `upload_probe_files.py` (the harmless files), one `upload_*_validator.py` a check; `practice_targets.py` says where the checks marked practice may run | `test_upload_leg.py`, `test_upload_settings.py`, `test_upload_archive.py`, `test_upload_race.py`, `test_upload_depth_practice.py`, `test_upload_photo.py`, `test_upload_two_kinds.py`, `test_upload_active.py`, `test_upload_tools.py`, `test_remote_include.py`, `test_upload_depth_drive.py`, `test_practice_targets.py` |
| What a confirmed SSRF reaches (`validators.ssrf`, off) | `reach_addresses.py` (the fixed list of addresses, and the rule the sender asks at every send: `run_context_send.admit_hop`), `validators/reach_leg.py` (what the four share), one `reach_*_validator.py` a check; `injection_targets.RUNS_AFTER` starts them after `ssrf` | `test_ssrf_reach.py`, `test_ssrf_reach_ways.py`, `test_ssrf_reach_drive.py`, `test_clean_twin_reach.py` |
| Messages that are no plain request (`validators.messages`, off) | `message_settings.py` (the switches), `soap_body.py`, `grpc_web.py` with `grpc_web_body.py`, `message_inputs.py` (what a whole run needs to know of them), `event_streams.py`, `socket_messages.py` with `socket_client.py`; `validators/request_inputs.py` asks the first two for the inputs of a body | `test_message_fields.py`, `test_grpc_web.py`, `test_socket_messages.py`, `test_socket_engagement.py` |
| Applications with a language model (`validators.ai_applications`, `validators.prompt_canary.documents`, off) | `ai_applications_run.py` (once a run), `validators/assistant_talk.py` (finding, asking, reading, the repeats), `assistant_instructions_validator.py`, `prompt_canary_documents.py`, `assistant_tools_validator.py`, `mcp_server_validator.py` | `test_ai_applications.py` |
| Checks of messages (`validators.message_checks`, off) | `validators/soap_action_validator.py`, `xml_value_validator.py`, `stream_event_validator.py` | `test_message_checks.py`, `test_message_checks_drive.py`, `test_clean_twin_protocols.py` |
| Finished OAuth flows (`validators.oauth.complete_flows`, off) | `validators/oauth_flow_validator.py` (the leg), `oauth_known.py` (clients and servers from captures), `oauth_walk.py` (sign-in, consent, redirects read and not followed), `oauth_finish.py` (examination and proof); `private_sends.py` keeps codes and tokens out of every record | `test_oauth_flow.py`, `test_oauth_flow_drive.py` |
| Flaws inside the browser (`validators.browser_messages`, off) | `validators/browser_messages_validator.py`, `message_shapes.py`, `address_parts.py`; the pages and our own origin in `browser_driver_probe.py` | `test_browser_messages.py`, `test_browser_messages_rules.py`, `test_browser_messages_caller.py` |
| Injection only the browser shows (`validators.client_injection`, off) | `validators/client_injection_validator.py`, `client_injection_table.py` (what is put in, how the page is read), `page_loads.py`, `random_order.py`; the pages in `browser_driver_probe.py` | `test_client_injection.py`, `test_client_injection_rules.py`, `test_client_injection_caller.py`, `test_clean_twin_injected.py` |
| What another website gets (`validators.browser_isolation`, off) | `validators/browser_isolation_validator.py`, `isolation_reading.py`; the other site, the visitor's cookies and the network rules in `browser_driver_isolation.py`; how a site sets its login cookie in the operator's words in `stated_cookies.py`; how cookies were set in `run_context_cookies.note_attributes` | `test_browser_isolation.py`, `test_browser_isolation_reads.py`, `test_browser_isolation_network.py`, `test_browser_isolation_rules.py`, `test_browser_isolation_caller.py` |
| What a page keeps in the browser and lets in (`validators.browser_storage`, off) | `validators/browser_storage_validator.py`, `browser_login_form.py` (with `browser_driver_login.py`: the one sign-in through the page's form), `browser_policy_parts.py`, `storage_reading.py`; the port every request of that browser passes in `browser_driver_tunnel.py`; the visits in `browser_driver_storage.py` | `test_browser_storage.py`, `_scripts`, `_worker`, `_cache`, `_tunnel`, `_rules`, `_caller`; `test_clean_twin_storage.py`, `_scripts` |
| Invocation isolation, scope and credentials | `run_context.py` (`TargetTransport`; the per-send policy in `run_context_send.py`), `transport_inventory.py`, `safety_gate.py`, `scope_lock.py` | `test_run_context.py`, `test_offscope_host_lock.py` |
| Synchronised race bursts (`transport.burst_sync`) | `transport_burst.py` (`TargetTransport.execute_burst`), callers in `validators/race_condition_validator.py`, `toctou_validator.py`, `business_flow_validator.py` | `test_transport_burst.py` |
| Proof by delay (`validators.timing_proof`) | `timing_proof.py` (the judge), `validators/timing_case.py` (statements, requests), `origin_quiet.py` (one request in flight), `run_context_send.timed_send` | `test_timing_proof.py`, `test_timing_case.py`, `test_clean_twin_timing.py` |
| Stateful workflows | `workflow_engine.py`, `feature_workflow.py` | `test_workflow_engine.py` |
| Coverage applicability/proof state | `coverage_model.py`, `coverage_tracker.py`, `evidence.py` | `test_coverage_tracker.py`, `test_coverage_cases.py` |
| Escalation and second-order pairs | `chain_linker.py`, `chaining.py`, `second_order.py` | `test_chain_linker.py`, `test_second_order.py` |
| Persistence, issue aggregation and export | `store.py`, `issues.py`, `report_generator.py` | `test_issues.py`, `test_verification_state_consistency.py` |
| Model/provider selection | `ollama_client.py`, `llm_provider.py`, `coordinator.py` | `test_llm_provider.py`, `test_fail_open_telemetry.py` |

Captured analysis selects agents, parses/synthesizes their output and dispatches
validators. Engagement discovery builds role-specific request templates, ranks
work, investigates nodes, then links findings and capabilities. Shape/coverage
rules can request deterministic legs independently of an LLM label. Eligibility
is not execution: policy, budget, transport, prerequisites and evidence still
matter. Do not describe every applicable cell as executed by construction.

Confirmation has multiple meanings. `confirmed` and the oracle framework's
`verification_state` are distinct; neither an agent assertion nor a validator
name alone establishes an executed proof. Inspect `confirmation_gate.py`,
`oracle_framework.py`, and the exact caller. Registry availability does not mean
all validators are routed identically in both analysis paths. Retired verdicts
and requalification requirements live in [ORACLE_RETIREMENTS.md](../ORACLE_RETIREMENTS.md).

Evaluation code has overlapping layers: `testing/score.py` and
`testing/nightly_precision.py`, standalone `evaluation_integrity/`, and newer
`harness/{evidence_audit,coverage_summary}.py` and `evaluation/{score_provenance,eval_health}.py` helpers.
A 2026-09-19 implementation review (not retained in the repo)
identified missing consumers at `8f63511`. Subsequent commits through `57bcc02`
added consumers in `testing/score.py` (provenance), `issues.py` (proof audit),
`coverage_tracker.py` (execution summary) and the evaluation driver (health).
Use caller tests alongside helper tests; source wiring and an offline pass do not
establish live evaluation integrity or close every review requirement.

Configuration is loaded by `server.load_config()` from defaults plus local
overrides. Optional behavior may be implemented but disabled. Read the current
config and call sites before describing it as shipped/active. API/provider,
Java UI, and real-model behavior require their own boundary verification.

