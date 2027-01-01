"""The server app factory and strict typed config, at caller level.

create_app() builds the app; importing harness.server builds nothing (no
app, orchestrator, token or thread); two apps hold separate state; the routes of
create_app() are exactly the route table harness.server.app served before the
factory (captured from c1d0db35), which the Burp extension calls.
The server refuses to start (main() exits 2 and never serves; the lazy
`uvicorn harness.server:app` path raises ConfigError) on an unknown key, a wrong
type, a config.local.yaml that is not YAML or not a mapping, and a cross-field
config error. Control: a valid config.local.yaml override starts the server with it.

Passive: a temporary store; uvicorn.run is mocked, nothing listens or sends.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.routing import APIRoute

from harness import config_model, store

HARNESS = Path(__file__).resolve().parent
REPO = HARNESS.parent

# (method, path, router module, endpoint) of every route harness.server.app served
# at c1d0db35, before create_app().
ROUTE_TABLE_BEFORE_CREATE_APP = sorted([
    ('DELETE', '/engagement/{host}/evidence', 'server_routes_data', 'wipe_engagement_evidence'),
    ('DELETE', '/findings/suppress/{fingerprint}', 'server_routes_data', 'unsuppress_finding'),
    ('DELETE', '/issues/{host}/merge/{source_id}', 'server_routes_data', 'unmerge_issue'),
    ('DELETE', '/observations/{observation_id}', 'server_routes_data', 'delete_observation'),
    ('GET', '/activity', 'server_routes_admin', 'activity'),
    ('GET', '/cache/stats', 'server_routes_admin', 'cache_stats'),
    ('GET', '/effort', 'server_routes_admin', 'effort_status'),
    ('GET', '/engagement/{host}', 'server_routes_engagement', 'engagement_view'),
    ('GET', '/engagement/{host}/access-matrix', 'server_routes_engagement', 'engagement_access_matrix_view'),
    ('GET', '/engagement/{host}/declarations', 'server_routes_engagement', 'engagement_declarations_view'),
    ('GET', '/engagement/{host}/handoff', 'server_routes_reports', 'engagement_handoff_view'),
    ('GET', '/engagement/{host}/investigate', 'server_routes_investigate', 'engagement_investigate_list'),
    ('GET', '/engagement/{host}/investigate/{job_id}', 'server_routes_investigate', 'engagement_investigate_status'),
    ('GET', '/engagement/{host}/investigate/{job_id}/result', 'server_routes_investigate', 'engagement_investigate_result'),
    ('GET', '/engagement/{host}/leads', 'server_routes_reports', 'engagement_leads'),
    ('GET', '/engagement/{host}/map', 'server_routes_reports', 'engagement_app_map_view'),
    ('GET', '/engagement/{host}/writeups', 'server_routes_reports', 'engagement_writeups'),
    ('GET', '/findings/suppressions', 'server_routes_data', 'list_suppressions'),
    ('GET', '/findings/{finding_ref}/evidence', 'server_routes_reports', 'finding_evidence'),
    ('GET', '/health', 'server_routes_admin', 'health'),
    ('GET', '/health/details', 'server_routes_admin', 'health_details'),
    ('GET', '/hosts/{host}/sessions', 'server_routes_data', 'sessions_for_host'),
    ('GET', '/identities', 'server_routes_data', 'get_identities'),
    ('GET', '/issues/{host}/merges', 'server_routes_data', 'list_issue_merges'),
    ('GET', '/knowledge', 'server_routes_ingest', 'list_knowledge'),
    ('GET', '/models', 'server_routes_admin', 'list_models'),
    ('GET', '/observations/{observation_id}', 'server_routes_data', 'get_observation'),
    ('GET', '/pairing/check', 'server_routes_admin', 'pairing_check'),
    ('GET', '/report', 'server_routes_reports', 'report'),
    ('GET', '/report/sarif', 'server_routes_reports', 'report_sarif'),
    ('GET', '/run-provenance', 'server_routes_admin', 'run_provenance'),
    ('GET', '/settings', 'server_routes_admin', 'get_settings'),
    ('GET', '/telemetry', 'server_routes_admin', 'telemetry'),
    ('GET', '/test-plans/{plan_id}', 'server_routes_ingest', 'test_plan'),
    ('GET', '/tools', 'server_routes_ingest', 'tools_catalog'),
    ('POST', '/active-probe', 'server_routes_active', 'active_probe'),
    ('POST', '/analyze', 'server_routes_ingest', 'analyze'),
    ('POST', '/cache/clear', 'server_routes_admin', 'cache_clear'),
    ('POST', '/cache/disable', 'server_routes_admin', 'cache_disable'),
    ('POST', '/cache/enable', 'server_routes_admin', 'cache_enable'),
    ('POST', '/crawl', 'server_routes_active', 'crawl_endpoint'),
    ('POST', '/crawl-roles', 'server_routes_active', 'crawl_roles_endpoint'),
    ('POST', '/effort/confirm-overspend', 'server_routes_admin', 'confirm_overspend'),
    ('POST', '/engagement/{host}/advance', 'server_routes_active', 'engagement_advance'),
    ('POST', '/engagement/{host}/investigate', 'server_routes_investigate', 'engagement_investigate'),
    ('POST', '/engagement/{host}/investigate/{job_id}/cancel', 'server_routes_investigate', 'engagement_investigate_cancel'),
    ('GET', '/engagement/{host}/investigate/{job_id}/steer', 'server_routes_steering', 'engagement_investigate_steering'),
    ('POST', '/engagement/{host}/investigate/{job_id}/steer', 'server_routes_steering', 'engagement_investigate_steer'),
    ('POST', '/engagement/{host}/run', 'server_routes_active', 'engagement_run'),
    ('POST', '/engagements/close', 'server_routes_data', 'close_engagement_store'),
    ('POST', '/estimate', 'server_routes_ingest', 'estimate'),
    ('POST', '/findings/suppress', 'server_routes_data', 'suppress_finding'),
    ('POST', '/identities', 'server_routes_data', 'create_identity'),
    ('POST', '/identities/session-headers', 'server_routes_active', 'set_identity_session_headers'),
    ('POST', '/issues/{host}/merge', 'server_routes_data', 'merge_issues'),
    ('POST', '/knowledge', 'server_routes_ingest', 'add_knowledge'),
    ('POST', '/models/select', 'server_routes_admin', 'select_model'),
    ('POST', '/observations/{observation_id}/attribution', 'server_routes_data', 'correct_observation_attribution'),
    ('POST', '/plan-allocation', 'server_routes_ingest', 'plan_allocation_endpoint'),
    ('POST', '/prioritize', 'server_routes_ingest', 'prioritize'),
    ('POST', '/probe-missing-auth', 'server_routes_active', 'probe_missing_auth_endpoint'),
    ('POST', '/retry-agents', 'server_routes_ingest', 'retry_agents'),
    ('POST', '/scan/confidential', 'server_routes_ingest', 'scan_confidential'),
    ('POST', '/sessions', 'server_routes_data', 'create_session'),
    ('POST', '/settings', 'server_routes_admin', 'update_settings'),
    ('POST', '/test-plans/{plan_id}/dispatch', 'server_routes_ingest', 'dispatch_test_plan'),
    ('POST', '/test-plans/{plan_id}/observations', 'server_routes_ingest', 'plan_observations'),
    ('POST', '/tools/recommend', 'server_routes_ingest', 'tools_recommend'),
    ('POST', '/validation-results', 'server_routes_ingest', 'validation_result'),
    ('PUT', '/engagement/{host}/access-matrix', 'server_routes_engagement', 'engagement_access_matrix_answer'),
    ('PUT', '/engagement/{host}/declarations', 'server_routes_engagement', 'engagement_declarations_save')
])
# The routes added since, by router module: the unsafe-mode agent's.
ROUTES_ADDED_SINCE = sorted([
    ('GET', '/report/export', 'server_routes_exports', 'report_export'),
    ('GET', '/evidence/pictures/{digest}', 'server_routes_exports', 'evidence_picture'),
    ('GET', '/analyze/jobs/{job_id}', 'server_routes_analysis_jobs', 'analysis_job_status'),
    ('POST', '/analyze/jobs', 'server_routes_analysis_jobs', 'analysis_job_start'),
    ('POST', '/analyze/jobs/{job_id}/cancel', 'server_routes_analysis_jobs', 'analysis_job_cancel'),
    ('GET', '/unsafe-agent/runs/{run_id}', 'server_routes_unsafe_agent', 'unsafe_agent_status'),
    ('GET', '/unsafe-agent/runs/{run_id}/approvals', 'server_routes_unsafe_agent', 'unsafe_agent_approvals'),
    ('GET', '/unsafe-agent/runs/{run_id}/approvals/{request_id}', 'server_routes_unsafe_agent',
     'unsafe_agent_approval'),
    ('POST', '/unsafe-agent/runs', 'server_routes_unsafe_agent', 'unsafe_agent_start'),
    ('POST', '/unsafe-agent/runs/{run_id}/approvals/{request_id}', 'server_routes_unsafe_agent',
     'unsafe_agent_answer'),
    ('POST', '/unsafe-agent/runs/{run_id}/cancel', 'server_routes_unsafe_agent', 'unsafe_agent_cancel'),
    ('POST', '/unsafe-agent/runs/{run_id}/pause', 'server_routes_unsafe_agent', 'unsafe_agent_pause'),
    ('POST', '/unsafe-agent/runs/{run_id}/resume', 'server_routes_unsafe_agent', 'unsafe_agent_resume'),
    ('POST', '/unsafe-agent/runs/{run_id}/steer', 'server_routes_unsafe_agent', 'unsafe_agent_steer'),
])


# The web UI's routes (harness/server_routes_ui.py), added after create_app().
WEB_UI_ROUTES = [
    ('GET', '/ui', 'server_routes_ui', 'ui_index_html'),
    ('GET', '/ui/app.css', 'server_routes_ui', 'ui_app_css'),
    ('GET', '/ui/app.js', 'server_routes_ui', 'ui_app_js'),
    ('GET', '/ui/refresh.js', 'server_routes_ui', 'ui_refresh_js'),
    ('GET', '/ui/run_reports.js', 'server_routes_ui', 'ui_run_reports_js'),
    ('GET', '/ui/runs.js', 'server_routes_ui', 'ui_runs_js'),
    ('GET', '/ui/start.js', 'server_routes_ui', 'ui_start_js'),
    ('GET', '/ui/start_import.js', 'server_routes_ui', 'ui_start_import_js'),
    ('GET', '/ui/agents.js', 'server_routes_ui', 'ui_agents_js'),
    ('GET', '/ui/settings.js', 'server_routes_ui', 'ui_settings_js'),
    ('GET', '/ui/tools.js', 'server_routes_ui', 'ui_tools_js'),
    ('GET', '/ui/unsafe_limits.js', 'server_routes_ui', 'ui_unsafe_limits_js'),
    ('GET', '/ui/unsafe_agent.js', 'server_routes_ui', 'ui_unsafe_agent_js'),
    ('GET', '/ui/team.js', 'server_routes_ui', 'ui_team_js'),
    ('GET', '/ui/boot.js', 'server_routes_ui', 'ui_boot_js'),
    ('GET', '/ui/api/agents', 'server_routes_ui', 'ui_agents'),
    ('GET', '/ui/api/catalog', 'server_routes_ui', 'ui_catalog'),
    ('GET', '/ui/api/overview', 'server_routes_ui', 'ui_overview'),
    ('GET', '/ui/api/runs', 'server_routes_ui', 'ui_runs'),
    ('GET', '/ui/api/runs/{job_id}', 'server_routes_ui', 'ui_run'),
    ('GET', '/ui/api/runs/{job_id}/artifacts/{kind}', 'server_routes_ui', 'ui_run_artifact'),
    ('GET', '/ui/api/runs/{job_id}/events', 'server_routes_ui', 'ui_run_events'),
    ('GET', '/ui/api/runs/{job_id}/findings', 'server_routes_ui', 'ui_run_findings'),
    ('GET', '/ui/api/runs/{job_id}/reports', 'server_routes_ui', 'ui_run_reports'),
    ('POST', '/ui/api/engagement/{host}/investigate', 'server_routes_ui', 'ui_profile_investigate'),
    ('POST', '/ui/api/session-import', 'server_routes_import', 'session_import_preview'),
]

# P52 and P53: what a program may ask, and shared work.
WEB_UI_ROUTES += [
    ('GET', '/automation/hosts/{host}/coverage', 'server_routes_automation', 'automation_coverage'),
    ('GET', '/automation/hosts/{host}/issues', 'server_routes_automation', 'automation_issues'),
    ('GET', '/automation/hosts/{host}/issues/{issue_id}', 'server_routes_automation', 'automation_issue'),
    ('GET', '/automation/profiles', 'server_routes_automation', 'automation_profiles'),
    ('GET', '/automation/runs', 'server_routes_automation', 'automation_runs'),
    ('GET', '/automation/runs/{job_id}', 'server_routes_automation', 'automation_run'),
    ('POST', '/automation/profiles/{name}/start', 'server_routes_automation', 'automation_start'),
    ('POST', '/automation/runs/{job_id}/stop', 'server_routes_automation', 'automation_stop'),
    ('GET', '/team/audit', 'server_routes_team', 'team_audit_page'),
    ('GET', '/team/audit/export', 'server_routes_team', 'team_audit_export'),
    ('GET', '/team/issues/{host}', 'server_routes_team', 'team_issues'),
    ('GET', '/team/issues/{host}/{issue_id}', 'server_routes_team', 'team_issue'),
    ('POST', '/team/issues/{host}/{issue_id}', 'server_routes_team', 'team_issue_change'),
]


def _route_table(app) -> list:
    return sorted((method, r.path, r.endpoint.__module__.split(".")[-1], r.endpoint.__name__)
                  for r in app.routes if isinstance(r, APIRoute) for method in r.methods)


class _TempStore(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp(prefix="create_app_")
        self.tmp = Path(tmp)
        self.addCleanup(shutil.rmtree, tmp, True)
        self.addCleanup(setattr, store, "_DB_PATH", store._DB_PATH)
        store._DB_PATH = self.tmp / "state.db"


class CreateAppTests(_TempStore):
    def test_create_app_serves_the_route_table_from_before_the_factory(self):
        from harness import server
        app = server.create_app(publish_token=lambda token: False)
        self.assertEqual(_route_table(app), sorted(ROUTE_TABLE_BEFORE_CREATE_APP + WEB_UI_ROUTES
                                                 + ROUTES_ADDED_SINCE))

    def test_negative_control_a_missing_router_changes_the_table(self):
        from harness import server
        routers = tuple(m for m in server.router_modules() if not m.__name__.endswith("_data"))
        app = server.create_app(publish_token=lambda token: False, routers=routers)
        self.assertNotEqual(_route_table(app), sorted(ROUTE_TABLE_BEFORE_CREATE_APP + WEB_UI_ROUTES
                                                    + ROUTES_ADDED_SINCE))

    def test_the_burp_extension_paths_are_served(self):
        paths = {path for _, path, _, _ in ROUTE_TABLE_BEFORE_CREATE_APP + ROUTES_ADDED_SINCE}
        # HarnessClient is the extension's HTTP client to this server.
        java = next((REPO / "burp-extension").rglob("HarnessClient.java")).read_text(encoding="utf-8")
        literals = {lit.split("?")[0] for lit in re.findall(r'"(/[a-z][A-Za-z0-9_/{}.?=&-]*)"', java)}
        self.assertIn("/analyze", literals)
        missing = sorted(lit for lit in literals if not any(lit in path for path in paths))
        self.assertEqual(missing, [])

    def test_two_apps_hold_separate_state(self):
        from harness import server
        a = server.create_app(publish_token=lambda token: False)
        b = server.create_app(publish_token=lambda token: False)
        sa, sb = a.state.harness_server, b.state.harness_server
        self.assertIsNot(sa, sb)
        self.assertIsNot(sa.orchestrator, sb.orchestrator)
        self.assertIsNot(sa._INVESTIGATE_JOBS, sb._INVESTIGATE_JOBS)
        self.assertNotEqual(sa._mutation_token(), sb._mutation_token())
        from fastapi.testclient import TestClient
        with TestClient(a, base_url="http://localhost") as client:
            ok = client.get("/settings", headers={"Authorization": f"Bearer {sa._mutation_token()}"})
            other = client.get("/settings", headers={"Authorization": f"Bearer {sb._mutation_token()}"})
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertEqual(other.status_code, 401, other.text)

    def test_routers_receive_the_server_object_not_a_module(self):
        from harness import server
        app = server.create_app(publish_token=lambda token: False)
        srv = app.state.harness_server
        self.assertIsInstance(srv, server.HarnessServer)
        self.assertIs(srv.app, app)

    def test_the_module_resolves_only_app(self):
        """The module facade is gone. harness.server resolves `app` (for
        uvicorn) and nothing of an app's own: its state and helpers are on the
        HarnessServer, and patching them on the module is an error."""
        from harness import server
        with patch.object(server, "_DEFAULT_APP", None):
            self.assertIs(server.app.state.harness_server.app, server.app)
            for name in ("orchestrator", "_BEARER_TOKEN", "_require_active_scope",
                         "_INVESTIGATE_JOBS", "engagement_investigate"):
                with self.subTest(name=name), self.assertRaises(AttributeError):
                    getattr(server, name)
            with self.assertRaises(AttributeError):
                with patch.object(server, "_require_active_scope", lambda *a, **k: "patched"):
                    pass


class ImportHasNoSideEffectsTests(unittest.TestCase):
    def test_importing_harness_server_builds_nothing(self):
        probe = textwrap.dedent("""
            import threading
            import harness.orchestrator as orch
            built = []
            real_init = orch.Orchestrator.__init__
            def spy(self, *a, **k):
                built.append(1)
                return real_init(self, *a, **k)
            orch.Orchestrator.__init__ = spy
            import harness.server as server
            print(len(built), threading.active_count(), vars(server)["_DEFAULT_APP"] is None,
                  "app" in vars(server))
        """)
        out = subprocess.run([sys.executable, "-c", probe], cwd=REPO, capture_output=True,
                             text=True, timeout=300, env={**__import__("os").environ, "PYTHONPATH": str(REPO)})
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        self.assertEqual(out.stdout.split()[-4:], ["0", "1", "True", "False"], out.stdout)


class StrictConfigStartupTests(_TempStore):
    """python -m harness.server refuses to start on any config error."""

    def run_main(self, local_text: str | None):
        from harness import server
        local = self.tmp / "config.local.yaml"
        if local_text is not None:
            local.write_text(textwrap.dedent(local_text), encoding="utf-8")
        with patch.object(server, "LOCAL_CONFIG_PATH", local), \
                patch.object(server, "_write_token_lockfile", lambda token: False), \
                patch("uvicorn.run") as serve, \
                patch("sys.stderr") as stderr:
            code = server.main()
        printed = "".join(str(c.args[0]) for c in stderr.write.call_args_list if c.args)
        return code, serve, printed

    def assert_refused(self, local_text, *needles):
        code, serve, printed = self.run_main(local_text)
        self.assertEqual(code, 2, printed)
        serve.assert_not_called()
        self.assertIn("refusing to start", printed)
        for needle in needles:
            self.assertIn(needle, printed)

    def test_an_unknown_key_stops_startup(self):
        self.assert_refused("validators:\n  activ_enabled: true\n", "validators.activ_enabled",
                            "unknown key")
        self.assert_refused("bogus_section: {x: 1}\n", "bogus_section", "unknown key")

    def test_a_wrong_type_stops_startup(self):
        self.assert_refused('validators:\n  active_enabled: "false"\n',
                            "validators.active_enabled", "valid boolean")
        self.assert_refused('server:\n  port: "8787"\n', "server.port", "valid integer")

    def test_a_bad_local_config_file_stops_startup(self):
        self.assert_refused("server: [unclosed\n", "config.local.yaml", "not valid YAML")
        self.assert_refused("- just\n- a list\n", "config.local.yaml", "must be a mapping")

    def test_a_cross_field_error_stops_startup(self):
        self.assert_refused("validators:\n  allow_mutating_replay: true\n",
                            "allow_mutating_replay is true but validators.active_enabled is false")

    def test_control_a_valid_override_starts_with_it(self):
        code, serve, printed = self.run_main("server:\n  port: 8799\nollama:\n  num_ctx: 8192\n")
        self.assertEqual(code, 0, printed)
        serve.assert_called_once()
        self.assertEqual(serve.call_args.kwargs["port"], 8799)
        self.assertFalse(serve.call_args.kwargs["reload"])
        app = serve.call_args.args[0]
        self.assertEqual(app.state.harness_server.typed_config.server.port, 8799)
        self.assertEqual(app.state.harness_server.config["ollama"]["num_ctx"], 8192)
        # No config.local.yaml at all also starts.
        code, serve, printed = self.run_main(None)
        self.assertEqual((code, serve.call_count), (0, 1), printed)

    def test_uvicorn_binds_the_typed_host_and_port(self):
        import dataclasses
        from harness import server
        code, serve, printed = self.run_main('server:\n  host: "localhost"\n  port: 8798\n')
        self.assertEqual(code, 0, printed)
        self.assertEqual((serve.call_args.kwargs["host"], serve.call_args.kwargs["port"]),
                         ("localhost", 8798))
        # The bind comes from `typed`, not the dict: a LoadedConfig whose dict names
        # another host and port binds the typed ones.
        loaded = config_model.build_config({"server": {"host": "localhost", "port": 8797}})
        stale = dataclasses.replace(loaded, data=config_model.shipped_config())
        with patch.object(server, "load_typed_config", return_value=stale), \
                patch.object(server, "_write_token_lockfile", lambda token: False), \
                patch("uvicorn.run") as serve:
            self.assertEqual(server.main(), 0)
        self.assertEqual((serve.call_args.kwargs["host"], serve.call_args.kwargs["port"]),
                         ("localhost", 8797))
        # Negative control: a quoted port the dict read would have handed uvicorn
        # stops startup instead.
        self.assert_refused('server:\n  port: "8798"\n', "server.port", "valid integer")

    def test_the_lazy_uvicorn_app_raises_on_a_bad_config(self):
        """`uvicorn harness.server:app` resolves `app` on first access: a bad config
        raises ConfigError there, so uvicorn exits instead of serving."""
        import harness.server as server
        local = self.tmp / "config.local.yaml"
        local.write_text("server:\n  prot: 1\n", encoding="utf-8")
        with patch.object(server, "_DEFAULT_APP", None), \
                patch.object(server, "LOCAL_CONFIG_PATH", local):
            with self.assertRaises(config_model.ConfigError) as caught:
                server.app
            self.assertIsNone(vars(server)["_DEFAULT_APP"])
        self.assertIn("server.prot", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
