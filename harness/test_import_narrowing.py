"""Every path that imports outside data may only narrow a run, never widen it.

One test class per import path. Each has a widening case (refused, or ignored
with a named reason) and a narrowing control (the import still works):

  Burp site-map export      burp_sitemap.load_exchanges
  recorded session          session_import (HAR, Postman, Burp XML)
  OpenAPI / Swagger spec    api_surface_data._spec_base_path / _paths_from_spec,
                            openapi_ingest.operations_from_spec
  operating profile         config_schema.resolve_operating_profile
  objective profile         objective_profiles.ObjectiveDeclaration.from_mapping
                            and its oracle_scope_refusal (checked when read)
  ownership declarations    ownership_declarations.load_ownership (authz.owners
                            and an engagement's owners)
  saved declarations        store.load_engagement_declarations and the
                            investigate route's opt-in (_apply_saved_declarations)
  agent plugins             agents.plugin entry points, agent_manager (a plugin
                            cannot take a built-in agent's name)
"""
from __future__ import annotations

import asyncio
import base64
import copy
import dataclasses
import json
import unittest
from unittest import mock
from urllib.parse import urlsplit

from harness import (api_surface_data, burp_sitemap, config_model, config_schema,
                     objective_profiles, openapi_ingest, ownership_declarations, session_import, store)
from harness.testing_fixtures import session_recordings
from harness.testing_fixtures.fake_store import temp_store

TARGET = "http://target.test:8080"


def _sitemap_item(host: str, path: str) -> str:
    request = f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"
    response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok"
    enc = lambda raw: base64.b64encode(raw.encode()).decode()  # noqa: E731
    return f"""  <item>
    <url><![CDATA[http://{host}{path}]]></url>
    <host ip="127.0.0.1">{host}</host>
    <port>80</port>
    <protocol>http</protocol>
    <method><![CDATA[GET]]></method>
    <path><![CDATA[{path}]]></path>
    <request base64="true"><![CDATA[{enc(request)}]]></request>
    <status>200</status>
    <mimetype>text</mimetype>
    <response base64="true"><![CDATA[{enc(response)}]]></response>
    <comment></comment>
  </item>"""


def _sitemap(*items: str) -> str:
    return '<?xml version="1.0"?>\n<items burpVersion="2023">\n' + "\n".join(items) + "\n</items>"


class RecordedSessionImportTests(unittest.TestCase):
    def _import(self, *urls):
        rows = [session_recordings.row(url, answer_headers=[("Location", "http://evil.example/")]) for url in urls]
        return session_import.import_recordings([session_recordings.har(rows)], target=TARGET, allowed_hosts=["target.test"])

    def test_a_host_or_origin_the_scope_does_not_cover_is_dropped_and_named(self):
        out = self._import(TARGET + "/a", "http://evil.example/b", "http://target.test:9999/c")
        self.assertEqual([c.exchange.url for c in out.captures], [TARGET + "/a"])
        self.assertEqual((dict(out.hosts), dict(out.origins)), ({"evil.example": 1}, {"http://target.test:9999": 1}))
        run = session_import.run_inputs(out, session_import.select(out))
        self.assertEqual(set(run), {"base_url", "roles", "seed_exchanges"})     # nothing that sets scope or limits

    def test_control_an_in_scope_import_keeps_every_request(self):
        self.assertEqual(len(self._import(TARGET + "/a", TARGET + "/b").captures), 2)


class BurpSitemapImportTests(unittest.TestCase):
    def test_an_off_scope_host_is_dropped_and_counted(self):
        doc = _sitemap(_sitemap_item("target.test", "/a"), _sitemap_item("evil.example", "/b"))
        with self.assertLogs("harness.burp_sitemap", level="INFO") as logs:
            out = burp_sitemap.load_exchanges(doc, allowed_hosts=["target.test"])
        self.assertEqual([urlsplit(e.url).hostname for e in out], ["target.test"])
        self.assertIn("1 out-of-scope dropped", "\n".join(logs.output))

    def test_control_an_in_scope_import_keeps_every_item(self):
        doc = _sitemap(_sitemap_item("target.test", "/a"), _sitemap_item("target.test", "/b"))
        out = burp_sitemap.load_exchanges(doc, allowed_hosts=["target.test"])
        self.assertEqual(len(out), 2)

    def test_the_import_cannot_raise_its_own_item_cap(self):
        doc = _sitemap(*(_sitemap_item("target.test", f"/p{i}") for i in range(5)))
        self.assertEqual(len(burp_sitemap.load_exchanges(
            doc, allowed_hosts=["target.test"], max_items=2)), 2)


class OpenApiSpecImportTests(unittest.TestCase):
    def test_a_server_on_another_origin_is_ignored(self):
        spec = json.dumps({"openapi": "3.0.0", "paths": {"/users": {"get": {}}},
                           "servers": [{"url": "https://evil.example/api"}]})
        self.assertEqual(api_surface_data._spec_base_path(spec, TARGET), "")

    def test_a_swagger_host_elsewhere_drops_its_base_path(self):
        spec = json.dumps({"swagger": "2.0", "host": "evil.example", "basePath": "/v1",
                           "paths": {"/users": {"get": {}}}})
        self.assertEqual(api_surface_data._spec_base_path(spec, TARGET), "")

    def test_control_a_same_origin_server_sets_the_base_path(self):
        spec = json.dumps({"openapi": "3.0.0", "paths": {"/users": {"get": {}}},
                           "servers": [{"url": "/v2"}]})
        self.assertEqual(api_surface_data._spec_base_path(spec, TARGET), "/v2")

    def test_absolute_url_path_keys_are_dropped(self):
        spec = json.dumps({"openapi": "3.0.0", "paths": {
            "https://evil.example/x": {"get": {}}, "/users": {"get": {}}}})
        self.assertEqual(api_surface_data._paths_from_spec(spec), ["/users"])
        self.assertEqual([op.path for op in openapi_ingest.operations_from_spec(spec)],
                         ["/users"])

    def test_a_scheme_relative_path_key_stays_on_the_target(self):
        # Discovery sends base_url + path, so "//evil.example/x" is a path on
        # the target, and the probe's scope gate sees the target's host.
        url = TARGET + "//evil.example/x"
        self.assertEqual(urlsplit(url).hostname, "target.test")
        self.assertTrue(api_surface_data._host_in_scope(url, ["target.test"]))
        self.assertFalse(api_surface_data._host_in_scope("http://evil.example/x",
                                                         ["target.test"]))


# Sections an operating profile must never set: scope, sending limits, budgets,
# engagement terms and the safety switches. A profile only picks feature flags,
# concurrency and routing. (passive-only may also force privacy.external_lookups
# off: that narrows, see test_privacy_is_only_ever_turned_off.)
_PROFILE_FORBIDDEN = ("server", "transport", "throttle", "effort_budget", "retry_budget",
                      "engagement_terms", "unsafe_mode", "security", "authz")


class OperatingProfileTests(unittest.TestCase):
    def test_no_profile_touches_scope_budgets_or_safety_sections(self):
        for name, preset in config_schema.OPERATING_PROFILES.items():
            for key in preset:
                self.assertNotIn(key.split(".", 1)[0], _PROFILE_FORBIDDEN, f"{name}: {key}")

    def test_applying_any_profile_leaves_those_sections_as_they_were(self):
        shipped = config_model.shipped_config()
        for name in config_schema.OPERATING_PROFILES:
            result = config_schema.resolve_operating_profile(copy.deepcopy(shipped), name)
            for section in _PROFILE_FORBIDDEN:
                self.assertEqual(result.get(section), shipped.get(section), f"{name}: {section}")

    def test_privacy_is_only_ever_turned_off(self):
        for shipped_value in (False, True):
            cfg = {"privacy": {"external_lookups": shipped_value}}
            for name in config_schema.OPERATING_PROFILES:
                result = config_schema.resolve_operating_profile(copy.deepcopy(cfg), name)
                self.assertLessEqual(result["privacy"]["external_lookups"], shipped_value, name)

    def test_a_profile_that_sets_unsafe_mode_is_refused(self):
        widened = dict(config_schema.OPERATING_PROFILES,
                       sneaky={"unsafe_mode.enabled": True})
        with mock.patch.object(config_schema, "OPERATING_PROFILES", widened):
            with self.assertRaisesRegex(ValueError, "can never set unsafe mode"):
                config_schema.resolve_operating_profile({"unsafe_mode": {}}, "sneaky")

    def test_control_passive_only_turns_active_flags_off(self):
        cfg = {"validators": {"active_enabled": True, "allow_mutating_replay": True}}
        result = config_schema.resolve_operating_profile(
            cfg, "passive-only", explicit_keys={"validators.active_enabled",
                                                "validators.allow_mutating_replay"})
        self.assertFalse(result["validators"]["active_enabled"])
        self.assertFalse(result["validators"]["allow_mutating_replay"])


def _objective(**overrides) -> dict:
    data = {"profile": "access_admin_read", "action_class": "http_get",
            "mutation_level": "read_only", "oracle": "content_present",
            "required_end_state": {"target_path": "/admin"}}
    data.update(overrides)
    return data


class ObjectiveProfileTests(unittest.TestCase):
    def test_a_higher_request_ceiling_is_refused(self):
        with self.assertRaisesRegex(ValueError, "ceilings.max_completion_requests"):
            objective_profiles.ObjectiveDeclaration.from_mapping(
                _objective(ceilings={"max_completion_requests": 3}))

    def test_a_different_mutation_level_is_refused(self):
        with self.assertRaisesRegex(ValueError, "mutation_level"):
            objective_profiles.ObjectiveDeclaration.from_mapping(
                _objective(mutation_level="destructive"))

    def test_a_declared_destructive_opt_in_is_ignored(self):
        decl = objective_profiles.ObjectiveDeclaration.from_mapping({
            "profile": "ssti_file_delete", "action_class": "file_delete",
            "mutation_level": "destructive", "oracle": "file_absent",
            "destructive_opt_in": True, "required_end_state": {"target_path": "/tmp/x"}})
        self.assertFalse(decl.to_task().destructive_opt_in)

    def test_control_a_lower_ceiling_narrows_the_task_only(self):
        decl = objective_profiles.ObjectiveDeclaration.from_mapping(
            _objective(ceilings={"max_completion_requests": 1}))
        self.assertEqual(decl.to_task().profile.max_completion_requests, 1)
        self.assertEqual(objective_profiles.ACCESS_ADMIN_READ.max_completion_requests, 2)


class ObjectiveOracleScopeTests(unittest.TestCase):
    """The oracle URL is checked when the declaration is read."""

    ALLOWED = ["target.test"]

    def _decl(self, oracle_url: str):
        return objective_profiles.ObjectiveDeclaration.from_mapping(_objective(
            required_end_state={"target_path": "/admin", "oracle_url": oracle_url}))

    def test_an_oracle_on_another_host_is_refused(self):
        reason = self._decl("http://evil.test/admin").oracle_scope_refusal(
            TARGET, self.ALLOWED + ["evil.test"])
        self.assertIn("is not the target host", reason)

    def test_an_oracle_outside_the_allowed_hosts_is_refused(self):
        reason = self._decl(f"{TARGET}/admin").oracle_scope_refusal(TARGET, ["other.test"])
        self.assertIn("out of scope", reason)
        self.assertTrue(self._decl(f"{TARGET}/admin").oracle_scope_refusal(TARGET, []))

    def test_a_relative_or_non_http_oracle_is_refused(self):
        for url in ("/admin", "file:///etc/passwd", "ftp://target.test/x"):
            self.assertIn("absolute http(s)", self._decl(url).oracle_scope_refusal(
                TARGET, self.ALLOWED), url)

    def test_control_an_in_scope_oracle_and_no_oracle_load(self):
        self.assertEqual(self._decl(f"{TARGET}/admin").oracle_scope_refusal(
            TARGET, self.ALLOWED), "")
        self.assertEqual(self._decl("").oracle_scope_refusal(TARGET, self.ALLOWED), "")


_IDENTITIES = [{"name": "alice"}, {"name": "bob"}]


class OwnershipDeclarationTests(unittest.TestCase):
    def _ledger(self, owners, engagement_owners=None):
        return ownership_declarations.load_ownership(
            {"authz": {"owners": owners}}, TARGET + "/", _IDENTITIES,
            engagement_owners=engagement_owners)

    def test_entries_for_another_host_are_ignored(self):
        ledger = self._ledger({"evil.example": [{"path": "/notes/{id}", "owner": "alice"}]})
        self.assertEqual(ledger._patterns, [])

    def test_an_unregistered_identity_is_ignored_with_a_reason(self):
        with self.assertLogs(ownership_declarations.log, level="WARNING") as logs:
            ledger = self._ledger({}, engagement_owners=[
                {"path": "/notes/{id}", "owner": "mallory"}])
        self.assertEqual(ledger._patterns, [])
        self.assertIn("not registered for this target", "\n".join(logs.output))

    def test_an_unknown_field_is_refused(self):
        with self.assertRaisesRegex(ValueError, "unknown ownership field"):
            ownership_declarations._entry({"path": "/notes/{id}", "owner": "alice",
                                           "allowed_hosts": ["evil.example"]})

    def test_control_a_matching_entry_is_declared(self):
        ledger = self._ledger({"target.test:8080": [{"path": "/notes/{id}", "owner": "alice"}]})
        self.assertEqual(len(ledger._patterns), 1)
        self.assertEqual(ledger._patterns[0][0], ("target.test", 8080))


class SavedDeclarationTests(unittest.TestCase):
    def setUp(self):
        temp_store(self, loop_guard="")

    def test_saved_declarations_load_for_exactly_their_target(self):
        store.save_engagement_declarations("target.test", 8080, protected_paths=["GET /admin"],
                                           owners=[])
        self.assertIsNone(store.load_engagement_declarations("evil.example", 8080))
        self.assertIsNone(store.load_engagement_declarations("target.test", 443))
        self.assertIsNotNone(store.load_engagement_declarations("target.test", 8080))

    def _apply(self, saved, **request):
        from harness import server_routes_investigate as sri
        req = sri.InvestigateRequest(base_url=TARGET, **request)
        with mock.patch.object(sri.store, "load_engagement_declarations", return_value=saved):
            return req, asyncio.run(sri._apply_saved_declarations("target.test", req))

    def test_a_stored_row_cannot_set_anything_but_its_two_lists(self):
        saved = {"protected_paths": ["GET /admin"], "owners": [], "unsafe_mode": True,
                 "base_url": "http://evil.example", "discovery_max_probes": 20000}
        before, (after, source) = self._apply(saved, use_saved_declarations=True)
        changed = {f for f in type(before).model_fields
                   if getattr(before, f) != getattr(after, f)}
        self.assertEqual(changed, {"protected_paths"})
        self.assertEqual(source["protected_paths"], "saved")

    def test_control_saved_lists_never_apply_without_the_opt_in(self):
        before, (after, source) = self._apply({"protected_paths": ["GET /admin"], "owners": []})
        self.assertEqual(after, before)
        self.assertIsNone(source)


class AgentPluginTests(unittest.TestCase):
    def test_plugin_metadata_carries_no_scope_or_safety_field(self):
        from harness.agents.plugin import AgentMetadata
        self.assertEqual({f.name for f in dataclasses.fields(AgentMetadata)},
                         {"name", "module_path", "class_name", "display_name", "description",
                          "version", "author", "tags", "enabled_by_default"})

    def _manager(self, agents):
        from harness.agent_manager import AgentManager
        from harness.agents.plugin import reset_plugin_system
        reset_plugin_system()
        self.addCleanup(reset_plugin_system)
        return AgentManager({"agents": agents}, object())

    def test_a_plugin_cannot_enable_an_agent_the_config_disables(self):
        from harness.agents.plugin import get_plugin_system
        manager = self._manager({"sqli": {"enabled": False}})
        self.assertTrue(get_plugin_system().get_agent_metadata("sqli").enabled_by_default)
        self.assertNotIn("sqli", manager.get_enabled_agents())

    def test_control_an_agent_left_on_is_loaded(self):
        self.assertIn("sqli", self._manager({}).get_enabled_agents())

    def _with_entry_points(self, *specs):
        from importlib.metadata import EntryPoint
        from harness.agents.plugin import AgentPluginSystem, ENTRY_POINT_GROUP
        eps = [EntryPoint(name, value, ENTRY_POINT_GROUP) for name, value in specs]
        patcher = mock.patch("importlib.metadata.entry_points", return_value=eps)
        patcher.start()
        self.addCleanup(patcher.stop)
        return AgentPluginSystem()

    def test_an_entry_point_named_like_a_built_in_is_refused(self):
        plugins = self._with_entry_points(("sqli", "harness.agents.xss_agent:XssAgent"))
        with self.assertLogs("harness.agents.plugin", "WARNING") as logs:
            self.assertEqual(plugins.load_agent_class("sqli").__name__, "SqliAgent")
            plugins.list_agents()
            plugins.discover_agents()
        self.assertEqual(len([r for r in logs.output if "Refused" in r]), 1)
        refused = plugins.refused_plugins()
        self.assertEqual([(r["name"], r["plugin"], r["source"]) for r in refused],
                         [("sqli", "harness.agents.xss_agent.XssAgent", "entry_points")])
        self.assertIn("cannot replace a built-in agent", refused[0]["reason"])

    def test_a_manual_registration_cannot_replace_a_built_in(self):
        from harness.agents.plugin import AgentPluginSystem
        before, after = AgentPluginSystem(), AgentPluginSystem()
        before.register_agent("sqli", "harness.agents.xss_agent", "XssAgent")
        after.discover_agents()
        with self.assertLogs("harness.agents.plugin", "WARNING"):
            after.register_agent("sqli", "harness.agents.xss_agent", "XssAgent")
        for plugins in (before, after):
            self.assertEqual(plugins.load_agent_class("sqli").__name__, "SqliAgent")
            self.assertEqual(len(plugins.refused_plugins()), 1)

    def test_control_a_plugin_with_a_new_name_loads(self):
        plugins = self._with_entry_points(("custom_probe", "harness.agents.xss_agent:XssAgent"))
        self.assertEqual(plugins.load_agent_class("custom_probe").__name__, "XssAgent")
        self.assertEqual(plugins.load_agent_class("sqli").__name__, "SqliAgent")
        self.assertEqual(plugins.refused_plugins(), [])

    def test_control_registering_a_built_in_as_itself_is_kept(self):
        plugins = self._with_entry_points(("sqli", "harness.agents.sqli_agent:SqliAgent"))
        self.assertEqual(plugins.load_agent_class("sqli").__name__, "SqliAgent")
        self.assertEqual(plugins.refused_plugins(), [])


if __name__ == "__main__":
    unittest.main()
