"""A server app for one test (refactor item 9; replaces the harness.server module
facade, which resolved names against one process-wide default app).

    app = make_app()                      # harness.server.create_app(), token not published
    srv = server_of(app)                  # its HarnessServer: srv.orchestrator, srv._job_store() ...
    client = auth_client(app)             # TestClient carrying the app's bearer token
    endpoint(app, "engagement_investigate")   # a route's endpoint function, by name
    set_section(srv, "runs", {"output_dir": tmp})   # change a config section after build

Patch a dependency on the HarnessServer (`patch.object(srv, "_update_engagement", ...)`)
or pass it to make_app (`orchestrator=`, `surface_prioritizer=`, ...): the routes read
every `srv.<name>` at request time. Build the app after pointing the store at a test
database (fake_store.temp_store): the orchestrator opens it on construction.
"""
from __future__ import annotations

from typing import Any


def make_app(config=None, **kwargs):
    """create_app(config, **kwargs); the ephemeral token is not written to the
    operator's lock file unless `publish_token` is given."""
    from harness.server import create_app
    kwargs.setdefault("publish_token", lambda token: False)
    return create_app(config, **kwargs)


def server_of(app):
    """The HarnessServer behind `app`."""
    return app.state.harness_server


def endpoint(app, name: str):
    """The endpoint function of `app`'s route named `name`."""
    from fastapi.routing import APIRoute
    found = [r.endpoint for r in app.routes if isinstance(r, APIRoute) and r.endpoint.__name__ == name]
    if len(found) != 1:
        raise LookupError(f"{len(found)} routes named {name!r}")
    return found[0]


def auth_client(app, *, authorized: bool = True, **kwargs):
    """A TestClient for `app` on http://localhost, with the app's bearer token
    (operator or ephemeral) as a default header unless `authorized` is false."""
    from fastapi.testclient import TestClient
    headers = dict(kwargs.pop("headers", None) or {})
    if authorized:
        headers.setdefault("Authorization", f"Bearer {server_of(app)._mutation_token()}")
    kwargs.setdefault("base_url", "http://localhost")
    return TestClient(app, headers=headers, **kwargs)


def app_server(test, **kwargs):
    """The HarnessServer of `test`'s own app, built by make_app(**kwargs) on first
    use and kept for the rest of the test (on the class, from setUpClass)."""
    srv = getattr(test, "_fixture_harness_server", None)
    if srv is None:
        srv = server_of(make_app(**kwargs))
        test._fixture_harness_server = srv
    return srv


def set_section(srv, name: str, values: dict[str, Any]) -> None:
    """Set config section `name` on a built server: its config dict and the typed
    settings the routes and the orchestrator read (item 10), parsed strictly from
    the same values (an omitted key takes config.yaml's value). Writing only
    `srv.config[name]` after build no longer reaches a route that reads settings."""
    from harness.config_model import build_config
    section = getattr(build_config({name: values}).typed, name)
    srv.config[name] = values
    setattr(srv.settings, name, section)
    orch_settings = getattr(getattr(srv, "orchestrator", None), "settings", None)
    if orch_settings is not None and orch_settings is not srv.settings:
        setattr(orch_settings, name, section)
