"""The harness HTTP server entry point.

create_app() builds the app: it loads config.yaml + config.local.yaml strictly
(harness.config_model; any config error raises ConfigError), builds the
HarnessServer that holds the app's dependencies and state (harness.server_app),
and registers every router on it. Importing this module builds nothing.

Entry points:
  python -m harness.server         main(): refuses to start (exit 2) on a config error
  uvicorn harness.server:app       `app` is the default app, built on first access

Compatibility: names older callers read or patch on this module (app,
orchestrator, config, _mutation_token, _INVESTIGATE_JOBS, _require_active_scope,
the route endpoints, ...) resolve against the DEFAULT app, built on first access;
assigning or patching one of them sets it on that app's HarnessServer, so the
patch reaches the routes. importlib.reload(harness.server) drops the default app,
and the next access builds a fresh one (with the current store._DB_PATH).
"""
from __future__ import annotations

import logging
import sys
import types
from pathlib import Path

from pydantic import BaseModel

from harness import security
from harness import config_model
from harness.config_model import ConfigError, LoadedConfig  # noqa: F401
from harness.server_app import HarnessServer, build_app, router_modules, ROUTER_MODULE_NAMES  # noqa: F401
# The ARC-1 admission registry, single-sourced in harness.server_admission.
from harness.server_admission import (ACTIVE_TRAFFIC_ROUTES, ACTIVE_TRAFFIC_WHEN,  # noqa: F401
                                      PASSIVE_RUN_ROUTES, _ACTIVE_TRAFFIC,
                                      require_active_traffic)
# Names callers used from this module before create_app(). The module objects are
# shared, so patching an attribute of one (server._run_manifest.RunManifest.start)
# reaches the routers. surface_prioritizer is HarnessServer state (forwarded).
import harness.run_manifest as _run_manifest  # noqa: F401
import time as _time  # noqa: F401
import uuid as _uuid  # noqa: F401
from fastapi import HTTPException  # noqa: F401
# The /prioritize result model, which harness.server imported before ARC-9.
from harness.models import PrioritizeResultItem  # noqa: F401
# The orchestrator class and the cloud-refusal error, readable here as before.
from harness.orchestrator import Orchestrator  # noqa: F401
from harness.ollama_client import OllamaCloudModelRefusedError  # noqa: F401

log = logging.getLogger("harness.server")

CONFIG_PATH = Path(__file__).parent / "config.yaml"
LOCAL_CONFIG_PATH = Path(__file__).parent / "config.local.yaml"

# Compatibility name for legacy diagnostics/tests. Sensitive reads always
# authenticate; server.require_read_auth=false no longer disables the policy.
_READ_AUTH_ENABLED = True

# Where the ephemeral token is published for a local operator/extension to
# read. Never committed (see .gitignore) -- regenerated fresh every process
# start, so a stale lockfile from a prior run is always overwritten.
TOKEN_LOCKFILE_PATH = Path(__file__).parent / ".harness_token.lock"

_deep_merge = config_model.deep_merge


def load_typed_config() -> LoadedConfig:
    """config.yaml with config.local.yaml merged over it, parsed strictly
    (harness.config_model). Raises ConfigError on any problem."""
    loaded = config_model.load_config(CONFIG_PATH, LOCAL_CONFIG_PATH)
    if loaded.local_path is not None:
        log.info("load_config: merged local overrides from config.local.yaml")
    for warn in loaded.warnings:
        log.warning("config validation: %s", warn)
    log.info("load_config: effective config fingerprint %s", loaded.fingerprint)
    return loaded


def load_config() -> tuple[dict, set[str]]:
    """Compatibility: `(merged config dict, explicit_keys)`, strictly validated.

    `explicit_keys` (P0-5) is the set of dotted paths config.local.yaml set: the
    provenance resolve_operating_profile consumes, kept apart from `cfg` so it does
    not change config_fingerprint(). Raises ConfigError on any config problem."""
    loaded = load_typed_config()
    return loaded.data, set(loaded.explicit_keys)


def _write_token_lockfile(token: str) -> bool:
    """Publish privately or report failure; no credential bytes in diagnostics.

    Windows uses a protected explicit user DACL before writing, POSIX uses 0600.
    Failure leaves the prior file unchanged; it may be stale, so do not report
    successful publication. Startup retains the generated in-memory token.
    """
    try:
        security.write_private_credential_file(TOKEN_LOCKFILE_PATH, token)
    except OSError as e:
        log.warning("Could not privately publish ephemeral pairing token (%s); "
                    "prior lockfile may be stale. Configure an explicit bearer token to pair.", type(e).__name__)
        return False
    log.info("Generated an ephemeral bearer token for authenticated routes and privately published it to %s",
             TOKEN_LOCKFILE_PATH)
    return True


def create_app(config: LoadedConfig | dict | None = None, *, explicit_keys=None,
               orchestrator=None, bearer_token: str | None = None, publish_token=None,
               startup_source=None, dependency_lock: dict | None = None,
               surface_prioritizer=None, routers: tuple | None = None):
    """Build and return a new app with its own HarnessServer (`app.state.harness_server`).

    config: a LoadedConfig, a full merged config dict (parsed strictly as well), or
    None to load config.yaml + config.local.yaml. Any config error raises
    ConfigError before anything is built. The other arguments replace a dependency
    (the orchestrator, the token publisher, ...); unset ones are built as in a
    running server."""
    logging.basicConfig(level=logging.INFO)
    security.install_privacy_log_filters()
    if config is None:
        config = load_typed_config()
    if isinstance(config, LoadedConfig):
        data, typed = config.data, config.typed
        keys = config.explicit_keys if explicit_keys is None else explicit_keys
    else:
        data, typed = config, config_model.parse_config(config)
        keys = explicit_keys or frozenset()
    srv = HarnessServer(
        data, explicit_keys=keys, typed_config=typed, orchestrator=orchestrator,
        bearer_token=bearer_token,
        publish_token=_write_token_lockfile if publish_token is None else publish_token,
        startup_source=startup_source, dependency_lock=dependency_lock,
        surface_prioritizer=surface_prioritizer)
    return build_app(srv, routers=routers)


def main(argv=None) -> int:
    """`python -m harness.server`: build the app and serve it; exit 2, without
    serving, when the configuration is invalid."""
    try:
        loaded = load_typed_config()
        app = create_app(loaded)
    except ConfigError as e:
        print(f"harness.server: refusing to start: {e}", file=sys.stderr)
        return 2
    import uvicorn
    server_cfg = loaded.data["server"]
    uvicorn.run(app, host=server_cfg["host"], port=server_cfg["port"], reload=False)
    return 0


# --- compatibility: the default app, built on first access --------------------

ROUTER_MODULES = router_modules()


def _router_models() -> dict:
    """The request models of the router modules, by name (names harness.server
    defined before ARC-9). Two routers sharing a name is an error."""
    found: dict = {}
    for module in ROUTER_MODULES:
        for name, obj in vars(module).items():
            if (isinstance(obj, type) and issubclass(obj, BaseModel)
                    and obj.__module__ == module.__name__):
                if found.get(name, obj) is not obj:
                    raise RuntimeError(f"router name {name!r} is not unique in harness.server")
                found[name] = obj
    return found


def _router_names(app=None) -> dict:
    """The route endpoints of `app` (default: the default app) and the routers'
    request models, by name. A name that would shadow one of this module's own,
    or that two routers share, is an error."""
    from fastapi.routing import APIRoute
    app = app if app is not None else _default().app
    found = dict(_router_models())
    module_names = vars(sys.modules[__name__])
    for route in app.routes:
        if isinstance(route, APIRoute) and route.endpoint.__module__.startswith("harness.server_routes_"):
            name, obj = route.endpoint.__name__, route.endpoint
            if found.get(name, obj) is not obj or name in module_names:
                raise RuntimeError(f"router name {name!r} is not unique in harness.server")
            found[name] = obj
    return found


# Router request models are plain classes: exported eagerly.
globals().update({k: v for k, v in _router_models().items() if k not in globals()})

_DEFAULT_SERVER: HarnessServer | None = None


def _default() -> HarnessServer:
    """The default app's HarnessServer, built on first use."""
    global _DEFAULT_SERVER
    if _DEFAULT_SERVER is None:
        _DEFAULT_SERVER = create_app().state.harness_server
    return _DEFAULT_SERVER


def _forwarded(name: str) -> bool:
    return not name.startswith("__") and (name in HarnessServer.STATE_NAMES
                                          or hasattr(HarnessServer, name))


def _view_get(srv: HarnessServer, name: str):
    if _forwarded(name):
        return getattr(srv, name)
    endpoints = _router_names(srv.app)
    if name in endpoints:
        return endpoints[name]
    raise AttributeError(f"harness.server has no attribute {name!r}")


def _view_del(srv: HarnessServer, name: str) -> None:
    if not _forwarded(name):
        raise AttributeError(name)
    # Drop the instance value: a method/constant falls back to the class one, and
    # for state unittest.mock's patch then sets the saved original back.
    if name in vars(srv):
        delattr(srv, name)


class ServerView:
    """harness.server as seen by ONE app: its HarnessServer's names (read, set and
    patched on that server), its endpoints by name, and this module's other names.
    A migration aid for tests written against the module (server.orchestrator,
    server._job_store, server.engagement_investigate, server._run_manifest)."""

    def __init__(self, srv_or_app):
        srv = getattr(getattr(srv_or_app, "state", None), "harness_server", srv_or_app)
        object.__setattr__(self, "_srv", srv)

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        if name == "app":
            return self._srv.app
        module = sys.modules[__name__]
        if name in vars(module):
            return vars(module)[name]
        return _view_get(self._srv, name)

    def __setattr__(self, name, value):
        if _forwarded(name) and name != "app":
            setattr(self._srv, name, value)
        else:
            setattr(sys.modules[__name__], name, value)

    def __delattr__(self, name):
        if _forwarded(name):
            _view_del(self._srv, name)
        else:
            delattr(sys.modules[__name__], name)


class _ServerModule(types.ModuleType):
    """Resolves the default app's names on harness.server, and forwards an
    assignment/patch/delete of one of them to the default HarnessServer."""

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        srv = _default()
        if name == "app":
            return srv.app
        return _view_get(srv, name)

    def __setattr__(self, name, value):
        if name in self.__dict__ or not _forwarded(name) or name == "app":
            super().__setattr__(name, value)
        else:
            setattr(_default(), name, value)

    def __delattr__(self, name):
        if name in self.__dict__:
            super().__delattr__(name)
            return
        _view_del(_default(), name)


sys.modules[__name__].__class__ = _ServerModule


if __name__ == "__main__":
    sys.exit(main())
