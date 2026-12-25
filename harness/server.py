"""The harness HTTP server entry point.

create_app() builds the app: it loads config.yaml + config.local.yaml strictly
(harness.config_model; any config error raises ConfigError), builds the
HarnessServer that holds the app's dependencies and state (harness.server_app),
and registers every router on it. Importing this module builds nothing.

Entry points:
  python -m harness.server         main(): refuses to start (exit 2) on a config error
  uvicorn harness.server:app       `app` is the default app, built on first access

Every other name of an app (its orchestrator, job table, helpers, endpoints) is on
that app's HarnessServer (`app.state.harness_server`); tests build their own app
with create_app() (harness.testing_fixtures.server_app).
"""
from __future__ import annotations

import logging
import sys
from pathlib import Path


from harness import security
from harness import config_model
from harness.config_model import ConfigError, LoadedConfig  # noqa: F401
# router_modules(): the routers create_app() registers (create_app(routers=...) takes a subset).
from harness.server_app import HarnessServer, build_app, router_modules  # noqa: F401

log = logging.getLogger("harness.server")

CONFIG_PATH = Path(__file__).parent / "config.yaml"
LOCAL_CONFIG_PATH = Path(__file__).parent / "config.local.yaml"

# Where the ephemeral token is published for a local operator/extension to
# read. Never committed (see .gitignore) -- regenerated fresh every process
# start, so a stale lockfile from a prior run is always overwritten.
TOKEN_LOCKFILE_PATH = Path(__file__).parent / ".harness_token.lock"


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

    `explicit_keys` is the set of dotted paths config.local.yaml set: the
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

    config: a LoadedConfig, a config dict (merged over config.yaml and parsed
    strictly by config_model.build_config), or
    None to load config.yaml + config.local.yaml. Any config error raises
    ConfigError before anything is built. The other arguments replace a dependency
    (the orchestrator, the token publisher, ...); unset ones are built as in a
    running server."""
    logging.basicConfig(level=logging.INFO)
    security.install_privacy_log_filters()
    if config is None:
        config = load_typed_config()
    loaded = config_model.build_config(config, explicit_keys=explicit_keys)
    keys = loaded.explicit_keys if explicit_keys is None else frozenset(explicit_keys)
    srv = HarnessServer(
        loaded, explicit_keys=keys, orchestrator=orchestrator,
        bearer_token=bearer_token,
        publish_token=_write_token_lockfile if publish_token is None else publish_token,
        startup_source=startup_source, dependency_lock=dependency_lock,
        surface_prioritizer=surface_prioritizer)
    return build_app(srv, routers=routers)


def main(argv=None) -> int:
    """`python -m harness.server`: build the app, say where to go (start_lines) and
    serve it; exit 2, without serving, when the configuration is invalid."""
    try:
        loaded = load_typed_config()
        app = create_app(loaded)
    except ConfigError as e:
        print(f"harness.server: refusing to start: {e}", file=sys.stderr)
        return 2
    import uvicorn
    from harness import start_lines
    start_lines.announce(app.state.harness_server, TOKEN_LOCKFILE_PATH)
    server_cfg = loaded.typed.server
    uvicorn.run(app, host=server_cfg.host, port=server_cfg.port, reload=False)
    return 0


# --- `uvicorn harness.server:app` ---------------------------------------------

_DEFAULT_APP = None


def __getattr__(name: str):
    """`app`: the default app (create_app() over config.yaml + config.local.yaml),
    built on first access, for `uvicorn harness.server:app`. Nothing else is
    resolved lazily: tests build their own app (harness.testing_fixtures.server_app)."""
    global _DEFAULT_APP
    if name == "app":
        if _DEFAULT_APP is None:
            _DEFAULT_APP = create_app()
        return _DEFAULT_APP
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


if __name__ == "__main__":
    sys.exit(main())
