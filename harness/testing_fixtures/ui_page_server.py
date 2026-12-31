"""The harness server in a process of its own, for tests of the web page in a real browser:
it can be killed and started again over the same store.

    python -m harness.testing_fixtures.ui_page_server FOLDER PORT TOKEN [ALLOWED_HOST...]

The app is create_app's; the investigation is a stub that stores three findings, emits an
activity event every 0.2 s and, once FOLDER/<last path segment of the base URL> exists,
returns the JSON result in that file. No target or provider I/O: the run start's marker
self-check is stubbed and nothing else sends."""
import asyncio
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock


def main() -> None:
    folder, port, token, hosts = Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4:]
    from harness import activity_feed, cache, config_model, server, store
    from harness.models import Finding, HttpExchange
    from harness.test_pairing_contract import FakePassiveOrchestrator
    store._DB_PATH = folder / "harness_state.db"
    cache._cache = cache.ExchangeCache(db_path=folder / "harness_cache.db")
    mock.patch("harness.traffic_marker_check.check_run_start", return_value={"stubbed": True}).start()
    config = config_model.load_config(local_path=folder / "absent.yaml").data
    config_model.deep_merge(config, {"server": {"host": "127.0.0.1", "auth_token": token, "allowed_hosts": hosts},
                                     "runs": {"output_dir": str(folder / "run-output")}})
    orchestrator: Any = FakePassiveOrchestrator(config)  # type: ignore[no-untyped-call]
    orchestrator.validator_registry = SimpleNamespace(active_enabled=True)

    async def investigate(base_url: str, roles: Any, *, run_context: Any, **_kwargs: Any) -> Any:
        run_id = run_context.run_id
        for n in range(3):
            await asyncio.to_thread(
                store.persist_findings, HttpExchange(url=f"{base_url.rstrip('/')}/{n}", method="GET"), "synthetic",
                [Finding(vulnerability_class="information_disclosure", severity="info", confidence=0.7,
                         summary=f"finding {n}", evidence="line\n" * 200, suggested_test="", basis="derived")],
                run_id=run_id)
        ending, n = folder / (base_url.rstrip("/").rsplit("/", 1)[-1] or "none"), 0
        while not ending.is_file():
            n += 1
            activity_feed.publish("dispatch", f"step {n}", detail={"agents": ["synthetic"], "n": n}, run_id=run_id)
            await asyncio.sleep(0.2)
        return json.loads(ending.read_text(encoding="utf-8"))

    orchestrator.investigate_engagement = investigate
    app = server.create_app(config, orchestrator=orchestrator, publish_token=lambda _token: False)
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
