"""A benchmark run counts only when the model answered, and says what it does not know.

The real orchestrator and the real model client run over a scripted wire
(harness/testing_fixtures/fake_model.py); nothing leaves the process.
"""
from __future__ import annotations

import asyncio
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import httpx

_TESTING_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _TESTING_DIR.parent
for p in (str(_REPO_ROOT), str(_TESTING_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import score  # noqa: E402
import strict_benchmark  # noqa: E402
from harness import config_model  # noqa: E402
from harness.testing_fixtures.fake_model import FakeModel  # noqa: E402
from harness.testing_fixtures.fake_store import module_temp_store  # noqa: E402
from harness.testing_fixtures.ollama_breaker import fresh_ollama_breaker  # noqa: E402
from labels.manifest import LabelRecord, compute_hash  # noqa: E402

setUpModule, tearDownModule = module_temp_store()
rbe = strict_benchmark.rbe

_HOST = "benchmark-truth.invalid"
_IDOR = {"findings": [{"vulnerability_class": "idor", "confidence": 0.9, "severity": "high",
                       "summary": "another user's order", "evidence": "owner differs",
                       "suggested_test": "n/a", "basis": "derived"}], "components": []}
_DIGEST = "sha256:" + "ab" * 32
_AGENTS = ["idor", "sqli"]   # two agent families: two model calls an exchange


def _exchange(i: int) -> dict:
    # A page with an error trace: the deterministic checks file findings on it with no
    # model at all, which is what used to make a dead run look healthy.
    return {"id": f"ex-{i}", "url": f"http://{_HOST}/api/orders/{i}", "method": "GET",
            "request_headers": {}, "request_body": "", "response_status": 200,
            "response_headers": {"Content-Type": "text/html"},
            "response_body": f"<html>order {i} Fatal error: Uncaught exception in "
                             "/var/www/html/a.php on line 3\n#0 stack trace</html>", "label": "", "ground_truth": "?"}


def _config() -> dict:
    cfg = copy.deepcopy(config_model.load_config(local_path=Path("no-local-overrides.yaml")).data)
    cfg["ollama"].update(transient_retries=0, base_url="http://127.0.0.1:11434")
    cfg["concurrency"]["max_parallel_agents"] = 1
    cfg["privacy"]["external_lookups"] = False
    cfg["server"]["allowed_hosts"] = [_HOST]
    return cfg


class _ListedModel(FakeModel):
    """A server that lists every model it is asked for, with a digest."""

    def handle(self, request):
        if request.url.path == "/api/tags":
            names = sorted({r["model"] for r in self.requests})
            return httpx.Response(200, json={"models": [{"name": n, "digest": _DIGEST} for n in names]},
                                  request=request)
        return super().handle(request)


class _DeadAfter:
    """Answers `n` calls, then refuses every connection."""

    def __init__(self, n: int):
        self.left = n

    def __call__(self, request, body):
        self.left -= 1
        return copy.deepcopy(_IDOR) if self.left >= 0 else httpx.ConnectError("connection refused")


def _write_inputs(folder: Path, n: int) -> tuple[Path, Path]:
    corpus = folder / "corpus.json"
    corpus.write_text(json.dumps([_exchange(i) for i in range(n)]), encoding="utf-8")
    records = [LabelRecord(exchange_id=f"ex-{i}", expected_classes=("idor",), tested_negative_classes=(),
                           label_scope="synthetic", status="positive", provenance="written for this test")
               for i in range(n)]
    manifest = folder / "manifest.json"
    manifest.write_text(json.dumps({
        "corpus": "benchmark-truth", "version": "1", "hash": compute_hash(records),
        "records": [r.to_dict() for r in records]}), encoding="utf-8")
    return corpus, manifest


class ModelHealthTests(unittest.TestCase):
    def run_benchmark(self, model: FakeModel, *, n: int = 3, **sections) -> dict:
        fresh_ollama_breaker(self)
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        corpus, manifest = _write_inputs(Path(folder.name), n)
        config = config_model.deep_merge(_config(), sections)

        def factory(config):
            from harness.orchestrator import Orchestrator
            orch = Orchestrator(config)
            model.attach(self, orch.ollama)
            return orch
        with mock.patch.object(rbe, "default_orchestrator_factory", factory):
            return strict_benchmark.run_corpus_strict(
                corpus, manifest, config=config, n_runs=1, workdir=Path(folder.name) / "work",
                git_revision="deadbeef", force_agents=_AGENTS)

    def assert_not_eligible(self, result: dict, reason: str) -> dict:
        run = result["runs"][0]
        health = run["run_health"]
        self.assertFalse(health["eligible"], health)
        self.assertFalse(run["provenance"]["complete"])
        self.assertFalse(result["all_runs_eligible"])
        self.assertEqual(result["certified"], 0)
        self.assertRegex(" | ".join(health["reasons"]), reason)
        self.assertEqual(result["aggregate"]["n_runs_used"], 0)
        self.assertNotIn("exact_class.precision", result["aggregate"])
        self.assertEqual(health["failed"], 0)          # no exchange raised: the flags alone say it
        self.assertTrue(run["stages"]["raw"])          # and findings were stored all the same
        return run

    def test_a_model_that_answers_is_eligible_with_its_digest_and_tokens(self):
        model = _ListedModel(default=_IDOR)
        result = self.run_benchmark(model)
        run = result["runs"][0]
        self.assertTrue(run["run_health"]["eligible"], run["run_health"])
        self.assertTrue(result["all_runs_eligible"])
        self.assertEqual(run["metrics"]["exact_class"]["overall"]["recall"], 1.0)
        used = run["instrumentation"]
        self.assertEqual(used["model_calls"], model.calls)
        self.assertGreaterEqual(model.calls, 6)
        self.assertEqual(used["prompt_tokens"], model.prompt_tokens)
        self.assertEqual(used["completion_tokens"], model.completion_tokens)
        self.assertEqual(used["total_tokens"], model.prompt_tokens + model.completion_tokens)
        self.assertEqual(set(result["inputs_identity"]["model_digest"]), set(model.models()))
        self.assertEqual(set(result["inputs_identity"]["model_digest"].values()), {_DIGEST})

    def test_a_dead_model(self):
        run = self.assert_not_eligible(
            self.run_benchmark(FakeModel([], default=_DeadAfter(0))),
            r"3 exchange\(s\) degraded: the model answered none.*first error: ")
        self.assertEqual(run["instrumentation"]["total_tokens"], "unknown")

    def test_a_model_that_dies_half_way(self):
        # The first exchange and one agent of the second are answered.
        result = self.run_benchmark(FakeModel([], default=_DeadAfter(3)))
        self.assert_not_eligible(result, r"1 exchange\(s\) partial inference")
        self.assert_not_eligible(result, r"1 exchange\(s\) degraded")

    def test_a_model_that_answers_prose(self):
        self.assert_not_eligible(
            self.run_benchmark(FakeModel([], default="This page looks fine to me.")),
            r"3 exchange\(s\) degraded.*first error: ")

    def test_a_run_the_effort_budget_stopped(self):
        # Two exchanges are answered in full and spend it; the third is not analysed, and
        # no health flag of its response says so.
        model = FakeModel([], default=_IDOR, prompt_tokens=1900, completion_tokens=100)
        result = self.run_benchmark(model, effort_budget={"mode": "hard", "total_tokens": 8000})
        self.assertEqual(model.calls, 4)
        self.assert_not_eligible(result, r"1 exchange\(s\) agent errors .*Not analyzed: effort budget")

    def test_a_server_that_lists_no_digest_is_unknown(self):
        result = self.run_benchmark(FakeModel([], default=_IDOR), n=1)
        self.assertTrue(result["all_runs_eligible"])
        self.assertEqual(set(result["inputs_identity"]["model_digest"].values()), {"unknown"})


class ReasonTests(unittest.TestCase):
    def outcome(self, **flags):
        return rbe.ExchangeOutcome(
            idx=0, label="", ground_truth="?", dispatched_agents=["idor"], findings=[{}],
            validation_reports=[], elapsed_seconds=0.1, tokens_spent=1, error=None, **flags)

    def test_each_flag_alone_makes_the_run_not_eligible(self):
        for flags in ({"degraded": True}, {"partial_inference": True}, {"agent_errors": ["idor: x"]}):
            with self.subTest(flags):
                health = strict_benchmark.assess_run_health(
                    [self.outcome(), self.outcome(**flags)], [{"fingerprint": "f"}], n_expected=2)
                self.assertFalse(health["eligible"])
                self.assertTrue(health["reasons"])

    def test_a_run_without_one_model_call_is_not_eligible(self):
        def health(*calls):
            return strict_benchmark.assess_run_health(
                [self.outcome(model_calls=c) for c in calls], [{"fingerprint": "f"}], n_expected=len(calls))
        self.assertEqual(health(0, 0)["reasons"], ["no model call was made in the whole run"])
        self.assertFalse(health(0, 0)["eligible"])
        self.assertTrue(health(2, 0)["eligible"])      # the second came from the run's own cache

    def test_the_scorecard_of_the_driver_carries_the_same_verdict(self):
        def card(outcomes):
            return rbe.build_scorecard(
                outcomes, [], quarantine_leads=True, fail_open_mode="curated", config_fingerprint_value="x",
                fail_open_stats_before={}, fail_open_stats_final={})
        bad = card([self.outcome(partial_inference=True, degraded=True, agent_errors=["idor: boom"])])
        self.assertFalse(bad["eligible"])
        self.assertIn("idor: boom", bad["ineligible_reasons"][0])
        self.assertEqual((bad["n_partial_inference"], bad["n_agent_errors"]), (1, 1))
        self.assertTrue(card([self.outcome()])["eligible"])
        self.assertFalse(card([])["eligible"])

    def test_unknown_tokens_stay_unknown_through_the_variance(self):
        unknown = self.outcome()
        unknown.tokens_spent = None
        card = rbe.build_scorecard(
            [unknown], [], quarantine_leads=True, fail_open_mode="curated", config_fingerprint_value="x",
            fail_open_stats_before={}, fail_open_stats_final={})
        self.assertEqual(card["timing"]["total_tokens_spent"], "unknown")
        tokens = rbe.aggregate_variance([card])["variance"]["total_tokens_spent"]
        self.assertEqual((tokens["mean"], tokens["values"]), ("unknown", [None]))

    def two_runs(self, *digests) -> dict:
        """Two healthy runs, each with the given digest of the one model."""
        from test_strict_benchmark_health import _healthy_one_run
        left = iter(digests)

        async def one_run(exchanges, config, *, force_agents=None):
            outcomes = await _healthy_one_run(exchanges, config)
            digest = next(left)
            for o in outcomes:
                o.model_digests = {"m": digest}
            return outcomes
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            corpus, manifest = _write_inputs(Path(d), 1)
            with mock.patch.object(strict_benchmark, "_one_run", one_run):
                return strict_benchmark.run_corpus_strict(
                    corpus, manifest, config=_config(), n_runs=2, workdir=Path(d) / "w", git_revision="x")

    def test_repeats_with_another_model_digest_are_no_repeats(self):
        same = self.two_runs("sha256:1", "sha256:1")
        self.assertEqual((same["certified"], same["same_inputs"], same["all_runs_eligible"]), (2, True, True))
        changed = self.two_runs("sha256:1", "sha256:2")
        self.assertEqual((changed["certified"], changed["same_inputs"], changed["all_runs_eligible"]),
                         (2, False, False))


class ConfigurationTests(unittest.TestCase):
    def test_the_local_overrides_a_run_loads_are_loaded_and_traffic_stays_off(self):
        with tempfile.TemporaryDirectory() as d:
            local = Path(d) / "config.local.yaml"
            local.write_text("ollama:\n  num_ctx: 16384\n"
                             "agent_defaults:\n  model: local-model:1b\n"
                             "validators:\n  active_enabled: true\n  allow_mutating_replay: true\n"
                             "autonomous_discovery:\n  enabled: true\n", encoding="utf-8")
            with mock.patch.object(config_model, "LOCAL_CONFIG_PATH", local):
                loaded = {"strict": strict_benchmark._load_config(), "driver": rbe.build_eval_config()}
                self.assertEqual(score._model_from_config(), "local-model:1b")
        for name, cfg in loaded.items():
            with self.subTest(name):
                self.assertEqual(cfg["ollama"]["num_ctx"], 16384)
                self.assertEqual(cfg["agent_defaults"]["model"], "local-model:1b")
                self.assertFalse(cfg["validators"]["active_enabled"])
                self.assertFalse(cfg["validators"]["allow_mutating_replay"])
                self.assertFalse(cfg["autonomous_discovery"]["enabled"])


_CACHE_SCRIPT = """
import asyncio, json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import detection_fixture as fx
from harness.models import AgentReport
fx.CACHE_PATH = Path(sys.argv[2])

class Agent:
    model = "m"
    error = "ConnectError: refused"
    runs = 0
    def _prompt_version(self):
        return "p"
    async def run(self, *a):
        Agent.runs += 1
        return AgentReport(agent="idor", model="m", raw_error=Agent.error)

fx.orch.agent_manager.get_agent = lambda name: Agent()
out = {}
for name in ("idor", "anomaly"):
    try:
        asyncio.run(fx.findings_for(name, "TP1"))
        out[name] = "answered"
    except fx.AgentFailed as e:
        out[name] = str(e)
out["written"] = fx.CACHE_PATH.exists()
# An entry an older version cached with its error is no answer either.
fx.CACHE[fx._key("TP1", "idor", "m", "p")] = {"findings": [], "error": "ConnectError"}
Agent.error, before = None, Agent.runs
asyncio.run(fx.findings_for("idor", "TP1"))
asyncio.run(fx.findings_for("idor", "TP1"))
out["runs_after_repair"] = Agent.runs - before
out["cached_error"] = json.loads(fx.CACHE_PATH.read_text())["TP1||idor||m||p"]["error"]
print("RESULT " + json.dumps(out))
"""


class FailedAnswersAreNotCachedTests(unittest.TestCase):
    def test_a_failed_agent_is_refused_and_not_written_to_the_fixture_cache(self):
        # In a process of its own: importing the fixture points the store at its own files.
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            corpus = Path(d) / "exchanges.json"
            corpus.write_text(json.dumps([dict(_exchange(1), label="TP1: x")]), encoding="utf-8")
            env = dict(os.environ, DETBENCH_EXCHANGES=str(corpus), PYTHONPATH=str(_REPO_ROOT),
                       DETBENCH_STATE_DB=str(Path(d) / "s.db"), DETBENCH_CACHE_DB=str(Path(d) / "c.db"))
            done = subprocess.run(
                [sys.executable, "-c", _CACHE_SCRIPT, str(_TESTING_DIR / "test-target"), str(Path(d) / "cache.json")],
                env=env, cwd=_REPO_ROOT, capture_output=True, text=True, timeout=300)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        out = json.loads(done.stdout.split("RESULT ")[1])
        self.assertEqual(out, {"idor": "idor: ConnectError: refused", "anomaly": "idor: ConnectError: refused",
                               "written": False, "runs_after_repair": 1, "cached_error": None})

    def test_the_scorer_gives_no_score_when_a_call_failed(self):
        async def failing(*args):
            raise score.NoModelAnswer("TP1: idor: refused")
        with mock.patch.object(score, "_collect_from_fixture", failing), \
                mock.patch.object(sys, "argv", ["score.py", "--from-cache"]), \
                mock.patch.object(score, "score") as scored, mock.patch("sys.stderr"):
            self.assertEqual(score.main(), 2)
        scored.assert_not_called()


def _operator_store() -> tuple | None:
    """What the operator's own database looks like from outside: None when there is none."""
    path = _REPO_ROOT / "harness" / "harness_state.db"
    return (path.stat().st_size, path.stat().st_mtime_ns) if path.exists() else None


class SameBytesTests(unittest.TestCase):
    def test_one_result_file_scored_in_two_processes_gives_the_same_bytes(self):
        import eval_adapter
        operator_store = _operator_store()
        from labels.manifest import load_manifest
        with tempfile.TemporaryDirectory() as d:
            _, manifest_path = _write_inputs(Path(d), 12)
            findings = [{"finding_id": f"f{i}-{j}", "fingerprint": f"p{i}-{j}", "method": "GET",
                         "url": f"http://{_HOST}/api/orders/{i}", "vulnerability_class": cls,
                         "confidence": 0.9, "severity": "high", "basis": "derived", "confirmed": False}
                        for i in range(12) for j, cls in enumerate(("idor", "cors", "Odd Thing", "Other Thing"))]
            saved = eval_adapter._finalize_artifact(
                kind="eval_artifact", host=_HOST, stored_findings=findings,
                exchanges=[eval_adapter.exchange_descriptor(f"ex-{i}", "GET", f"http://{_HOST}/api/orders/{i}")
                           for i in range(12)],
                manifest=load_manifest(manifest_path), quarantine_leads=False, gate_low_confidence_generic=False,
                generic_confidence_floor=0.5, git_revision="r", run_id="1", corpus_id="benchmark-truth",
                inputs_hash="h", complete=True, instrumentation=None, proofs=[], cases=[], artifacts=[],
                observations={})
            result = Path(d) / "result.json"
            result.write_text(json.dumps(saved), encoding="utf-8")
            files = []
            for seed in ("1", "2"):   # another order of every set of strings
                out = Path(d) / f"score-{seed}.json"
                done = subprocess.run(
                    [sys.executable, str(_TESTING_DIR / "rescore_run.py"), str(result), str(manifest_path),
                     "--json", str(out)],
                    env=dict(os.environ, PYTHONHASHSEED=seed, PYTHONPATH=str(_REPO_ROOT)),
                    cwd=_REPO_ROOT, capture_output=True, text=True, timeout=300)
                self.assertEqual(done.returncode, 0, done.stderr[-2000:])
                files.append(out.read_bytes())
        self.assertEqual(files[0], files[1])
        self.assertEqual(_operator_store(), operator_store, "the rescore touched the operator's database")
        scored = json.loads(files[0])
        self.assertEqual(scored["metrics"]["exact_class"]["overall"]["tp"], 12)
        self.assertEqual(list(scored["attribution"]["by_exchange"]), [f"ex-{i}" for i in range(12)])


if __name__ == "__main__":
    unittest.main()
