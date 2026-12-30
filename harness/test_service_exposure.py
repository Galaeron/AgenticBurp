"""Ports, services and leaked keys (P37). Every server here is on 127.0.0.1."""
from __future__ import annotations

import asyncio
import contextlib
import json
import re
import socket
import threading
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from harness import config_model, config_schema, engagement_extras, engagement_terms, global_throttle, outside_lookup
from harness.models import HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import ai_services
from harness.validators import leaked_key_validator as keys
from harness.validators import service_exposure_validator as services

# An engagement run keeps findings, proofs and cached answers: in a temporary folder.
setUpModule, tearDownModule = module_temp_store()

MONGO_OK = services._mongo("x")[:21] + b"\x01ok\x00" + b"\x00\x00\x00\x00\x00\x00\xf0?" + b"\x04databases\x00secret-db"
MONGO_NO = services._mongo("x")[:21] + b"\x01ok\x00" + b"\x00" * 8


@contextlib.contextmanager
def service(answer=None, greeting=b"", accepts=None):
    """A TCP server: says `greeting`, then answer(bytes) -> bytes. `accepts`: how many connections it takes."""
    listener = socket.create_server(("127.0.0.1", 0))
    got: list[bytes] = []
    count = [0]

    def talk(conn):
        with conn, contextlib.suppress(OSError):
            conn.settimeout(5)
            if greeting:
                conn.sendall(greeting)
            if data := conn.recv(4096):
                got.append(data)
                if answer is not None:
                    conn.sendall(answer(data))

    def serve():
        with contextlib.suppress(OSError):
            while True:
                conn, _ = listener.accept()
                count[0] += 1
                if accepts is not None and count[0] >= accepts:
                    listener.close()
                threading.Thread(target=talk, args=(conn,), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    try:
        yield listener.getsockname()[1], got
    finally:
        listener.close()


def free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as probe:
        return probe.getsockname()[1]


def scan(ports, *, hosts=("127.0.0.1",), allowed=("127.0.0.1",), questions=None, pages=None, **limits):
    async def go():
        async with RunContext.create(run_id="se", allowed_hosts=list(allowed),
                                     gate_config={"active_enabled": True}, max_requests=limits.pop("budget", None)) as ctx:
            return await services.scan(ctx, list(hosts), services.Limits(
                **{"ports": tuple(ports), "pause_seconds": 0, "wait_seconds": 0.4, **limits}), lambda x: "case-1")
    with mock.patch.dict(services.QUESTIONS, questions or {}, clear=True), \
            mock.patch.dict(services.PAGES, pages or {}, clear=True):
        return asyncio.run(go())


REDIS, MEMCACHED, MONGO = (services.QUESTIONS[p] for p in (6379, 11211, 27017))


def redis(data):
    return b"+PONG\r\n" if data == b"PING\r\n" else b"-ERR unknown command 'x'\r\n"


class Ports(unittest.TestCase):
    def test_open_twice_closed_and_named(self):
        with service(greeting=b"SSH-2.0-OpenSSH_9.6\r\n") as (ssh, got), service(accepts=1) as (once, _):
            closed = free_port()
            (report,) = scan([ssh, closed, once])
            self.assertEqual((report.open_ports, report.not_seen_twice, got), ({ssh: "SSH"}, [once], []))
            self.assertEqual(report.connections, 6)     # three ports, the unexpected one, two again
            (finding, result, _), = services.finding_records([report])
            self.assertEqual((finding["severity"], result), ("info", None))

    def test_greetings_name_by_their_first_bytes(self):
        for greeting, name in ((b"SSH-2.0-x\r\n", "SSH"), (b"220 (vsFTPd 3.0.5)\r\n", "FTP"), (b"220 mx ESMTP Postfix\r\n", "SMTP"),
                               (b"+OK ready\r\n", "POP3"), (b"* OK IMAP4rev1\r\n", "IMAP"), (b"RFB 003.008\n", "VNC"),
                               (b"J\x00\x00\x00\x0a8.0.36\x00abc", "MySQL"),
                               (b"Welcome, this is not SSH-2.0-OpenSSH\r\n", ""), (b"220 FTP and SMTP gateway\r\n", ""),
                               (b"220 ready\r\n(like vsFTPd)\r\n", ""), (b"HTTP/1.1 400 SSH-2.0-\r\n", ""), (b"", "")):
            self.assertEqual(services.service_named(greeting), name, greeting)

    def test_a_host_that_accepts_everything(self):
        with service(redis) as (port, _), mock.patch.object(services, "open_socket", lambda ctx, url, **kw:
                                                            socket.create_connection(("127.0.0.1", port), 5)):
            (report,) = scan([port], questions={port: REDIS})
        self.assertIn("nothing is concluded", report.status)
        self.assertEqual((report.open_ports, list(services.finding_records([report]))), ({}, []))

    def test_scope_budget_and_own_limit(self):
        with service() as (port, got):
            (outside,) = scan([port], allowed=("192.0.2.1",))
            self.assertIn("out of scope", outside.status)
            self.assertIn("budget", scan([port, free_port()], budget=1)[0].status)
            self.assertIn("own limit", scan([port, free_port()], max_requests=1)[0].status)
            self.assertEqual(len(scan([port], hosts=["127.0.0.1", "localhost", "127.0.0.1"], allowed=("127.0.0.1", "localhost"),
                                      max_hosts=2)), 2)


class Unprotected(unittest.TestCase):
    def ask(self, question, answer, greeting=b""):
        with service(answer, greeting) as (port, got):
            (report,) = scan([port], questions={port: question})
            return report, list(services.finding_records([report])), got

    def test_found_when_it_answers_without_a_login(self):
        memcached = lambda d: b"VERSION 1.6.21\r\n" if d == b"version\r\n" else b"ERROR\r\n"        # noqa: E731
        mongo = lambda d: MONGO_OK if b"listDatabases" in d else MONGO_NO                           # noqa: E731
        for question, answer in ((REDIS, redis), (MEMCACHED, memcached), (MONGO, mongo)):
            with self.subTest(question.service):
                report, records, got = self.ask(question, answer)
                self.assertEqual([u["service"] for u in report.unprotected], [question.service])
                finding, result, _ = records[0]
                self.assertTrue(result.confirmed and result.attack_artifact_id and result.control_artifact_ids)
                self.assertNotIn("secret-db", json.dumps([finding, report.to_dict()]))
                self.assertEqual(got, [question.read] * 2 + [question.wrong])

    def test_not_found(self):
        cases = {
            "wants a login": (REDIS, lambda d: b"-NOAUTH Authentication required.\r\n"),
            "answers everything alike": (REDIS, lambda d: b"+PONG\r\n"),
            "an echo": (REDIS, lambda d: d),
            "another service that quotes it": (REDIS, lambda d: b"I am no Redis: +PONG\r\n"),
            "says nothing": (REDIS, lambda d: b""),
            "memcached answers everything": (MEMCACHED, lambda d: b"VERSION 1.6\r\n"),
            "mongo wants a login": (MONGO, lambda d: MONGO_NO),
            "mongo answers everything": (MONGO, lambda d: MONGO_OK)}
        for name, (question, answer) in cases.items():
            with self.subTest(name):
                report, records, _ = self.ask(question, answer)
                self.assertEqual((report.unprotected, [r for _, r, _ in records]), ([], [None]))

    def test_once_open_once_not(self):
        turns = iter([b"+PONG\r\n", b"-NOAUTH x\r\n", b"-ERR unknown command\r\n"])
        self.assertEqual(self.ask(REDIS, lambda d: next(turns))[0].unprotected, [])

    def test_a_service_that_greets_is_not_asked(self):
        _, _, got = self.ask(REDIS, redis, greeting=b"SSH-2.0-x\r\n")
        self.assertEqual(got, [])

    def test_a_control_nobody_answers_proves_nothing(self):
        health = json.dumps({"cluster_name": "c", "status": "green", "number_of_nodes": 1}).encode()
        with service(lambda d: b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(health), health)
                     if b"/_cluster/health" in d else b"") as (port, _):
            (report,) = scan([port], pages={port: services.PAGES[9200]})
        self.assertEqual((report.open_ports[port], report.unprotected), ("Elasticsearch", []))

    def test_over_http(self):
        health = json.dumps({"cluster_name": "c", "status": "green", "number_of_nodes": 1}).encode()

        def page(good):
            return lambda d: (b"HTTP/1.1 %s\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % ((b"200 OK", len(health)) if good(d) else
                                                                             (b"401 No", 0))) + (health if good(d) else b"")
        for good, found in ((lambda d: b"/_cluster/health" in d, ["Elasticsearch"]), (lambda d: True, []), (lambda d: False, [])):
            with service(page(good)) as (port, _):
                (report,) = scan([port], pages={port: services.PAGES[9200]})
                self.assertEqual([u["service"] for u in report.unprotected], found)


_MODEL = {"id": "secret-model", "object": "model"}
AI_ANSWERS = {      # the forms are those of the products; names that must not be kept say "secret"
    "Ollama": {"models": [{"name": "secret-model", "modified_at": "2026-12-01T00:00:00Z", "size": 5, "digest": "ab12"}]},
    "vLLM": {"object": "list", "data": [{**_MODEL, "owned_by": "vllm", "max_model_len": 4096}]},
    "LM Studio": {"object": "list", "data": [{**_MODEL, "type": "llm", "quantization": "Q4", "state": "loaded"}]},
    "Open WebUI": {"status": True, "name": "secret-name", "version": "0.9.1", "oauth": {"providers": {}}, "features": {"auth": False}},
    "Jupyter": {"default": "python3", "kernelspecs": {"python3": {"name": "python3"}}},
    "MLflow": {"error_code": "RESOURCE_DOES_NOT_EXIST", "message": "No Experiment with id=999999999999 exists"},
    "Ray": {"version": "4", "ray_version": "2.55.0", "ray_commit": "abc", "session_name": "secret-session"},
    "Gradio": {"version": "6.1.0", "components": [], "dependencies": []},
    "Qdrant": {"result": {"collections": [{"name": "secret-collection"}]}, "status": "ok", "time": 0.001},
    "Weaviate": {"hostname": "http://[::]:8080", "modules": {}, "version": "1.30.0"},
    "Chroma": {"user_id": "", "tenant": "default_tenant", "databases": ["default_database"]}}


class AiServices(unittest.TestCase):
    """The services around language models (validators.service_exposure.ai_services)."""

    def setUp(self):
        global_throttle.configure(0)        # the check's own pause is what paces it; here it is 0

    def ask(self, name, answer, on=True):
        """`answer(path, body of the open service, its status)` -> (status, body)."""
        (known,) = [s for s in ai_services.AI_SERVICES if s.name == name]

        def talk(data):
            path = data.split(b" ")[1].decode()
            status, body = answer(path, json.dumps(AI_ANSWERS[name]), known.status) if path != "/" else (200, "")
            return b"HTTP/1.1 %d X\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (status, len(body), body.encode())
        with service(talk) as (port, got), \
                mock.patch.object(services, "AI_SERVICES", (replace(known, ports=(port,)),)), mock.patch.object(services, "AI_PORTS", (port,)):
            (report,) = scan([] if on else [port], ai_services=on, wait_seconds=0.1)
            return known, report, list(services.finding_records([report])), [line.split(b"\r\n")[0].decode() for line in got]

    def test_open(self):
        for name in AI_ANSWERS:
            with self.subTest(name):
                known, report, records, got = self.ask(
                    name, lambda path, body, status: (404, "no") if "harness-" in path else (status, body))
                said = json.dumps([[f for f, _, _ in records], report.to_dict()])
                self.assertNotIn("secret", said)
                self.assertEqual(got[:2], [f"GET {known.path} HTTP/1.1"] * 2)
                self.assertEqual(3, len(got))
                if name in ("Gradio", "LM Studio", "Qdrant"):     # open on purpose, or no source says that a login covers the read
                    self.assertEqual(([], [name], [None, None]), (report.unprotected, [u["service"] for u in report.by_design], [r for _, r, _ in records]))
                    continue
                self.assertEqual([name], [u["service"] for u in report.unprotected])
                self.assertTrue(records[0][1].confirmed and records[0][1].control_artifact_ids)

    def test_which_are_findings(self):
        """A finding says that no login is needed, so its question must be one that a login refuses (ai_services says how that is known)."""
        self.assertEqual({"Ollama", "vLLM", "Open WebUI", "Jupyter", "MLflow", "Ray", "Weaviate", "Chroma"},
                         {s.name for s in ai_services.AI_SERVICES if not s.by_design})

    def test_not_found(self):
        cases = {"wants a login": lambda path, body, status: (401, '{"detail": "Unauthorized"}'),
                 "says yes to every address": lambda path, body, status: (status, body),
                 "another program on that port": lambda path, body, status: (200, '{"version": "1.0", "status": "ok"}'),
                 "a page": lambda path, body, status: (200, "<html>Ollama is running</html>")}
        for name in AI_ANSWERS:
            for case, answer in cases.items():
                with self.subTest(f"{name}: {case}"):
                    _, report, _, got = self.ask(name, answer)
                    self.assertEqual(([], []), (report.unprotected, report.by_design))
                    self.assertLessEqual(len(got), 3)

    def test_once_open_once_not(self):
        turns = iter([True, False, False])
        _, report, _, _ = self.ask("Ollama", lambda path, body, status: (200, body) if next(turns) else (401, "{}"))
        self.assertEqual([], report.unprotected)

    def test_open_webui_with_sign_in(self):
        said = json.dumps({**AI_ANSWERS["Open WebUI"], "features": {"auth": True}})
        self.assertEqual([], self.ask("Open WebUI", lambda path, body, status: (200, said))[1].unprotected)

    def test_off_nothing_is_asked(self):
        self.assertEqual([], self.ask("Ollama", lambda path, body, status: (200, body), on=False)[3])
        self.assertFalse(config_model.build_config({}).typed.validators.service_exposure.ai_services)
        self.assertEqual((21,), services.Limits(ports=(21,)).asked_ports)
        self.assertIn("validators.service_exposure.ai_services", config_schema._PASSIVE_FORCE_OFF_KNOBS)

    def test_no_question_runs_or_reads_anything(self):
        self.assertEqual({
            "/api/tags", "/v1/models", "/api/v0/models", "/api/config", "/api/kernelspecs", "/api/2.0/mlflow/experiments/get?experiment_id=999999999999",
            "/api/version", "/config", "/collections", "/v1/meta", "/api/v2/auth/identity"}, {s.path for s in ai_services.AI_SERVICES})


# Made up, and put together here so that no line of this file has the shape of a key.
KEYS = {"github": "ghp_" + "a1B2" * 9, "gitlab": "glpat-" + "abcDEF1234567890wxyz", "slack": "xoxb-" + "1a2B" * 8,
        "stripe": "sk_test_" + "a1B2c3D4" * 3, "aws": "AKIA" + "ABCDEFGH234567AB"}
AWS_SECRET = "abcdefghij" * 4
LIVE = {
    "github": (200, {"X-OAuth-Scopes": "repo, read:org"}, json.dumps({"login": "alice-secret", "id": 5})),
    "gitlab": (200, {}, json.dumps({"active": True, "revoked": False, "scopes": ["api"], "name": "alice-secret"})),
    "slack": (200, {"X-OAuth-Scopes": "chat:write"}, json.dumps({"ok": True, "team_id": "T1", "user": "alice-secret"})),
    "stripe": (403, {}, json.dumps({"error": {"type": "invalid_request_error", "message": "alice-secret"}})),
    "aws": (200, {}, "<GetCallerIdentityResult><Arn>arn:aws:iam::1:user/alice-secret</Arn></GetCallerIdentityResult>")}
DEAD = {"github": (401, {}, "{}"), "gitlab": (401, {}, "{}"), "slack": (200, {}, '{"ok":false,"error":"invalid_auth"}'),
        "stripe": (401, {}, "{}"), "aws": (403, {}, "<Code>InvalidClientTokenId</Code>")}


class Issuers:
    """A stand-in for the issuers: knows `valid` keys; `everybody` gets a holder's answer."""

    def __init__(self, valid=(), everybody=False):
        self.valid, self.everybody, self.asked = tuple(valid), everybody, []

    def __enter__(self):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                issuer = self.path.split("/")[1].partition("?")[0]
                shown = self.headers.get("Authorization", "")
                outer.asked.append((issuer, shown))
                known = outer.everybody or any(key in shown for key in outer.valid)
                status, headers, body = (LIVE if known else DEAD)[issuer]
                self.send_response(status)
                for name, value in {**headers, "Content-Length": str(len(body))}.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *args):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.patch = mock.patch.dict(keys.ADDRESSES, {name: f"{base}/{name}" for name in keys.ISSUERS})
        self.patch.start()
        return self

    def __exit__(self, *exc):
        self.patch.stop()
        self.server.shutdown()
        self.server.server_close()


def check(body, issuers=keys.ISSUERS, lookups=True, max_keys=10, scope=()):
    async def go():
        async with RunContext.create(run_id="lk", allowed_hosts=["shop.test", *scope], gate_config={"active_enabled": True}) as ctx:
            found = await keys.check_keys(ctx, [HttpExchange(url="https://shop.test/app.js?t=1", method="GET", response_body=body)],
                                          issuers, lookups=lookups, max_keys=max_keys, pause_seconds=0, case_for=lambda x: "case-1")
            stored = json.dumps([str(a) for a in getattr(ctx, "artifacts", [])])
            return found, stored
    return asyncio.run(go())


class LeakedKeys(unittest.TestCase):
    BODY = " ".join(f'"{key}"' for key in KEYS.values()) + f' secret "{AWS_SECRET}"'

    def test_live_and_nothing_but_the_verdict_is_kept(self):
        with Issuers(KEYS.values()) as issuers, self.assertNoLogs("harness", "WARNING"):
            found, stored = check(self.BODY)
            self.assertEqual({k.issuer: k.state for k in found}, dict.fromkeys(keys.ISSUERS, "live"))
            self.assertEqual(len(issuers.asked), 10)        # one read a key, one made-up key an issuer
            self.assertEqual(next(k for k in found if k.issuer == "github").scopes, ("repo", "read:org"))
            records = list(keys.finding_records(found))
            self.assertTrue(all(r.confirmed and r.attack_artifact_id and r.control_artifact_ids for _, r, _ in records))
            shown = json.dumps([[f, repr(r), x.model_dump(mode="json")] for f, r, x in records]) + repr(found) + stored
            for never in (*KEYS.values(), AWS_SECRET, "alice-secret", KEYS["github"][4:16]):
                self.assertNotIn(never, shown)

    def test_a_revoked_key_and_an_issuer_that_knows_everybody(self):
        with Issuers():
            found, _ = check(self.BODY)
            self.assertEqual({k.state for k in found}, {"refused"})
            self.assertIn("gitlab.com does not know it; it may belong to another server", [k.reason for k in found])
        with Issuers(everybody=True):
            found, _ = check(self.BODY)
            self.assertEqual({k.state for k in found}, {"unclear"})
            self.assertEqual([r for _, r, _ in keys.finding_records(found)], [None] * 5)

    def test_an_access_key_whose_secret_was_misread(self):
        wrong = (403, {}, "<Code>SignatureDoesNotMatch</Code>")
        with mock.patch.dict(LIVE, {"aws": wrong}), Issuers([KEYS["aws"]]):
            (found,), _ = check(f'{KEYS["aws"]} {AWS_SECRET}')
        self.assertEqual(found.state, "unclear")
        self.assertIn("the access key exists", found.reason)

    def test_the_secret_of_an_access_key(self):
        commit, key = "0123456789abcdef" * 2 + "01234567", KEYS["aws"]

        def secret(text):
            (found,) = keys.find_keys([HttpExchange(url="http://a.test/", method="GET", response_body=text)], 5)
            return found.secret
        self.assertEqual(secret(f"{key} {commit}"), "")
        self.assertEqual(secret(f"{key} {commit} {AWS_SECRET}"), AWS_SECRET)
        self.assertEqual(secret(f"{AWS_SECRET[::-1]} x {AWS_SECRET} : {key} {commit}"), AWS_SECRET)
        self.assertEqual(secret(AWS_SECRET + " " * 301 + key), "")

    def test_a_key_of_the_clients_own_server(self):
        for text, scope in ((" https://gitlab.shop.test/x", ()), (r" https:\/\/gitlab.shop.test\/x", ()), ("", ("gitlab.shop.test",)),
                            ("", ("*.gitlab-ce.shop.test",))):
            with self.subTest(text or scope), Issuers(KEYS.values()) as issuers:
                (found,), _ = check(KEYS["gitlab"] + text, scope=scope)
                self.assertEqual((issuers.asked, found.state), ([], "not_asked"))
                self.assertIn("the client's own server", found.reason)
        with Issuers(KEYS.values()):
            (found,), _ = check(KEYS["gitlab"] + " https://gitlab.com/a https://docs.gitlab.com/b https://github.shop.test/")
            self.assertEqual(found.state, "live")

    def test_an_unclear_control_is_asked_again(self):
        other = KEYS["gitlab"][:-1] + "Q"
        with Issuers(KEYS.values()) as issuers, mock.patch.dict(DEAD, {"gitlab": (503, {}, "busy")}):
            real, seen = keys._ask, []

            async def ask(issuer, key, secret):
                seen.append(key)
                if len(seen) == 2:
                    DEAD["gitlab"] = (401, {}, "{}")
                return await real(issuer, key, secret)
            with mock.patch.object(keys, "_ask", ask):
                found, _ = check(f'{other} {KEYS["gitlab"]}')
        self.assertEqual([k.state for k in found], ["unclear", "live"])
        self.assertIn("control was not clear", found[0].reason)
        self.assertEqual((len(issuers.asked), other in seen), (3, False))

    def test_who_is_not_asked(self):
        with Issuers(KEYS.values()) as issuers:
            found, _ = check(self.BODY, issuers=("github",))
            self.assertEqual({i for i, _ in issuers.asked}, {"github"})
            self.assertEqual(sorted(k.state for k in found), ["live"] + ["not_asked"] * 4)
            issuers.asked.clear()
            check(self.BODY, lookups=False)
            check(self.BODY.replace(AWS_SECRET, ""), issuers=("aws",))
            live = "sk_" + "live_" + "a1B2c3D4" * 3
            (found,), _ = check(f'"{live}"')
            self.assertEqual((issuers.asked, found.state), ([], "not_asked"))
            self.assertEqual(next(iter(keys.finding_records([found])))[0]["severity"], "high")

    def test_shapes(self):
        for text in ("ghp_short", "x" + KEYS["github"], KEYS["github"] + "a", "AKIAabcdefgh234567AB", "xoxb-1", "glpat-<token>"):
            self.assertEqual(keys.find_keys([HttpExchange(url="http://a.test/", method="GET", response_body=text)], 5), [], text)
        for kind in keys.KINDS:
            self.assertRegex(keys.made_up(kind), kind.pattern)
        self.assertEqual(len(check(self.BODY, max_keys=2, issuers=())[0]), 2)

    def test_the_addresses_are_the_issuers_own(self):
        for issuer, address in keys.ADDRESSES.items():
            self.assertRegex(address, r"\Ahttps://([a-z]+\.)?" + {"aws": "amazonaws"}.get(issuer, issuer) + r"\.com/")

    def test_the_aws_signature(self):
        """The signature changes with the secret and holds neither it nor the date alone."""
        one, two = (keys._aws_headers(KEYS["aws"], s)["Authorization"] for s in (AWS_SECRET, AWS_SECRET[::-1]))
        self.assertNotEqual(one[-64:], two[-64:])
        self.assertRegex(one, re.escape(KEYS["aws"]) + r"/\d{8}/us-east-1/sts/aws4_request, SignedHeaders=host;x-amz-date, "
                                                        r"Signature=[0-9a-f]{64}\Z")

    def test_an_outside_answer_is_bounded(self):
        with Issuers(everybody=True), self.assertRaises(outside_lookup.LookupFailed):
            asyncio.run(outside_lookup.read(keys.ADDRESSES["github"], max_bytes=5))


class InsideAnEngagement(unittest.TestCase):
    def investigate(self, mode):
        from unittest.mock import AsyncMock

        from harness.orchestrator import Orchestrator
        from harness.role_crawl import RoleSession
        from harness.test_smoke_investigate import _test_config
        cfg = _test_config()
        cfg["server"]["allowed_hosts"] = ["127.0.0.1"]
        cfg["validators"]["active_enabled"] = mode != "passive"
        cfg["privacy"] = {**cfg.get("privacy", {}), "external_lookups": True}
        page = f'const k = "{KEYS["github"]}"'.encode()
        with service(redis) as (port, got), Issuers(KEYS.values()) as issuers, \
                service(lambda d: b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(page), page)) as (web, seen), \
                mock.patch.dict(services.QUESTIONS, {port: REDIS}, clear=True):
            if mode in ("on", "passive"):
                cfg["validators"]["service_exposure"] = {"enabled": True, "ports": [port], "pause_seconds": 0, "wait_seconds": 1}
                cfg["validators"]["leaked_key"] = {"enabled": True, "pause_seconds": 0}
                cfg["engagement_terms"] = {"key_issuers": ["github"]}
            orch = Orchestrator(cfg)
            orch.run_active_probe = AsyncMock(return_value={
                "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})
            base = f"http://127.0.0.1:{web}"

            async def drive():
                async with RunContext.create(run_id=f"p37-{mode}", allowed_hosts=["127.0.0.1"], config=cfg,
                                             gate_config=cfg["validators"]) as ctx:
                    return await orch.investigate_engagement(
                        base, [RoleSession("anonymous", {})], max_nodes=0, max_chain_rounds=0, active_discovery=False,
                        seed_exchanges=[HttpExchange(url=base + "/", method="GET", response_status=200,
                                                     response_body=page.decode())], run_context=ctx)
            gone = mock.patch.object(engagement_extras, "run", AsyncMock(return_value={})) if mode == "gone" \
                else contextlib.nullcontext()
            with gone:
                result = asyncio.run(drive())
            return result, got, issuers.asked, sorted(line.split(b"\r\n")[0] for line in seen)

    def test_on(self):
        result, _, asked, _ = self.investigate("on")
        found = {f["vulnerability_class"]: f for f in result["findings"] if f["confirmed"]}
        self.assertTrue({"service_exposure", "leaked_key"} <= set(found), (result["errors"], found))
        self.assertTrue(found["service_exposure"]["proof_id"] and found["leaked_key"]["proof_id"])
        self.assertEqual(len(asked), 2)
        self.assertNotIn(KEYS["github"], json.dumps(result["crawl_loop"], default=str))

    def test_off_and_passive(self):
        result, got, asked, seen = self.investigate("off")
        self.assertEqual((got, asked, seen), ([], [], self.investigate("gone")[3]))
        self.assertFalse({"service_exposure", "leaked_key"} & set(result["crawl_loop"]))
        result, got, asked, _ = self.investigate("passive")
        self.assertEqual((got, asked), ([], []))
        self.assertIn("active_enabled is off", result["crawl_loop"]["leaked_key"]["reason"])

    def test_as_shipped(self):
        typed = config_model.build_config({}).typed
        for name in ("service_exposure", "leaked_key"):
            self.assertFalse(getattr(typed.validators, name).enabled)
            self.assertIn(f"validators.{name}.enabled", config_schema._PASSIVE_FORCE_OFF_KNOBS)
        terms = engagement_terms.EngagementTerms.from_config({})
        self.assertEqual((terms.key_issuers, terms.outside_services), ((), ()))
        self.assertEqual(engagement_terms.KEY_ISSUERS, frozenset(keys.ISSUERS))
        with self.assertRaises(engagement_terms.TermsError):
            engagement_terms.EngagementTerms.from_mapping({"key_issuers": ["paypal"]})


if __name__ == "__main__":
    unittest.main()
