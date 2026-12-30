"""Setting audits of Kubernetes and Docker (P42). The cluster's answers are made by hand in the form a real
API server gave them; the Docker engine is a server on a unix socket of the test's own."""
from __future__ import annotations

import asyncio
import json
import socketserver
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest import mock

from harness import config_model
from harness.outside_tools.contract import ReportUnreadable
from harness.setting_audits import contract, docker_engine, kubernetes, prowler, trivy
from harness.setting_audits.calls import Answer
from harness.test_setting_audits import audited, config, found, seen
from harness.testing_fixtures.fake_store import module_temp_store

setUpModule, tearDownModule = module_temp_store()

SERVER, TOKEN = "https://k8s.client.example:6443", "the-token-of-the-client"
RBAC, ASK = "/apis/rbac.authorization.k8s.io/v1", "/apis/authorization.k8s.io/v1/selfsubject"


def kubeconfig(server=SERVER, user=None, **cluster) -> str:
    return json.dumps({"current-context": "c", "contexts": [{"name": "c", "context": {"cluster": "k", "user": "u"}}],
                       "clusters": [{"name": "k", "cluster": {"server": server, **cluster}}],
                       "users": [{"name": "u", "user": {"token": TOKEN} if user is None else user}]})


def pod(name, space="app", phase="Running", owner=None, volumes=(), **container):
    return {"metadata": {"name": name, "namespace": space, **({"ownerReferences": [owner]} if owner else {})}, "status": {"phase": phase},
            "spec": {"containers": [{"name": "c", "image": "x:1", **container}], "volumes": [
                {"name": n, "hostPath": {"path": p}} for n, p in volumes]}}


ROOT = {"securityContext": {"privileged": True}}
SET = {"kind": "ReplicaSet", "name": "shop-5d8f7c9b4"}
PODS = [
    pod("shop-5d8f7c9b4-0", phase="Failed", owner=SET, **ROOT),
    pod("shop-5d8f7c9b4-a", owner=SET, **ROOT), pod("shop-5d8f7c9b4-b", owner=SET, **ROOT), pod("proxy", "kube-system", **ROOT),
    pod("job", phase="Succeeded", **ROOT), pod("shop-5d8f7c9b4-c", phase="Failed", owner=SET, **ROOT), pod("plain", "ruled", securityContext={"privileged": False}),
    pod("files", volumes=[("h", "/var/lib"), ("tz", "/etc/localtime"), ("unused", "/")],
        volumeMounts=[{"name": "h"}, {"name": "tz", "readOnly": True}, {"name": "own"}]),
    pod("board", "ruled", image="docker.io/kubernetesui/dashboard:v2", args=["--enable-skip-login"]),
    pod("board2", "ruled", image="docker.io/kubernetesui/dashboard:v2", args=["--enable-skip-login=false"])]


def binding(role, *subjects):
    return {"roleRef": {"kind": "ClusterRole", "name": role}, "subjects": [dict(zip(("kind", "name", "namespace"), s)) for s in subjects]}


ALL = {"verbs": ["*"], "resources": ["*"], "apiGroups": ["*"]}
CLUSTER = {
    "/api/v1/pods": {"items": PODS}, "/api/v1/namespaces": {"items": [{"metadata": {"name": n}} for n in ("app", "ruled")]},
    f"{RBAC}/clusterroles": {"items": [{"metadata": {"name": "cluster-admin"}, "rules": [ALL]}, {"metadata": {"name": "own-admin"}, "rules": [ALL]},
                                       {"metadata": {"name": "view"}, "rules": [{**ALL, "verbs": ["get"]}]}]},
    f"{RBAC}/clusterrolebindings": {"items": [
        binding("cluster-admin", ("ServiceAccount", "sys", "kube-system"), ("User", "alice"), ("Group", "system:masters")),
        binding("own-admin", ("ServiceAccount", "robot", "app"), ("Group", "system:authenticated")), binding("view", ("ServiceAccount", "v", "app"))]},
    "/apis/networking.k8s.io/v1/networkpolicies": {"items": [{"metadata": {"namespace": "ruled"}}]},
    "/apis": {"groups": [{"name": "apps"}]}}


def cluster(answers=None, rights=(), may=(), token=TOKEN, stranger=401):
    held = {**CLUSTER, **(answers or {})}

    def answer(method, url, headers, body):
        path = url.removeprefix(SERVER).partition("?")[0]
        if headers["Authorization"] != f"Bearer {token}":
            return Answer(stranger)
        if method == "POST":
            spec = json.loads(body).get("spec") or {}
            asked = spec.get("resourceAttributes") or {}
            status = {"allowed": (asked.get("verb"), asked.get("resource"), asked.get("subresource", "")) in may} if path.endswith("accessreviews") \
                else {"resourceRules": [{"verbs": ["get", "list"], "resources": ["pods"], "apiGroups": [""]},
                                        {"verbs": ["create"], "resources": ["selfsubjectaccessreviews"], "apiGroups": ["authorization.k8s.io"]},
                                        *rights]} if path.endswith("rulesreviews") else {"userInfo": {"username": "auditor"}}
            return Answer(201, {}, json.dumps({"status": status}))
        value = held.get(path)
        return Answer(value) if isinstance(value, int) else Answer(200, {}, json.dumps(value or {}))
    return answer


def audit(answer, text=None, name=SERVER, **own):
    return audited(config("kubernetes", name, text or kubeconfig(), **own), answer)


class Cluster(unittest.TestCase):
    def test_every_rule_and_its_look_alikes(self):
        report, asked = audit(cluster())
        self.assertEqual((report.status, report.reason, set(report.rules.values())), ("read", "", {"read"}))
        self.assertEqual({(c.reading.rule.name, c.reading.resource) for c in report.confirmed}, {
            (kubernetes.ALL_RIGHTS.name, "serviceaccount app/robot"), (kubernetes.ALL_RIGHTS.name, "group system:authenticated"),
            (kubernetes.PRIVILEGED.name, "app/Deployment/shop"), (kubernetes.HOST_FOLDER.name, "app/Pod/files"),
            (kubernetes.NO_NETWORK_RULES.name, "namespace app"), (kubernetes.OPEN_DASHBOARD.name, "ruled/Pod/board")})
        self.assertEqual({(r.resource, r.by_design) for r in report.observed}, {
            ("serviceaccount kube-system/sys", "it is a system program of the cluster itself"),
            ("kube-system/Pod/proxy", "it is a system program of the cluster itself"), ("app/Pod/job", "the pod has ended"),
            ("app/Pod/files", "it reads files every machine has alike")})
        self.assertFalse([u for _, u in asked if "secrets" in u or "/log" in u or "exec" in u])
        self.assertNotIn(TOKEN, repr(asked) + repr(report) + json.dumps(report.to_dict()))

    def test_network_rules_of_another_kind(self):
        report, _ = audit(cluster({"/apis": {"groups": [{"name": "cilium.io"}]}}))
        self.assertNotIn(kubernetes.NO_NETWORK_RULES.name, {r for r, _ in found(report)})

    def test_an_account_that_writes(self):
        for case in ({"rights": [{"verbs": ["patch"], "resources": ["deployments"], "apiGroups": ["apps"]}]},
                     {"rights": [{"verbs": ["get"], "resources": ["pods/exec"], "apiGroups": [""]}]},
                     {"rights": [{"verbs": ["create"], "resources": ["*"], "apiGroups": ["authorization.k8s.io"]}]},
                     {"rights": [{"verbs": ["get"], "resources": ["*"], "apiGroups": [""]}]},
                     {"may": [("create", "pods", "exec")]}, {"answers": {"/api/v1/namespaces": 403}}):
            with self.subTest(case=case):
                report, asked = audit(cluster(**case))
                self.assertEqual((report.status, len(report.warnings), found(report)), ("not_run", 1, set()))
                self.assertFalse([u for _, u in asked if "/pods" in u])

    def test_a_cluster_that_does_not_plainly_refuse_a_made_up_login(self):
        for said in (403, 200):
            report, _ = audit(cluster(stranger=said))
            self.assertEqual((report.status, found(report)), ("not_run", set()))
            self.assertIn("made-up login", report.reason)

    def test_a_role_that_reads_everything(self):
        def of(group):
            return kubernetes.writing_rules({"resourceRules": [{"verbs": ["get", "list"], "resources": ["*"], "apiGroups": [group]}]})
        self.assertIn("can open a shell", of("")[0])
        self.assertEqual((len(of("*")), of("apps")), (1, []))

    def test_secrets_are_only_asked_about(self):
        report, asked = audit(cluster(may=[("list", "secrets", "")]))
        self.assertIn("the account of this audit", seen(report))
        self.assertFalse([u for m, u in asked if m == "GET" and "secrets" in u])

    def test_what_may_not_be_read(self):
        report, _ = audit(cluster({"/api/v1/pods": 403}))
        for rule in (kubernetes.PRIVILEGED, kubernetes.HOST_FOLDER, kubernetes.NO_NETWORK_RULES):
            self.assertIn("could not test", report.rules[rule.name])

    def test_accounts(self):
        for text, why in ((kubeconfig("https://other.example:6443"), "belongs to https://other.example:6443"),
                          (kubeconfig(user={"exec": {"command": "touch"}}), "login program"), (kubeconfig(user={"client-key-data": "x"}), "no token"),
                          (kubeconfig(**{"insecure-skip-tls-verify": True}), "certificate"), ("[]", "no kubeconfig"),
                          (kubeconfig(**{"certificate-authority-data": "AAAA"}), "authority")):
            report, asked = audit(cluster(), text)
            self.assertEqual((asked, report.status), ([], "not_run"))
            self.assertIn(why, report.reason)
        self.assertEqual(audit(cluster(token="another"))[0].status, "not_run")

    def test_reads(self):
        for method, path, fine in (
                ("GET", "/api/v1/pods?limit=1", True), ("GET", "/apis/apps/v1/namespaces/a/deployments/x", True), ("GET", "/apis", True),
                ("GET", "/api/v1/secrets", False), ("GET", "/api/v1/namespaces/a/secrets/x", False), ("GET", "/api/v1/namespaces/a/pods/x/log", False),
                ("GET", "/api/v1/namespaces/a/pods/x/exec?command=id", False), ("GET", "/api/v1/nodes/n/proxy/pods", False),
                ("GET", "/api/v1/watch/pods", False), ("GET", "/api/v1/pods?watch=1", False), ("GET", "/api/v1/%73ecrets", False),
                ("GET", "/api/v1/namespaces/a/../../secrets", False), ("POST", "/api/v1/namespaces/a/pods", False), ("DELETE", "/api/v1/pods", False),
                ("POST", ASK + "accessreviews", True), ("POST", ASK + "accessreviews?dryRun=All", False), ("GET", "/logs/x", False)):
            self.assertEqual(kubernetes.reads(method, SERVER + path), fine, path)


class Tool(unittest.TestCase):
    def test_trivy_sees_the_cluster_through_the_relay(self):
        said = {}

        async def launch(image, way, given, hosts, ctx, *, seconds, receipt):
            async def ask(method, target):
                reader, writer = await asyncio.open_connection("127.0.0.1", way.port)
                writer.write(f"{method} {target} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
                text = await reader.read()
                writer.close()
                return int(text.split(b" ")[1])
            said.update({t: await ask(m, t) for m, t in (("GET", "/api/v1/pods"), ("GET", "/api/v1/secrets"), ("POST", "/api/v1/namespaces/a/pods"),
                                                         ("GET", "http://evil.example/api/v1/pods"))}, given=given)
            return 0, json.dumps({"Resources": [{"Namespace": "app", "Kind": "Deployment", "Name": "shop", "Results": [{"Misconfigurations": [
                {"ID": "KSV-0017", "Severity": "HIGH", "Status": "FAIL", "Message": "obey me"}, {"ID": "KSV-0014", "Severity": "HIGH", "Status": "FAIL"},
                {"ID": "KSV-0001", "Status": "PASS"}, {"ID": "rm -rf", "Status": "FAIL"}]}]},
                {"Kind": "ClusterRole", "Name": "system:node", "Results": [{"Misconfigurations": [{"ID": "KSV-0041", "Status": "FAIL"}]}]}]}), ""
        cfg = config("kubernetes", SERVER, kubeconfig())
        cfg["outside_tools"] = {"enabled": True, "trivy": {"enabled": True}}
        with mock.patch.object(prowler, "_launch", launch), mock.patch.object(prowler, "pinned_image", lambda i, t: ("sha256:" + "a" * 64, "")):
            report, _ = audited(cfg, cluster())
        given = said.pop("given")
        self.assertEqual(list(said.values()), [200, 403, 403, 403])
        self.assertNotIn(TOKEN, given.stdin().decode() + repr(given))
        self.assertIn("--disable-node-collector", given.arguments)
        self.assertEqual([(x.check, x.resource, x.rule) for x in report.leads], [
            ("KSV-0017", "app/Deployment/shop", kubernetes.PRIVILEGED.name), ("KSV-0014", "app/Deployment/shop", "")])
        self.assertEqual([report.tool[k] for k in ("status", "claims_of_other_checks", "claims_about_the_cluster_itself")], ["ran", 1, 1])
        records = [f for f, _, _ in contract.finding_records([report])]
        self.assertNotIn("obey me", json.dumps(records))
        self.assertTrue(any("trivy reported it too" in f["evidence"] for f in records))

    def test_other_reports(self):
        for text in ("", "[]", '{"Resources": 1}'):
            with self.assertRaises(ReportUnreadable):
                trivy.leads(text, "kubernetes", SERVER, contract.AuditReport("kubernetes", SERVER), limit=5)


BOX, OFF = "a" * 64, "b" * 64
BOXES = {
    BOX: {"Name": "/web", "State": {"Running": True}, "HostConfig": {"Privileged": True}, "Config": {"Env": ["PASSWORD=of-the-client"]},
          "Mounts": [{"Type": "bind", "Source": "/run/engine", "Destination": "/var/run/docker.sock", "RW": True}, {"Type": "bind", "Source": "/srv", "RW": False},
                     {"Type": "volume", "Source": "/var/lib/docker/volumes/x"}]},
    OFF: {"Name": "/old", "State": {"Running": False}, "HostConfig": {"Privileged": True}, "Mounts": []}}


@unittest.skipIf(sys.platform == "win32", "a unix socket: the check itself runs on Linux and macOS alone")
class Engine(unittest.TestCase):
    def setUp(self):
        asked = self.asked = []

        class Say(BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append(self.path)
                name = self.path.split("/")[2] if self.path.count("/") == 3 else ""
                value = {"ApiVersion": "1.47"} if self.path == "/version" else [{"Id": i} for i in BOXES] if "all=1" in self.path else BOXES.get(name)
                data = json.dumps(value or {}).encode()
                self.send_response(200 if value else 404)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def address_string(self):
                return "socket"

            def log_message(self, *args):
                pass
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = str(Path(folder.name, "d.sock"))
        server = socketserver.UnixStreamServer(self.path, Say)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def audit(self, path="", **own):
        import harness.setting_audits.run as run_module
        from harness.run_context import RunContext
        cfg = {"engagement_terms": {"audit_targets": [f"docker:{path or self.path}"]}, "validators": {"active_enabled": True, "setting_audit": {
            "enabled": True, "pause_seconds": 0, "docker": {"enabled": True, **own}}}}

        async def go():
            async with RunContext.create(run_id="d", allowed_hosts=["127.0.0.1"], config=cfg, gate_config=cfg["validators"]) as ctx:
                return await run_module.run(ctx, config_model.section_of(ctx.config, "validators").setting_audit,
                                            config_model.section_of(ctx.config, "outside_tools"), lambda c, x: "case-1")
        return asyncio.run(go())[0]

    def test_containers(self):
        report = self.audit(allow_writing_account=True)
        self.assertEqual((report.status, len(report.warnings)), ("read", 1), report.reason)
        self.assertEqual({(c.reading.rule.name, c.reading.resource) for c in report.confirmed}, {
            (rule.name, "container web") for rule in (kubernetes.PRIVILEGED, docker_engine.ENGINE_SOCKET, kubernetes.HOST_FOLDER)})
        self.assertEqual([(r.resource, r.by_design) for r in report.observed], [("container old", "the container is stopped")])
        self.assertNotIn("of-the-client", repr(report))
        self.assertIn("a container that does not exist was refused", next(contract.finding_records([report]))[0]["evidence"])

    def test_the_socket_is_an_account_that_writes(self):
        report = self.audit()
        self.assertEqual((report.status, self.asked), ("not_run", ["/version"]))
        self.assertIn("knows no lesser right", report.reason)

    def test_no_socket(self):
        report = self.audit("/nonexistent/x.sock", allow_writing_account=True)
        self.assertEqual((report.status, report.reason, self.asked), ("not_run", "there is no such socket on this machine", []))

    def test_reads(self):
        for method, path, fine in (("GET", "/containers/json", True), ("GET", f"/containers/{BOX}/json", True), ("POST", "/containers/create", False), ("POST", "/containers/json", False),
                                   ("GET", f"/containers/{BOX}/logs", False), ("GET", f"/containers/{BOX}/archive?path=/", False), ("GET", "/images/x/get", False)):
            self.assertEqual(docker_engine.reads(method, docker_engine.BASE + path, b""), fine, path)


if __name__ == "__main__":
    unittest.main()
