"""Kubernetes: what an account may do by the cluster's own answer, and five settings read from
its interface. Nothing is run in a pod, no pod is made, and no Secret is read: whether the
account could read one is a question the cluster answers.

The account is a kubeconfig with a token. A client certificate or a login program is refused:
the one would have to lie on disk, the other would run something.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

import yaml

from harness import config_yaml, engagement_terms
from harness.setting_audits.calls import Caller, checked
from harness.setting_audits.contract import AccountUnusable, NotRead, Provider, Reading, Rule, Stopped

_PAGES, _NAMESPACES = 40, 100
SYSTEM = frozenset({"kube-system", "kube-public", "kube-node-lease"})
_ASK = "/apis/authorization.k8s.io/v1/selfsubject"
WHO = "/apis/authentication.k8s.io/v1/selfsubjectreviews"
QUESTIONS = (WHO, _ASK + "accessreviews", _ASK + "rulesreviews")
# A list or one object of a kind; never a Secret, and nothing below an object (its log, a shell, a proxy).
_PATH = re.compile(r"/(?:api/v1|apis/[a-z0-9.-]+/v[0-9a-z]+)(?:/namespaces/[a-z0-9.-]+)?/([a-z]+)(?:/[A-Za-z0-9.:_-]+)?\Z")
_FOUND = re.compile(r"/(?:api|apis|version|api/v1|apis/[a-z0-9.-]+(?:/v[0-9a-z]+)?)/?\Z")
# Names whose GET gives a shell, a tunnel or a log.
_THROUGH = re.compile(r"(?:\*|.*/(?:exec|attach|portforward|proxy|\*))\Z")
_HARMLESS_FILES = ("/etc/localtime", "/etc/timezone", "/usr/share/zoneinfo", "/etc/ssl/certs", "/usr/share/ca-certificates", "/lib/modules")
_WRITES = (("create", "", "pods", ""), ("create", "", "pods", "exec"), ("update", "apps", "deployments", ""), ("delete", "", "pods", ""),
           ("create", "rbac.authorization.k8s.io", "clusterrolebindings", ""), ("patch", "", "nodes", ""), ("delete", "", "namespaces", ""),
           ("create", "", "secrets", ""), ("impersonate", "", "users", ""), ("get", "", "nodes", "proxy"), ("*", "*", "*", ""))

ALL_RIGHTS = Rule(
    "service_account_with_every_right", "A program in the cluster holds the rights it needs, never all of them.", "high",
    "Bind the account to a role that names what it needs.")
PRIVILEGED = Rule(
    "privileged_container", "A container does not run with the rights of the machine it runs on.", "high",
    "Take \"privileged\" away and give the container the single capability it needs.")
HOST_FOLDER = Rule(
    "folder_of_the_host_in_a_container", "A container does not see the files of the machine it runs on.", "high",
    "Use a volume of the cluster in place of the machine's folder.")
NO_NETWORK_RULES = Rule(
    "no_network_rules", "Programs reach only those programs of the cluster they need.", "medium",
    "Add a rule that refuses all traffic of the namespace, then one for each connection it needs.")
OPEN_DASHBOARD = Rule(
    "dashboard_without_login", "The cluster's dashboard asks everybody for a login.", "high",
    "Remove the option that lets a visitor skip the login.")


@dataclass(frozen=True)
class Cluster:
    server: str
    token: str = field(repr=False)
    authority: str = field(default="", repr=False)       # its own certificate authority, PEM

    def context(self) -> ssl.SSLContext:
        try:
            return ssl.create_default_context(cadata=self.authority or None)
        except (ssl.SSLError, ValueError):
            raise AccountUnusable("the kubeconfig's certificate authority cannot be read") from None


def _entry(rows: Any, name: Any, key: str) -> dict:
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and row.get("name") == name and isinstance(row.get(key), dict):
            return row[key]
    raise AccountUnusable(f"the kubeconfig has no {key} for its current context")


def cluster_of(text: str) -> Cluster:
    """The server and token of a kubeconfig's current context."""
    try:
        value = config_yaml.load(text)
    except (yaml.YAMLError, ValueError, RecursionError):
        raise AccountUnusable("the account is no kubeconfig") from None
    if not isinstance(value, dict):
        raise AccountUnusable("the account is no kubeconfig")
    context = _entry(value.get("contexts"), value.get("current-context"), "context")
    cluster, user = _entry(value.get("clusters"), context.get("cluster"), "cluster"), _entry(value.get("users"), context.get("user"), "user")
    token = user.get("token")
    if not isinstance(token, str) or not re.fullmatch(r"[\x21-\x7e]{8,16384}", token):
        raise AccountUnusable("the kubeconfig's user has no token; a certificate or a login program is not used")
    if cluster.get("insecure-skip-tls-verify"):
        raise AccountUnusable("the kubeconfig switches the check of the cluster's certificate off")
    named = engagement_terms.audit_target(f"kubernetes:{str(cluster.get('server')).rstrip('/')}")
    if named is None:
        raise AccountUnusable("the kubeconfig's server is not an https address that may be asked")
    try:
        authority = base64.b64decode(cluster.get("certificate-authority-data") or "", validate=True).decode("ascii")
    except (binascii.Error, UnicodeError, TypeError, ValueError):
        raise AccountUnusable("the kubeconfig's certificate authority cannot be read") from None
    return Cluster(named[1], token, authority)


def reads(method: str, url: str, body: bytes = b"") -> bool:
    parts = urlsplit(url)
    if method == "POST":
        return parts.path in QUESTIONS and not parts.query
    path = parts.path
    if method != "GET" or any(n in ("watch", "follow") for n, _ in parse_qsl(parts.query, keep_blank_values=True)):
        return False
    named = _PATH.match(path)
    return _FOUND.match(path) is not None or named is not None and named.group(1) not in ("secrets", "watch", "proxy")


def writing_rules(status: Any) -> list[str]:
    """What the rules of a SelfSubjectRulesReview allow beyond reading."""
    out = []
    for rule in _rows(_in(status, "resourceRules")):
        groups, kinds, verbs = (list(map(str, rule.get(k) or ())) for k in ("apiGroups", "resources", "verbs"))
        if groups and all(g in ("authorization.k8s.io", "authentication.k8s.io") for g in groups) and kinds and \
                all(k.startswith("selfsubject") for k in kinds):
            continue
        writing = [v for v in verbs if v not in ("get", "list", "watch")]
        through = [k for k in kinds if _THROUGH.match(k)] if {"get"} & set(verbs) else []
        if writing or [k for k in through if k != "*"]:
            out.append(f"{'/'.join(writing or ['get'])} {'/'.join(kinds)}")
        elif through and {"", "*"} & set(groups):
            out.append("get * (a role that reads \"*\" can open a shell in a pod)")
    return out


def _in(value: Any, *names: str) -> Any:
    for name in names:
        value = value.get(name) if isinstance(value, dict) else None
    return value


def _rows(value: Any) -> list[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def every_right(role: Any) -> bool:
    return any("*" in (r.get("verbs") or ()) and "*" in (r.get("resources") or ()) and "*" in (r.get("apiGroups") or ())
               for r in _rows(_in(role, "rules")))


def containers(pod: dict) -> list[dict]:
    spec = pod.get("spec") or {}
    return [c for kind in ("initContainers", "containers", "ephemeralContainers") for c in _rows(spec.get(kind))]


def owner(pod: dict) -> str:
    """The workload a pod belongs to, so that its copies are one resource."""
    space, name = _in(pod, "metadata", "namespace"), str(_in(pod, "metadata", "name"))
    for one in _rows(_in(pod, "metadata", "ownerReferences")):
        made = str(one.get("name"))
        short = re.sub(r"-[a-f0-9]{6,10}\Z", "", made) if one.get("kind") == "ReplicaSet" else made
        return f"{space}/{'Deployment' if short != made else one.get('kind')}/{short}"
    return f"{space}/Pod/{name}"


def _by_design(pod: dict) -> str:
    if _in(pod, "metadata", "namespace") in SYSTEM:
        return "it is a system program of the cluster itself"
    return "the pod has ended" if _in(pod, "status", "phase") in ("Succeeded", "Failed") else ""


def _once(readings: list[Reading]) -> list[Reading]:
    """Copies of a workload once; a running copy counts before one that ended."""
    kept: dict[tuple[str, str], Reading] = {}
    for one in readings:
        old = kept.get((one.resource, one.setting))
        if old is None or old.by_design and not one.by_design:
            kept[(one.resource, one.setting)] = one
    return list(kept.values())


@dataclass
class Kubernetes:
    calls: Caller
    cluster: Cluster
    skipped: dict[str, str] = field(default_factory=dict)

    async def read(self, path: str, body: str = "", token: str = "") -> dict:
        headers = {"Authorization": f"Bearer {token or self.cluster.token}", "Accept": "application/json"}
        if body:
            headers["Content-Type"] = "application/json"
        answer = await self.calls.ask("POST" if body else "GET", self.cluster.server + path, headers=headers, body=body.encode())
        if body and answer.status == 201:
            return answer.json()
        return checked(answer).json()

    async def rows(self, path: str) -> list[dict]:
        out: list[dict] = []
        more = ""
        for _ in range(_PAGES):
            page = await self.read(f"{path}?{urlencode({'limit': 250, **({'continue': more} if more else {})})}")
            out += _rows(page.get("items"))
            more = str(_in(page, "metadata", "continue") or "")
            if not more:
                return out
        raise NotRead("there are more pages than are read")

    async def ask(self, kind: str, spec: str) -> dict:
        return await self.read(WHO if kind == "SelfSubjectReview" else f"{_ASK}{kind.removeprefix('SelfSubject').lower()}s", spec)

    async def may(self, verb: str, group: str, resource: str, below: str = "") -> bool:
        said = await self.ask("SelfSubjectAccessReview", _json("authorization", "SelfSubjectAccessReview", {"resourceAttributes": {
            "verb": verb, "group": group, "resource": resource, **({"subresource": below} if below else {})}}))
        allowed = _in(said, "status", "allowed")
        if not isinstance(allowed, bool):
            raise NotRead("the cluster did not say what the account may do")
        return allowed

    async def identity(self) -> str:
        said = await self.ask("SelfSubjectReview", _json("authentication", "SelfSubjectReview", None))
        name = str(_in(said, "status", "userInfo", "username") or "")
        return self.cluster.server if name and name != "system:anonymous" else ""

    async def control(self) -> bool:
        try:
            await self.read("/api/v1/namespaces?limit=1", token="made-up-by-the-harness")
        except Stopped:
            raise
        except NotRead as exc:
            return exc.status == 401
        return False

    async def writes(self) -> list[str] | None:
        try:
            found = [" ".join(filter(None, (verb, resource, below))) for verb, group, resource, below in _WRITES
                     if await self.may(verb, group, resource, below)]
            spaces = [str(_in(n, "metadata", "name")) for n in await self.rows("/api/v1/namespaces")]
            if len(spaces) > _NAMESPACES:
                return found or None
            for space in spaces or ["default"]:
                said = await self.ask("SelfSubjectRulesReview", _json("authorization", "SelfSubjectRulesReview", {"namespace": space}))
                status = _in(said, "status")
                if not isinstance(status, dict):
                    return found or None
                found += [f"{r} in {space}" for r in writing_rules(status)]
        except Stopped:
            raise
        except NotRead:
            return None
        return list(dict.fromkeys(found))

    async def all_rights(self) -> list[Reading]:
        base = "/apis/rbac.authorization.k8s.io/v1"
        whole = {("ClusterRole", str(_in(r, "metadata", "name"))) for r in await self.rows(f"{base}/clusterroles") if every_right(r)}
        out = []
        for binding in await self.rows(f"{base}/clusterrolebindings"):
            role = (str(_in(binding, "roleRef", "kind")), str(_in(binding, "roleRef", "name")))
            if role not in whole:
                continue
            for who in _rows(binding.get("subjects")):
                name = str(who.get("name"))
                if who.get("kind") == "ServiceAccount":
                    out.append(Reading(ALL_RIGHTS, f"serviceaccount {who.get('namespace')}/{name}", f"it may do everything ({role[1]})",
                                       by_design="it is a system program of the cluster itself" if who.get("namespace") in SYSTEM else ""))
                elif name in ("system:anonymous", "system:unauthenticated", "system:authenticated") or name.startswith("system:serviceaccounts"):
                    out.append(Reading(ALL_RIGHTS, f"{str(who.get('kind')).lower()} {name}", f"it may do everything ({role[1]})"))
        return _once(out)

    async def privileged(self) -> list[Reading]:
        return _once([Reading(PRIVILEGED, owner(pod), f"its container {c.get('name')} runs privileged", by_design=_by_design(pod))
                      for pod in await self.rows("/api/v1/pods") for c in containers(pod) if _in(c, "securityContext", "privileged") is True])

    async def host_folders(self) -> list[Reading]:
        out = []
        for pod in await self.rows("/api/v1/pods"):
            folders = {v.get("name"): str(_in(v, "hostPath", "path")) for v in _rows(_in(pod, "spec", "volumes")) if v.get("hostPath")}
            for c in containers(pod):
                for mount in _rows(c.get("volumeMounts")):
                    if (path := folders.get(mount.get("name"))) is None:
                        continue
                    harmless = mount.get("readOnly") is True and path.rstrip("/").startswith(_HARMLESS_FILES)
                    out.append(Reading(HOST_FOLDER, owner(pod), f"its container {c.get('name')} mounts {path} of the machine"
                                       + (" to read" if mount.get("readOnly") is True else " and may write to it"),
                                       by_design=_by_design(pod) or ("it reads files every machine has alike" if harmless else "")))
        return _once(out)

    async def network_rules(self) -> list[Reading]:
        used = {str(_in(p, "metadata", "namespace")) for p in await self.rows("/api/v1/pods")
                if _in(p, "status", "phase") == "Running"} - SYSTEM
        ruled = {str(_in(p, "metadata", "namespace")) for p in await self.rows("/apis/networking.k8s.io/v1/networkpolicies")}
        groups = {str(g.get("name")) for g in _rows((await self.read("/apis")).get("groups"))}
        others = sorted(groups & {"cilium.io", "crd.projectcalico.org", "projectcalico.org", "policy.networking.k8s.io"})
        return [Reading(NO_NETWORK_RULES, f"namespace {space}", "no network rule stands in it",
                        by_design=f"the cluster has network rules of another kind ({', '.join(others)}), which are not read" if others else "")
                for space in sorted(used - ruled)]

    async def dashboards(self) -> list[Reading]:
        out = []
        for pod in await self.rows("/api/v1/pods"):
            for c in containers(pod):
                said = [str(a) for a in (*(c.get("command") or ()), *(c.get("args") or ()))]
                if "kubernetesui/dashboard" in str(c.get("image")) and any(
                        a in ("--enable-skip-login", "--enable-skip-login=true") for a in said):
                    # Its own namespace is no reason: what counts is the option.
                    ended = _in(pod, "status", "phase") in ("Succeeded", "Failed")
                    out.append(Reading(OPEN_DASHBOARD, owner(pod), "a visitor may skip its login", by_design="the pod has ended" if ended else ""))
        return _once(out)

    async def secrets(self) -> list[Reading]:
        return [Reading(ALL_RIGHTS, "the account of this audit", "it may list the Secrets of every namespace; none was read",
                        by_design="it is the account the client supplied for the audit, which does not need this right")] \
            if await self.may("list", "", "secrets") else []

    def provider(self, host: str) -> Provider:
        listed: list[tuple[Rule, Callable[[], Awaitable[list[Reading]]]]] = [
            (ALL_RIGHTS, self._rights), (PRIVILEGED, self.privileged), (HOST_FOLDER, self.host_folders),
            (NO_NETWORK_RULES, self.network_rules), (OPEN_DASHBOARD, self.dashboards)]
        return Provider("kubernetes", self.cluster.server, host, self.calls, self.identity, self.writes, self.control, listed, self.skipped)

    async def _rights(self) -> list[Reading]:
        return await self.all_rights() + await self.secrets()


def _json(group: str, kind: str, spec: dict | None) -> str:
    return json.dumps({"apiVersion": f"{group}.k8s.io/v1", "kind": kind, **({"spec": spec} if spec is not None else {})})
