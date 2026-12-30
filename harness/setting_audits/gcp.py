"""Google Cloud: a service account's key, its rights in the project, and the settings read.

The token asked for carries the read-only scope, so the provider itself refuses a write with
it whatever the account may do. Some reads are POSTs there: a policy, and the question which
of the named rights the account holds.
"""
from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from harness.setting_audits import rules
from harness.setting_audits.calls import Caller, checked
from harness.setting_audits.contract import AccountUnusable, NotRead, Provider, Reading, a_year_ago, each, moment

TOKEN = "https://oauth2.googleapis.com/token"
SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only"
HOSTS = tuple(f"{name}.googleapis.com" for name in ("oauth2", "cloudresourcemanager", "iam", "storage", "compute"))
_PAGES = 20
_EVERYBODY = frozenset({"allUsers", "allAuthenticatedUsers"})
_WORLD = frozenset({"0.0.0.0/0", "::/0"})
_WRITES = ("resourcemanager.projects.setIamPolicy", "resourcemanager.projects.delete", "iam.serviceAccounts.create",
           "iam.serviceAccountKeys.create", "iam.serviceAccounts.actAs", "iam.serviceAccounts.getAccessToken",
           "iam.roles.create", "storage.buckets.create", "storage.buckets.setIamPolicy", "storage.objects.create",
           "storage.objects.delete", "compute.instances.create", "compute.instances.delete", "compute.instances.setMetadata",
           "compute.firewalls.create", "compute.firewalls.update", "cloudsql.instances.update", "logging.sinks.delete",
           "secretmanager.versions.access", "cloudfunctions.functions.update", "container.clusters.update")
_RAISING = {"roles/iam.serviceAccountTokenCreator": "take a token of every service account",
            "roles/iam.serviceAccountUser": "act as every service account",
            "roles/iam.serviceAccountKeyAdmin": "make a key of every service account"}


@dataclass(frozen=True)
class ServiceKey:
    email: str
    key: Any = field(repr=False)


def key_of(text: str) -> ServiceKey:
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    try:
        value = json.loads(text)
        found = ServiceKey(str(value["client_email"]), load_pem_private_key(value["private_key"].encode(), None))
        if value.get("type") != "service_account" or not isinstance(found.key, rsa.RSAPrivateKey):
            raise ValueError
    except Exception:  # boundary: whatever is wrong with the key, the message must hold none of it
        raise AccountUnusable("the account is no key file of a service account") from None
    return found


def assertion(key: ServiceKey) -> str:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    def part(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode()
    now = int(time.time())
    said = part(b'{"alg":"RS256","typ":"JWT"}') + "." + part(json.dumps(
        {"iss": key.email, "scope": SCOPE, "aud": TOKEN, "iat": now, "exp": now + 3600}).encode())
    return said + "." + part(key.key.sign(said.encode(), padding.PKCS1v15(), hashes.SHA256()))


def reads(method: str, url: str, body: bytes) -> bool:
    parts = urlsplit(url)
    if method == "POST":
        return url == TOKEN or parts.netloc in HOSTS[1:3] and \
            re.fullmatch(r"/v1/projects/[^?]+:(?:getIamPolicy|testIamPermissions)", parts.path) is not None
    return method == "GET" and parts.netloc != HOSTS[0]


def _rows(value: Any) -> list[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def everybody(policy: dict) -> list[tuple[str, bool]]:
    """(role, a condition limits it) of every grant to everybody."""
    return [(str(b.get("role")), bool(b.get("condition"))) for b in _rows(policy.get("bindings"))
            if _EVERYBODY & set(map(str, b.get("members") or ()))]


def _speaks_of(rule: dict, port: int, kind: str) -> bool:
    for item in _rows(rule.get(kind)):
        if str(item.get("IPProtocol")).lower() not in ("tcp", "6", "all"):
            continue
        ports = item.get("ports")
        if not ports:
            return True
        for text in map(str, ports):
            first, _, last = text.partition("-")
            if first.isdigit() and (last or first).isdigit() and int(first) <= port <= int(last or first):
                return True
    return False


def _network(value: object) -> str:
    return str(value).rpartition("/projects/")[2]


def reached(machine: dict, walls: list[dict]) -> list[tuple[str, int]]:
    """(rule, port) for each administration port of a machine's public address that the first of
    `walls` (ranked, for every address) to speak of it lets through."""
    tags = set((machine.get("tags") or {}).get("items") or ())
    runs_as = {str(a.get("email")) for a in _rows(machine.get("serviceAccounts"))}
    out = []
    for card in _rows(machine.get("networkInterfaces")):
        if not card.get("accessConfigs") and not card.get("ipv6AccessConfigs"):
            continue
        before = [r for r in walls if _network(r.get("network")) == _network(card.get("network")) and (
            not (r.get("targetTags") or r.get("targetServiceAccounts")) or tags & set(r.get("targetTags") or ())
            or runs_as & set(r.get("targetServiceAccounts") or ()))]
        for port in rules.ADMIN_PORTS:
            first = next((r for r in before if _speaks_of(r, port, "allowed") or _speaks_of(r, port, "denied")), None)
            if first is not None and _speaks_of(first, port, "allowed"):
                out.append((str(first.get("name")), port))
    return out


@dataclass
class Gcp:
    calls: Caller
    key: ServiceKey
    project: str
    skipped: dict[str, str] = field(default_factory=dict)
    token: str = field(default="", repr=False)

    async def read(self, service: str, path: str, body: dict | None = None, token: str = "") -> dict:
        headers = {"Authorization": f"Bearer {token or self.token}"}
        data = b""
        if body is not None:
            headers["Content-Type"], data = "application/json", json.dumps(body).encode()
        return checked(await self.calls.ask("GET" if body is None else "POST", f"https://{service}.googleapis.com{path}",
                                            headers=headers, body=data)).json()

    async def rows(self, service: str, path: str, name: str) -> list[dict]:
        out: list[dict] = []
        more = ""
        for _ in range(_PAGES):
            page = await self.read(service, path + (("&" if "?" in path else "?") + urlencode({"pageToken": more}) if more else ""))
            held = page.get(name)
            out += [i for zone in held.values() if isinstance(zone, dict) for i in _rows(zone.get("instances"))] \
                if isinstance(held, dict) else _rows(held)
            more = str(page.get("nextPageToken") or "")
            if not more:
                return out
        raise NotRead("there are more pages than are read")

    async def identity(self) -> str:
        body = urlencode({"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion(self.key)}).encode()
        answer = await self.calls.ask("POST", TOKEN, body=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
        token = answer.json().get("access_token") if answer.status == 200 else None
        if not isinstance(token, str):
            raise NotRead("the provider did not sign the account in", answer.status)
        self.token = token
        return str((await self.read("cloudresourcemanager", f"/v1/projects/{self.project}")).get("projectId"))

    async def control(self) -> bool:
        try:
            await self.read("cloudresourcemanager", f"/v1/projects/{self.project}", token="made-up-by-the-harness")
        except NotRead as exc:
            return exc.status == 401
        return False

    async def writes(self) -> list[str] | None:
        try:
            said = await self.read("cloudresourcemanager", f"/v1/projects/{self.project}:testIamPermissions",
                                   {"permissions": list(_WRITES)})
        except NotRead:
            return None
        return [str(p) for p in said.get("permissions") or ()]

    async def _policy(self) -> dict:
        return await self.read("cloudresourcemanager", f"/v1/projects/{self.project}:getIamPolicy",
                               {"options": {"requestedPolicyVersion": 3}})

    async def open_storage(self) -> list[Reading]:
        held = {str(b.get("name")): b for b in await self.rows("storage", f"/storage/v1/b?project={self.project}", "items")}

        async def read(name: str) -> list[Reading]:
            if (held[name].get("iamConfiguration") or {}).get("publicAccessPrevention") == "enforced":
                return []
            grants = everybody(await self.read("storage", f"/storage/v1/b/{quote(name, safe='')}/iam?optionsRequestedPolicyVersion=3"))
            if not grants:
                return []
            by_design = "it is set up as a website, which everybody reads" if held[name].get("website") else \
                "a condition limits the grant" if all(limited for _, limited in grants) else ""
            return [Reading(rules.OPEN_STORAGE, f"gs://{name}", f"open to everybody by {', '.join(sorted({r for r, _ in grants}))}",
                            by_design=by_design)]
        return await each(self.skipped, rules.OPEN_STORAGE, held, read)

    async def shared_copies(self) -> list[Reading]:
        copies = [f"{kind}/{i.get('name')}" for kind in ("images", "snapshots")
                  for i in await self.rows("compute", f"/compute/v1/projects/{self.project}/global/{kind}", "items")]

        async def read(one: str) -> list[Reading]:
            grants = everybody(await self.read("compute", f"/compute/v1/projects/{self.project}/global/{one}/getIamPolicy"))
            return [Reading(rules.SHARED_COPY, f"projects/{self.project}/global/{one}",
                            f"a disk copy everybody may use ({', '.join(sorted({r for r, _ in grants}))})")] if grants else []
        return await each(self.skipped, rules.SHARED_COPY, copies, read)

    async def admin_ports(self) -> list[Reading]:
        base = f"/compute/v1/projects/{self.project}"
        walls = [r for r in await self.rows("compute", f"{base}/global/firewalls", "items") if r.get("direction") == "INGRESS"
                 and r.get("disabled") is not True and _WORLD & set(map(str, r.get("sourceRanges") or ()))]
        opened = {str(r.get("name")): [p for p in rules.ADMIN_PORTS if _speaks_of(r, p, "allowed")] for r in walls}
        if not any(opened.values()):
            return []
        walls.sort(key=lambda r: (r.get("priority", 1000), not r.get("denied")))
        seen: dict[str, set[int]] = {}
        off: set[str] = set()
        for machine in await self.rows("compute", f"{base}/aggregated/instances", "items"):
            for name, port in reached(machine, walls):
                if machine.get("status") == "RUNNING":
                    seen.setdefault(name, set()).add(port)
                else:
                    off.add(name)
        return [Reading(rules.ADMIN_PORT, f"projects/{self.project}/global/firewalls/{name}",
                        f"port {rules.ports_text(sorted(seen.get(name) or ports))} open to every address",
                        by_design="" if name in seen else "the machine behind it is off" if name in off
                        else "no machine with a public address is reached through it") for name, ports in opened.items() if ports]

    async def old_keys(self) -> list[Reading]:
        accounts = [str(a.get("email")) for a in await self.rows("iam", f"/v1/projects/{self.project}/serviceAccounts", "accounts")]
        limit = a_year_ago()

        async def read(email: str) -> list[Reading]:
            held = await self.read("iam", f"/v1/projects/{self.project}/serviceAccounts/{quote(email, safe='@')}/keys?keyTypes=USER_MANAGED")
            return [Reading(rules.OLD_KEY, email, f"an active key made on {made.date()}") for k in _rows(held.get("keys"))
                    if k.get("disabled") is not True and (made := moment(str(k.get("validAfterTime")))) < limit]
        return await each(self.skipped, rules.OLD_KEY, accounts, read)

    async def open_roles(self) -> list[Reading]:
        return [Reading(rules.ROLE_FOR_ANYBODY, f"projects/{self.project}", f"everybody holds {role} in the project",
                        by_design="a condition limits the grant" if limited else "")
                for role, limited in everybody(await self._policy())]

    async def raise_own_rights(self) -> list[Reading]:
        held: dict[str, dict[str, bool]] = {}
        for binding in _rows((await self._policy()).get("bindings")):
            for member in map(str, binding.get("members") or ()):
                held.setdefault(member, {})[str(binding.get("role"))] = bool(binding.get("condition"))
        return [Reading(rules.RAISE_OWN_RIGHTS, member, f"it may {what} in the project ({role})",
                        by_design="it is an owner already" if "roles/owner" in roles else
                        "a condition limits the grant" if roles[role] else "")
                for member, roles in held.items() if member.startswith("user:") for role, what in _RAISING.items() if role in roles]

    def provider(self) -> Provider:
        return Provider("gcp", self.project, "console.cloud.google.com", self.calls, self.identity, self.writes, self.control, [
            (rules.OPEN_STORAGE, self.open_storage), (rules.SHARED_COPY, self.shared_copies), (rules.ADMIN_PORT, self.admin_ports),
            (rules.OLD_KEY, self.old_keys), (rules.ROLE_FOR_ANYBODY, self.open_roles),
            (rules.RAISE_OWN_RIGHTS, self.raise_own_rights)], self.skipped)
