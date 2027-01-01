"""Azure and Entra ID: a client secret of an application of the client's, its rights, and the
settings read from the management interface and the directory.

Signing in is the one POST; every read is a GET with the token it gave.
"""
from __future__ import annotations

import base64
import binascii
import datetime as _dt
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from harness.setting_audits import rules
from harness.setting_audits.calls import Caller, checked
from harness.setting_audits.contract import AccountUnusable, NotRead, Provider, Reading, a_year_ago, each, moment

LOGIN, MANAGEMENT, GRAPH = "login.microsoftonline.com", "management.azure.com", "graph.microsoft.com"
HOSTS = (LOGIN, MANAGEMENT, GRAPH)
_GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
_PAGES = 20
_WORLD = frozenset({"*", "internet", "any", "0.0.0.0/0", "::/0"})
# Directory roles that only read, and the marker every member's token carries.
_READING_ROLES = frozenset({"88d8e3e3-8f55-4a1e-953a-9b9898b8876b", "f2ef992c-3afb-46b9-b7cf-a126ee74c451",
                            "5d6b6bb7-de71-4623-b4af-96380a352509", "b79fbf4d-3ef9-4689-8143-76b194e85509",
                            "0997a1d0-0d1d-4acb-b408-d5ca73121e90"})
_MEMBER, _GUEST = "a0b1b346-4d3e-4e8b-98f8-753987be4970", "10dae51f-b6af-4016-8d66-8c2a99b929b3"


@dataclass(frozen=True)
class Secret:
    tenant: str
    client: str
    secret: str = field(repr=False)


def secret_of(text: str) -> Secret:
    try:
        value = json.loads(text)
        found = Secret(*(str(value[name]).strip() for name in ("tenant_id", "client_id", "client_secret")))
    except (ValueError, KeyError, TypeError):
        raise AccountUnusable("the account is no JSON object with tenant_id, client_id and client_secret") from None
    if not _GUID.match(found.tenant.lower()) or not _GUID.match(found.client.lower()) or not found.secret \
            or re.search(r"[\s\x00-\x1f]", found.secret):
        raise AccountUnusable("the account's tenant_id, client_id or client_secret does not have its form")
    return Secret(found.tenant.lower(), found.client.lower(), found.secret)


def reads(method: str, url: str, body: bytes) -> bool:
    parts = urlsplit(url)
    if parts.netloc == LOGIN:
        return method == "POST" and re.fullmatch(r"/[0-9a-f-]{36}/oauth2/v2\.0/token", parts.path) is not None
    return method == "GET"


def claims(token: str) -> dict:
    """What the token says of itself. It came from the provider over TLS, so nobody else wrote it."""
    try:
        part = token.split(".")[1]
        value = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError, binascii.Error):
        raise NotRead("the token cannot be read") from None
    return value if isinstance(value, dict) else {}


def _low(value: Any) -> str:
    return str(value or "").lower()


def _in(value: Any, *names: str) -> Any:
    for name in names:
        value = value.get(name) if isinstance(value, dict) else None
    return value


def _rows(value: Any) -> list[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


@dataclass
class _Signed:
    calls: Caller
    secret: Secret
    host: str
    skipped: dict[str, str] = field(default_factory=dict)
    token: str = field(default="", repr=False)

    async def sign_in(self) -> None:
        body = urlencode({"grant_type": "client_credentials", "client_id": self.secret.client,
                          "client_secret": self.secret.secret, "scope": f"https://{self.host}/.default"}).encode()
        answer = await self.calls.ask("POST", f"https://{LOGIN}/{self.secret.tenant}/oauth2/v2.0/token", body=body,
                                      headers={"Content-Type": "application/x-www-form-urlencoded"})
        token = answer.json().get("access_token") if answer.status == 200 else None
        if not isinstance(token, str):
            raise NotRead("the provider did not sign the account in", answer.status)
        self.token = token

    async def read(self, path: str, token: str = "") -> dict:
        return checked(await self.calls.ask("GET", f"https://{self.host}{path}", headers={
            "Authorization": f"Bearer {token or self.token}"})).json()

    async def rows(self, path: str) -> list[dict]:
        out: list[dict] = []
        for _ in range(_PAGES):
            page = await self.read(path)
            out += _rows(page.get("value"))
            more = page.get("nextLink") or page.get("@odata.nextLink")
            if not more:
                return out
            parts = urlsplit(str(more))
            if parts.scheme != "https" or parts.netloc.lower() != self.host:
                raise NotRead("the next page is on another host")
            path = parts.path + (f"?{parts.query}" if parts.query else "")
        raise NotRead("there are more pages than are read")

    async def refused(self, path: str) -> bool:
        try:
            await self.read(path, "made-up-by-the-harness")
        except NotRead as exc:
            return exc.status == 401
        return False


def _ports(rule: dict) -> list[int]:
    said = [rule.get("destinationPortRange"), *(rule.get("destinationPortRanges") or ())]
    found: list[int] = []
    for text in map(str, filter(None, said)):
        first, _, last = ("0-65535" if text == "*" else text).partition("-")
        if first.isdigit() and (last or first).isdigit():
            found += rules.admin_ports_in(int(first), int(last or first))
    return found


def open_ports(group: dict) -> list[int]:
    """The administration ports a security group lets every address reach: for each port the
    first rule by priority that speaks of every address decides."""
    listed = [r["properties"] for r in _rows(_in(group, "properties", "securityRules")) if isinstance(r.get("properties"), dict)]
    ranked = sorted((r for r in listed if _low(r.get("direction")) == "inbound" and _low(r.get("protocol")) in ("tcp", "*")
                     and _WORLD & {_low(r.get("sourceAddressPrefix")), *map(_low, r.get("sourceAddressPrefixes") or ())}),
                    key=lambda r: r.get("priority") if isinstance(r.get("priority"), int) else 65000)
    out = []
    for port in rules.ADMIN_PORTS:
        first = next((r for r in ranked if port in _ports(r)), None)
        if first is not None and _low(first.get("access")) == "allow":
            out.append(port)
    return out


@dataclass
class Azure(_Signed):
    subscription: str = ""

    def at(self, path: str, version: str, more: str = "") -> str:
        return f"/subscriptions/{self.subscription}{path}?api-version={version}{more}"

    async def identity(self) -> str:
        await self.sign_in()
        return _low((await self.read(self.at("", "2022-12-01"))).get("subscriptionId"))

    async def control(self) -> bool:
        return await self.refused(self.at("", "2022-12-01"))

    async def writes(self) -> list[str] | None:
        try:
            held = await self.rows(self.at("/providers/Microsoft.Authorization/permissions", "2022-04-01"))
        except NotRead:
            return None
        found = [str(a) for row in held for a in (*(row.get("actions") or ()), *(row.get("dataActions") or ()))]
        if not found:
            return None
        # Opening a support ticket is in every role that reads; it changes nothing of the subscription.
        return [a for a in found if not a.lower().endswith("/read") and a.lower() != "microsoft.support/*"]

    async def open_storage(self) -> list[Reading]:
        accounts = {str(a.get("id")): a for a in await self.rows(self.at("/providers/Microsoft.Storage/storageAccounts", "2023-01-01"))}

        async def read(one: str) -> list[Reading]:
            says = accounts[one].get("properties") or {}
            if says.get("allowBlobPublicAccess") is False or _low(says.get("publicNetworkAccess")) == "disabled" \
                    or _low(_in(says, "networkAcls", "defaultAction")) == "deny":
                return []
            held = await self.rows(f"{quote(one, safe='/')}/blobServices/default/containers?api-version=2023-01-01")
            return [Reading(rules.OPEN_STORAGE, str(c.get("id")), f"open to everybody (publicAccess {_in(c, 'properties', 'publicAccess')})",
                            by_design="it holds the account's website, which everybody reads" if c.get("name") == "$web" else "")
                    for c in held if _low(_in(c, "properties", "publicAccess")) in ("blob", "container")]
        return await each(self.skipped, rules.OPEN_STORAGE, accounts, read)

    async def admin_ports(self) -> list[Reading]:
        groups = {_low(g.get("id")): g for g in await self.rows(self.at(
            "/providers/Microsoft.Network/networkSecurityGroups", "2023-09-01"))}
        opened = {one: open_ports(group) for one, group in groups.items()}
        if not any(opened.values()):
            return []
        cards = await self.rows(self.at("/providers/Microsoft.Network/networkInterfaces", "2023-09-01"))
        on = {_low(vm.get("id")) for vm in await self.rows(self.at(
            "/providers/Microsoft.Compute/virtualMachines", "2023-09-01", "&statusOnly=true"))
            if any(_low(s.get("code")) == "powerstate/running" for s in _rows(_in(vm, "properties", "instanceView", "statuses")))}
        by_subnet = {_low(s.get("id")): one for one, g in groups.items() for s in _rows(_in(g, "properties", "subnets"))}
        seen: dict[str, set[int]] = {}
        off: set[str] = set()
        for card in cards:
            configs = [c.get("properties") or {} for c in _rows(_in(card, "properties", "ipConfigurations"))]
            before = {_low(_in(card, "properties", "networkSecurityGroup", "id")),
                      *(by_subnet.get(_low(_in(c, "subnet", "id")), "") for c in configs)} & set(groups)
            machine = _low(_in(card, "properties", "virtualMachine", "id"))
            if not before or not machine or not any(c.get("publicIPAddress") for c in configs):
                continue
            through = set.intersection(*(set(opened[one]) for one in before))      # every group before it must let it pass
            for one in before:
                if machine in on:
                    seen.setdefault(one, set()).update(through)
                elif through:
                    off.add(one)
        return [Reading(rules.ADMIN_PORT, str(groups[one].get("id")),
                        f"port {rules.ports_text(sorted(seen.get(one) or ports))} open to every address",
                        by_design="" if seen.get(one) else "the machine behind it is off" if one in off
                        else "no machine with a public address is reached through it") for one, ports in opened.items() if ports]

    async def audit_log(self) -> list[Reading]:
        kept = await self.rows(self.at("/providers/Microsoft.Insights/diagnosticSettings", "2021-05-01-preview"))
        for one in kept:
            says = one.get("properties") or {}
            if any(says.get(k) for k in ("storageAccountId", "workspaceId", "eventHubAuthorizationRuleId", "marketplacePartnerId")) \
                    and any(log.get("enabled") is True and (_low(log.get("category")) == "administrative" or
                                                            _low(log.get("categoryGroup")) == "alllogs") for log in _rows(says.get("logs"))):
                return []
        return [Reading(rules.AUDIT_LOG, f"/subscriptions/{self.subscription}",
                        "the log of administrative changes is kept nowhere past the provider's 90 days")]

    async def raise_own_rights(self) -> list[Reading]:
        defined = await self.rows(self.at("/providers/Microsoft.Authorization/roleDefinitions", "2022-04-01",
                                          "&$filter=type%20eq%20'CustomRole'"))
        may = {}
        for role in defined:
            says = role.get("properties") or {}
            for held in _rows(says.get("permissions")):
                actions, but = [set(map(_low, held.get(k) or ())) for k in ("actions", "notActions")]
                raising = {"microsoft.authorization/roleassignments/write", "microsoft.authorization/roleassignments/*",
                           "microsoft.authorization/*"}
                if raising & actions and "*" not in actions and not raising & but:
                    may[_low(role.get("id")).rpartition("/")[2]] = str(says.get("roleName"))
        if not may:
            return []
        given = await self.rows(self.at("/providers/Microsoft.Authorization/roleAssignments", "2022-04-01"))
        out = []
        for says in (g.get("properties") or {} for g in given):
            held_role = _low(says.get("roleDefinitionId")).rpartition("/")[2]
            if held_role in may and _low(says.get("principalType")) == "user":
                out.append(Reading(rules.RAISE_OWN_RIGHTS, f"principal {says.get('principalId')} at {says.get('scope')}",
                                   f"the custom role \"{may[held_role]}\" may give any role to anybody, itself included",
                                   by_design="a condition limits which roles it may give" if says.get("condition") else ""))
        return out

    def provider(self) -> Provider:
        return Provider("azure", self.subscription, MANAGEMENT, self.calls, self.identity, self.writes, self.control, [
            (rules.OPEN_STORAGE, self.open_storage), (rules.ADMIN_PORT, self.admin_ports), (rules.AUDIT_LOG, self.audit_log),
            (rules.RAISE_OWN_RIGHTS, self.raise_own_rights)], self.skipped)


@dataclass
class Entra(_Signed):
    tenant: str = ""

    async def identity(self) -> str:
        await self.sign_in()
        found = await self.rows("/v1.0/organization?$select=id")
        return _low(found[0].get("id")) if len(found) == 1 else ""

    async def control(self) -> bool:
        return await self.refused("/v1.0/organization?$select=id")

    async def writes(self) -> list[str] | None:
        says = claims(self.token)
        held, places = says.get("roles"), says.get("wids") or []
        if not isinstance(held, list) or not held or not isinstance(places, list):
            return None
        return [str(r) for r in held if not re.search(r"\.Read(?:\.All|Basic\.All)?\Z", str(r))] + \
            [f"directory role {w}" for w in places if _low(w) not in _READING_ROLES]

    async def second_factor(self) -> list[Reading]:
        held = await self.rows("/v1.0/reports/authenticationMethods/userRegistrationDetails?$filter=isAdmin%20eq%20true")
        return [Reading(rules.SECOND_FACTOR, str(u.get("userPrincipalName") or u.get("id")),
                        "an administrator has registered no second factor")
                for u in held if u.get("isAdmin") is True and u.get("isMfaRegistered") is False]

    async def old_keys(self) -> list[Reading]:
        out = []
        now, limit = _dt.datetime.now(_dt.timezone.utc), a_year_ago()
        for app in await self.rows("/v1.0/applications?$select=id,appId,displayName,passwordCredentials&$top=999"):
            for one in _rows(app.get("passwordCredentials")):
                made, ends = moment(str(one.get("startDateTime"))), moment(str(one.get("endDateTime")))
                if made < limit and ends > now:
                    out.append(Reading(rules.OLD_KEY, f"application {app.get('appId')} ({app.get('displayName')})",
                                       f"a client secret made on {made.date()} and good until {ends.date()}"))
        return out

    async def guests(self) -> list[Reading]:
        says = await self.read("/v1.0/policies/authorizationPolicy")
        level = _low(says.get("guestUserRoleId"))
        if not _GUID.match(level):
            raise NotRead("the policy does not name the guests' level")
        if level == _MEMBER:
            return [Reading(rules.GUEST_RIGHTS, "authorizationPolicy", "guests read the directory as members do")]
        return [Reading(rules.GUEST_RIGHTS, "authorizationPolicy", "guests read part of the directory",
                        by_design="it is the provider's default, which hides most of the directory")] if level == _GUEST else []

    def provider(self) -> Provider:
        return Provider("entra", self.tenant, GRAPH, self.calls, self.identity, self.writes, self.control, [
            (rules.SECOND_FACTOR, self.second_factor), (rules.OLD_KEY, self.old_keys), (rules.GUEST_RIGHTS, self.guests)],
            self.skipped)
