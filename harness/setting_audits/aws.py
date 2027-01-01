"""AWS: who the keys belong to, what they may write, and ten settings read from its interface.

Every read is a signed GET, but for the log service, which takes its reads as POST. The key
signs the request and is not in it.
"""
from __future__ import annotations

import configparser
import datetime as _dt
import hashlib
import hmac
import json
import re
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit
from xml.etree import ElementTree

from harness.setting_audits import rules
from harness.setting_audits.calls import Answer, Caller, checked
from harness.setting_audits.contract import AccountUnusable, NotRead, Provider, Reading, Stopped, a_year_ago, each, moment

_REGION = r"[a-z]{2}(?:-[a-z]+)+-\d"
REGION = re.compile(_REGION + r"\Z")
_READ_ACTION = re.compile(r"(?:Describe|Get|List|Simulate)[A-Za-z]+\Z")
_VERSIONS = {"iam": "2010-05-08", "sts": "2011-06-15", "ec2": "2016-11-15", "rds": "2014-10-31"}
_TRAIL = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101."
_PAGES = 20
_ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"
_READING_POLICIES = frozenset(f"arn:aws:iam::aws:policy/{name}" for name in (
    "SecurityAudit", "ReadOnlyAccess", "job-function/ViewOnlyAccess", "IAMReadOnlyAccess", "AWSCloudTrail_ReadOnlyAccess",
    "AmazonS3ReadOnlyAccess", "AmazonEC2ReadOnlyAccess", "AmazonRDSReadOnlyAccess"))
_READING_VERB = re.compile(r"(?:Describe|Get|List|Head|BatchGet|Simulate|Lookup|GenerateCredentialReport|"
                           r"GenerateServiceLastAccessedDetails)[A-Za-z*?]*\Z")


@dataclass(frozen=True)
class Keys:
    access: str = field(repr=False)
    secret: str = field(repr=False)
    session: str = field(default="", repr=False)


def keys_of(text: str) -> Keys:
    """The keys of a credentials file: its [default] section, or its only one."""
    parser = configparser.RawConfigParser()
    try:
        parser.read_string(text)
        names = parser.sections()
        section = parser["default" if "default" in names or len(names) != 1 else names[0]]
        found = Keys(section["aws_access_key_id"].strip(), section["aws_secret_access_key"].strip(),
                     section.get("aws_session_token", "").strip())
    except (configparser.Error, KeyError):
        raise AccountUnusable("the account is no AWS credentials file with one section or a [default] one") from None
    if not re.fullmatch(r"[A-Z0-9]{16,128}", found.access) or not re.fullmatch(r"[\x21-\x7e]{8,256}", found.secret) \
            or not re.fullmatch(r"[\x21-\x7e]{0,8192}", found.session):
        raise AccountUnusable("the AWS keys do not have the form of keys")
    return found


def signed(method: str, url: str, body: bytes, headers: dict[str, str], keys: Keys, *, service: str, region: str,
           now: _dt.datetime | None = None) -> dict[str, str]:
    """`headers` with Signature Version 4 for this request."""
    parts, now = urlsplit(url), now or _dt.datetime.now(_dt.timezone.utc)
    stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    digest = hashlib.sha256(body).hexdigest()
    out = {**headers, "Host": parts.netloc, "X-Amz-Date": stamp}
    if service == "s3":
        out["X-Amz-Content-Sha256"] = digest
    if keys.session:
        out["X-Amz-Security-Token"] = keys.session
    names = sorted((name.lower(), " ".join(value.split())) for name, value in out.items())
    pairs = sorted((quote(k, safe="-_.~"), quote(v, safe="-_.~")) for k, v in parse_qsl(parts.query, keep_blank_values=True))
    path = parts.path or "/"
    listed = ";".join(name for name, _ in names)
    asked = "\n".join((method, path if service == "s3" else quote(path, safe="/-_.~"), "&".join(f"{k}={v}" for k, v in pairs),
                       "".join(f"{name}:{value}\n" for name, value in names), listed, digest))
    scope = f"{day}/{region}/{service}/aws4_request"
    text = "\n".join(("AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(asked.encode()).hexdigest()))
    step = f"AWS4{keys.secret}".encode()
    for part in (day, region, service, "aws4_request", text):
        step = hmac.new(step, part.encode(), hashlib.sha256).digest()
    out["Authorization"] = f"AWS4-HMAC-SHA256 Credential={keys.access}/{scope}, SignedHeaders={listed}, Signature={step.hex()}"
    del out["Host"]
    return out


def reads(method: str, url: str, body: bytes) -> bool:
    """A read of the audit: one action whose name reads, or a bucket's own setting."""
    parts = urlsplit(url)
    if method == "POST":
        return parts.netloc.startswith("cloudtrail.") and not parts.query
    actions = [value for name, value in parse_qsl(parts.query, keep_blank_values=True) if name == "Action"]
    if parts.netloc.startswith("s3.") or ".s3-control." in parts.netloc:
        return method == "GET" and not actions
    return method == "GET" and len(actions) == 1 and _READ_ACTION.match(actions[0]) is not None


def serves(account: str):
    pattern = re.compile(rf"(?:iam\.amazonaws\.com|(?:sts|ec2|rds|s3|cloudtrail)\.{_REGION}\.amazonaws\.com|"
                         rf"{account}\.s3-control\.{_REGION}\.amazonaws\.com)\Z")
    return lambda host: pattern.match(host) is not None


def _tree(answer: Answer) -> ElementTree.Element:
    if re.search(r"<!(?:DOCTYPE|ENTITY)", answer.text, re.I):
        raise NotRead("the answer declares a document type")
    try:
        root = ElementTree.fromstring(answer.text)
    except (ElementTree.ParseError, ValueError):
        raise NotRead("the answer is not XML", answer.status) from None
    for item in root.iter():
        item.tag = item.tag.rpartition("}")[2]
    return root


def _text(item: ElementTree.Element | None, path: str) -> str:
    return ((item.findtext(path) if item is not None else "") or "").strip()


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else [] if value is None else [value]


def _statements(document: str) -> list[dict]:
    try:
        value = json.loads(unquote(document))
    except ValueError:
        raise NotRead("a policy is not JSON") from None
    return [s for s in _as_list(value.get("Statement") if isinstance(value, dict) else None) if isinstance(s, dict)]


def writing_actions(document: str) -> list[str]:
    """The actions a policy allows that are no read, as it writes them."""
    found = []
    for statement in _statements(document):
        if statement.get("Effect") != "Allow":
            continue
        if "NotAction" in statement:
            found.append("all but the actions it names")
        found += [str(a) for a in _as_list(statement.get("Action")) if not _READING_VERB.match(str(a).partition(":")[2])]
    return found


@dataclass
class Aws:
    calls: Caller
    keys: Keys
    account: str
    regions: tuple[str, ...]
    skipped: dict[str, str] = field(default_factory=dict)
    arn: str = ""

    async def get(self, url: str, service: str, region: str, keys: Keys | None = None) -> Answer:
        extra = {"x-amz-account-id": self.account} if ".s3-control." in url else {}
        return await self.calls.ask("GET", url, headers=signed("GET", url, b"", extra, keys or self.keys, service=service,
                                                               region=region))

    async def action(self, service: str, action: str, region: str = "us-east-1", **values: str) -> ElementTree.Element:
        host = "iam.amazonaws.com" if service == "iam" else f"{service}.{region}.amazonaws.com"
        asked = {"Action": action, "Version": _VERSIONS[service], **{k.replace("_", "."): v for k, v in values.items()}}
        answer = await self.get(f"https://{host}/?{urlencode(asked, quote_via=quote)}", service, region)
        if answer.status == 404 or "<Code>NoSuchEntity</Code>" in answer.text:
            raise NotRead("there is none", 404)
        return _tree(checked(answer))

    async def pages(self, service: str, action: str, items: str, region: str = "us-east-1",
                    **values: str) -> AsyncIterator[ElementTree.Element]:
        """Every element at `items`, page by page."""
        name = "NextToken" if service == "ec2" else "Marker"
        for _ in range(_PAGES):
            root = await self.action(service, action, region, **values)
            for item in root.findall(items):
                yield item
            more = _text(root, "nextToken") if service == "ec2" else _text(root, f"{action}Result/Marker")
            if not more:
                return
            values[name] = more
        raise NotRead(f"{action} has more pages than are read")

    async def bucket(self, name: str, question: str, region: str, *, missing: str = "") -> ElementTree.Element | None:
        """One setting of a bucket; None when it has none (`missing` is how S3 says so)."""
        answer = await self.get(f"https://s3.{region}.amazonaws.com/{quote(name, safe='')}?{question}=", "s3", region)
        if missing and answer.status == 404 and f"<Code>{missing}</Code>" in answer.text:
            return None
        return _tree(checked(answer))

    async def trail(self, action: str, region: str, **values: str) -> dict:
        body, url = json.dumps(values).encode(), f"https://cloudtrail.{region}.amazonaws.com/"
        headers = {"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": _TRAIL + action}
        return checked(await self.calls.ask("POST", url, body=body, headers=signed(
            "POST", url, body, headers, self.keys, service="cloudtrail", region=region))).json()

    # -- who and what ---------------------------------------------------------

    async def identity(self) -> str:
        root = await self.action("sts", "GetCallerIdentity")
        self.arn = _text(root, "GetCallerIdentityResult/Arn")
        account = _text(root, "GetCallerIdentityResult/Account")
        if account == self.account and not self.regions:
            found = [_text(item, "regionName") async for item in self.pages("ec2", "DescribeRegions", "regionInfo/item")]
            self.regions = tuple(r for r in found if REGION.match(r))
        return account

    async def control(self) -> bool:
        wrong = Keys(self.keys.access, "made-up-by-the-harness", self.keys.session)
        url = "https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"
        answer = await self.get(url, "sts", "us-east-1", wrong)
        return answer.status == 403

    async def writes(self) -> list[str] | None:
        """The writing actions of the policies the login holds; None when they cannot be read."""
        kind, _, name = self.arn.partition(f"::{self.account}:")[2].partition("/")
        if kind == "root" or not name:
            return ["everything: it is the root account"]
        kind, name = ("Role", name.split("/")[0]) if kind == "assumed-role" else ("User", name.rsplit("/", 1)[-1])
        if kind == "Role" and self.arn.startswith("arn:aws:iam:"):
            return None
        holders = [(kind, name)]
        found: list[str] = []
        try:
            if kind == "User":
                holders += [("Group", _text(g, "GroupName")) async for g in self.pages(
                    "iam", "ListGroupsForUser", "ListGroupsForUserResult/Groups/member", UserName=name)]
            for held, who in holders:
                asked = {f"{held}Name": who}
                async for item in self.pages("iam", f"ListAttached{held}Policies",
                                             f"ListAttached{held}PoliciesResult/AttachedPolicies/member", **asked):
                    arn = _text(item, "PolicyArn")
                    if arn not in _READING_POLICIES:
                        version = _text(await self.action("iam", "GetPolicy", PolicyArn=arn), "GetPolicyResult/Policy/DefaultVersionId")
                        policy = await self.action("iam", "GetPolicyVersion", PolicyArn=arn, VersionId=version)
                        found += writing_actions(_text(policy, "GetPolicyVersionResult/PolicyVersion/Document"))
                async for item in self.pages("iam", f"List{held}Policies", f"List{held}PoliciesResult/PolicyNames/member", **asked):
                    policy = await self.action("iam", f"Get{held}Policy", **asked, PolicyName=(item.text or "").strip())
                    found += writing_actions(_text(policy, f"Get{held}PolicyResult/PolicyDocument"))
        except Stopped:
            raise
        except NotRead:
            return None
        return list(dict.fromkeys(found))

    # -- the settings ----------------------------------------------------------

    async def open_storage(self) -> list[Reading]:
        listed = _tree(checked(await self.get("https://s3.us-east-1.amazonaws.com/", "s3", "us-east-1")))
        answer = await self.get(f"https://{self.account}.s3-control.us-east-1.amazonaws.com/v20180820/configuration/"
                                "publicAccessBlock", "s3", "us-east-1")
        none = answer.status == 404 and "NoSuchPublicAccessBlockConfiguration" in answer.text
        whole = None if none else _tree(checked(answer))

        async def read(name: str) -> list[Reading]:
            where = _tree(checked(await self.get(f"https://s3.us-east-1.amazonaws.com/{quote(name, safe='')}?location=", "s3",
                                                 "us-east-1"))).text or "us-east-1"
            region = {"EU": "eu-west-1"}.get(where.strip(), where.strip() or "us-east-1")
            if not REGION.match(region):
                raise NotRead("its region is not one that is asked")
            own = await self.bucket(name, "publicAccessBlock", region, missing="NoSuchPublicAccessBlockConfiguration")

            def blocked(what: str) -> bool:
                return any(_text(block, what) == "true" for block in (whole, own))
            open_by = []
            policy = await self.bucket(name, "policyStatus", region, missing="NoSuchBucketPolicy")
            if _text(policy, "IsPublic").lower() == "true" and not blocked("RestrictPublicBuckets"):
                open_by.append("its policy")
            grants = await self.bucket(name, "acl", region)
            assert grants is not None
            uris = {_text(g, "Grantee/URI").rpartition("/")[2] for g in grants.iter("Grant")}
            if uris & {"AllUsers", "AuthenticatedUsers"} and not blocked("IgnorePublicAcls"):
                open_by.append("its access list")
            if not open_by:
                return []
            site = await self.bucket(name, "website", region, missing="NoSuchWebsiteConfiguration")
            return [Reading(rules.OPEN_STORAGE, f"arn:aws:s3:::{name}", f"open to everybody by {' and '.join(open_by)}",
                            by_design="it is set up as a website, which everybody reads" if site is not None else "")]
        return await each(self.skipped, rules.OPEN_STORAGE, [_text(b, "Name") for b in listed.iter("Bucket")], read)

    async def shared_copies(self) -> list[Reading]:
        async def read(region: str) -> list[Reading]:
            out = []
            shared = [_text(s, "snapshotId") async for s in self.pages(
                "ec2", "DescribeSnapshots", "snapshotSet/item", region, Owner_1="self", RestorableBy_1="all")]
            if shared:
                try:
                    state = _text(await self.action("ec2", "GetSnapshotBlockPublicAccessState", region), "state")
                    held = "the account's block of public sharing makes it private" if state == "block-all-sharing" else ""
                    out += [Reading(rules.SHARED_COPY, f"arn:aws:ec2:{region}::snapshot/{one}", "a disk copy everybody may restore",
                                    by_design=held) for one in shared]
                except Stopped:
                    raise
                except NotRead as exc:
                    self.skipped[f"{rules.SHARED_COPY.name} disk copies of {region}"] = f"the account's block of sharing: {exc}"
            for what, items in (("DBSnapshot", "DBSnapshots/DBSnapshot"), ("DBClusterSnapshot", "DBClusterSnapshots/DBClusterSnapshot")):
                async for item in self.pages("rds", f"Describe{what}s", f"Describe{what}sResult/{items}", region, SnapshotType="manual"):
                    one = _text(item, f"{what}Identifier")
                    found = await self.action("rds", f"Describe{what}Attributes", region, **{f"{what}Identifier": one})
                    for entry in found.iter(f"{what}Attribute"):
                        if _text(entry, "AttributeName") == "restore" and "all" in [v.text for v in entry.iter("AttributeValue")]:
                            out.append(Reading(rules.SHARED_COPY, _text(item, f"{what}Arn") or one,
                                               "a database copy everybody may restore"))
            return out
        return await each(self.skipped, rules.SHARED_COPY, self.regions, read)

    async def _machines(self, region: str) -> dict[str, ElementTree.Element]:
        return {_text(i, "instanceId"): i async for i in self.pages(
            "ec2", "DescribeInstances", "reservationSet/item/instancesSet/item", region)}

    async def admin_ports(self) -> list[Reading]:
        async def read(region: str) -> list[Reading]:
            open_groups: dict[str, tuple[list[int], list[int]]] = {}
            async for group in self.pages("ec2", "DescribeSecurityGroups", "securityGroupInfo/item", region):
                four: list[int] = []
                six: list[int] = []
                for rule in group.findall("ipPermissions/item"):
                    protocol = _text(rule, "ipProtocol")
                    if protocol not in ("-1", "tcp", "6"):
                        continue
                    first, last = _text(rule, "fromPort"), _text(rule, "toPort")
                    ports = rules.admin_ports_in(0, 65535) if protocol == "-1" or not first.isdigit() or not last.isdigit() \
                        else rules.admin_ports_in(int(first), int(last))
                    four += ports if any(_text(r, "cidrIp") == "0.0.0.0/0" for r in rule.findall("ipRanges/item")) else []
                    six += ports if any(_text(r, "cidrIpv6") == "::/0" for r in rule.findall("ipv6Ranges/item")) else []
                if four or six:
                    open_groups[_text(group, "groupId")] = (four, six)
            if not open_groups:
                return []
            machines = await self._machines(region)
            behind: dict[str, set[str]] = {}
            seen: dict[str, list[int]] = {}
            async for card in self.pages("ec2", "DescribeNetworkInterfaces", "networkInterfaceSet/item", region):
                machine = machines.get(_text(card, "attachment/instanceId"))
                for one in (_text(g, "groupId") for g in card.findall("groupSet/item")):
                    if machine is None or one not in open_groups:
                        continue
                    four, six = open_groups[one]
                    reached = (four if _text(card, "association/publicIp") else []) + \
                        (six if card.find("ipv6AddressesSet/item") is not None else [])
                    state = _text(machine, "instanceState/name")
                    behind.setdefault(one, set()).add(
                        "running" if state == "running" and reached else "off" if state != "running" else "inside")
                    if state == "running":
                        seen.setdefault(one, []).extend(reached)
            why = {"off": "the machine behind it is off", "inside": "no machine behind it has a public address",
                   "": "no machine stands behind it"}
            out = []
            for one, (four, six) in open_groups.items():
                states = behind.get(one, {""})
                running = "running" in states
                ports = seen[one] if running else four + six
                out.append(Reading(rules.ADMIN_PORT, f"arn:aws:ec2:{region}:{self.account}:security-group/{one}",
                                   f"port {rules.ports_text(ports)} open to every address",
                                   by_design="" if running else why["inside" if "inside" in states else "off" if "off" in states else ""]))
            return out
        return await each(self.skipped, rules.ADMIN_PORT, self.regions, read)

    async def metadata(self) -> list[Reading]:
        async def read(region: str) -> list[Reading]:
            return [Reading(rules.METADATA_V1, f"arn:aws:ec2:{region}:{self.account}:instance/{one}",
                            "its metadata service answers without a session token",
                            by_design="" if _text(m, "instanceState/name") == "running" else "the machine is off")
                    for one, m in (await self._machines(region)).items()
                    if _text(m, "metadataOptions/httpTokens") == "optional" and _text(m, "metadataOptions/httpEndpoint") == "enabled"
                    and _text(m, "instanceState/name") != "terminated"]
        return await each(self.skipped, rules.METADATA_V1, self.regions, read)

    async def second_factor(self) -> list[Reading]:
        out = []
        summary = {_text(e, "key"): _text(e, "value") for e in (await self.action("iam", "GetAccountSummary")).iter("entry")}
        if "AccountMFAEnabled" not in summary:
            raise NotRead("the account's summary does not hold it")
        if summary["AccountMFAEnabled"] == "0" and summary.get("AccountPasswordPresent", "1") != "0":
            out.append(Reading(rules.SECOND_FACTOR, f"arn:aws:iam::{self.account}:root", "the root account has no second factor"))
        names: dict[str, None] = {}
        root = await self.action("iam", "ListEntitiesForPolicy", PolicyArn=_ADMIN_POLICY)
        if _text(root, "ListEntitiesForPolicyResult/IsTruncated") == "true":
            raise NotRead("more administrators than are read")
        names.update(dict.fromkeys(_text(u, "UserName") for u in root.iter("PolicyUsers") for u in u.findall("member")))
        for group in [_text(g, "GroupName") for held in root.iter("PolicyGroups") for g in held.findall("member")]:
            async for user in self.pages("iam", "GetGroup", "GetGroupResult/Users/member", GroupName=group):
                names[_text(user, "UserName")] = None

        async def read(name: str) -> list[Reading]:
            try:
                await self.action("iam", "GetLoginProfile", UserName=name)
            except NotRead as exc:
                if exc.status == 404:       # it has no password, so it does not sign in
                    return []
                raise
            async for _ in self.pages("iam", "ListMFADevices", "ListMFADevicesResult/MFADevices/member", UserName=name):
                return []
            return [Reading(rules.SECOND_FACTOR, f"arn:aws:iam::{self.account}:user/{name}",
                            "an administrator signs in with a password alone")]
        return out + await each(self.skipped, rules.SECOND_FACTOR, names, read)

    async def _users(self) -> dict[str, str]:
        return {_text(u, "UserName"): _text(u, "Arn") async for u in self.pages("iam", "ListUsers", "ListUsersResult/Users/member")}

    async def old_keys(self) -> list[Reading]:
        users = await self._users()
        limit = a_year_ago()

        async def read(name: str) -> list[Reading]:
            out = []
            async for key in self.pages("iam", "ListAccessKeys", "ListAccessKeysResult/AccessKeyMetadata/member", UserName=name):
                made = moment(_text(key, "CreateDate"))
                if _text(key, "Status") == "Active" and made < limit:
                    out.append(Reading(rules.OLD_KEY, users[name], f"an active key made on {made.date()}"))
            return out
        return await each(self.skipped, rules.OLD_KEY, users, read)

    async def audit_log(self) -> list[Reading]:
        if not self.regions:
            raise NotRead("no region is asked")
        trails = (await self.trail("DescribeTrails", self.regions[0])).get("trailList")
        unread = ""
        for trail in trails if isinstance(trails, list) else []:
            if not isinstance(trail, dict) or trail.get("IsMultiRegionTrail") is not True:
                continue
            home = str(trail.get("HomeRegion") or "")
            try:
                if REGION.match(home) and (await self.trail("GetTrailStatus", home, Name=str(trail.get("TrailARN")))).get("IsLogging") is True:
                    return []
            except Stopped:
                raise
            except NotRead as exc:
                unread = str(exc)
        if unread:
            raise NotRead(unread)
        return [Reading(rules.AUDIT_LOG, f"arn:aws:cloudtrail::{self.account}:trail", "no trail of all regions is logging")]

    async def open_roles(self) -> list[Reading]:
        out = []
        async for role in self.pages("iam", "ListRoles", "ListRolesResult/Roles/member"):
            for statement in _statements(_text(role, "AssumeRolePolicyDocument")):
                who = statement.get("Principal")
                named = _as_list(who.get("AWS")) if isinstance(who, dict) else [who]
                if statement.get("Effect") == "Allow" and "*" in named:
                    out.append(Reading(rules.ROLE_FOR_ANYBODY, _text(role, "Arn"), "every AWS account may take this role",
                                       by_design="a condition limits who may take it" if statement.get("Condition") else ""))
                    break
        return out

    async def _allowed(self, arn: str, actions: tuple[str, ...], resource: str) -> tuple[bool, bool]:
        """(one of them is allowed, all are), and only where no condition decides."""
        asked = {f"ActionNames.member.{n}": a for n, a in enumerate(actions, 1)}
        root = await self.action("iam", "SimulatePrincipalPolicy", PolicySourceArn=arn, **{"ResourceArns.member.1": resource}, **asked)
        said = [_text(r, "EvalDecision") == "allowed" and r.find("MissingContextValues/member") is None
                for r in root.findall("SimulatePrincipalPolicyResult/EvaluationResults/member")]
        if len(said) != len(actions):
            raise NotRead("the provider did not judge every action")
        return any(said), all(said)

    async def raise_own_rights(self) -> list[Reading]:
        async def read(arn: str) -> list[Reading]:
            some, _ = await self._allowed(arn, ("iam:AttachUserPolicy", "iam:PutUserPolicy"), arn)
            if not some:
                return []
            _, everything = await self._allowed(arn, ("s3:DeleteBucket", "ec2:TerminateInstances", "kms:ScheduleKeyDeletion"), "*")
            return [Reading(rules.RAISE_OWN_RIGHTS, arn, "it may attach a policy of its choice to itself",
                            by_design="it is an administrator already" if everything else "")]
        return await each(self.skipped, rules.RAISE_OWN_RIGHTS, (await self._users()).values(), read)

    def provider(self) -> Provider:
        return Provider("aws", self.account, "aws.amazon.com", self.calls, self.identity, self.writes, self.control, [
            (rules.OPEN_STORAGE, self.open_storage), (rules.SHARED_COPY, self.shared_copies), (rules.ADMIN_PORT, self.admin_ports),
            (rules.SECOND_FACTOR, self.second_factor), (rules.OLD_KEY, self.old_keys), (rules.AUDIT_LOG, self.audit_log),
            (rules.ROLE_FOR_ANYBODY, self.open_roles), (rules.RAISE_OWN_RIGHTS, self.raise_own_rights),
            (rules.METADATA_V1, self.metadata)], self.skipped)
