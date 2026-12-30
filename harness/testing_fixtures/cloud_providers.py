"""AWS, Azure, Entra ID and Google Cloud as the setting audits ask them: answers made by hand in
the providers' documented forms. Nothing listens; `calls.Caller._send` is replaced."""
from __future__ import annotations

import contextlib
import datetime as dt
import json
from collections.abc import Callable, Iterator
from typing import Any
from unittest import mock
from urllib.parse import parse_qsl, quote, urlsplit

from harness.setting_audits import aws, calls

ACCOUNT, SUBSCRIPTION = "123456789012", "11111111-2222-3333-4444-555555555555"
TENANT, PROJECT = "99999999-8888-7777-6666-555555555555", "client-project-1"
KEYS = aws.Keys("AKIAABCDEFGHIJKLMNOP", "the-real-secret/of+the+client00000000000")
AWS_FILE = f"[default]\naws_access_key_id = {KEYS.access}\naws_secret_access_key = {KEYS.secret}\n"
AZURE_FILE = json.dumps({"tenant_id": TENANT, "client_id": SUBSCRIPTION, "client_secret": "azure~secret.value"})
OLD, NEW = "2020-01-02T03:04:05Z", dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
Say = str | dict[str, Any] | list[Any] | tuple[int, str] | Callable[..., Any]


def policy(*statements: dict[str, Any]) -> str:
    return quote(json.dumps({"Version": "2012-10-17", "Statement": list(statements)}))


def iam(action: str, body: str) -> str:
    return f'<{action}Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><{action}Result>{body}</{action}Result></{action}Response>'


def members(name: str, *bodies: str) -> str:
    return f"<{name}>" + "".join(f"<member>{b}</member>" for b in bodies) + f"</{name}>"


def ec2(items: str, *bodies: str) -> str:
    return f"<R><{items}>" + "".join(f"<item>{b}</item>" for b in bodies) + f"</{items}></R>"


READING = {"Effect": "Allow", "Action": ["iam:Get*", "ec2:Describe*", "s3:ListAllMyBuckets"], "Resource": "*"}


def machine(name: str, state: str = "running", tokens: str = "optional") -> str:
    return (f"<instancesSet><item><instanceId>{name}</instanceId><instanceState><name>{state}</name></instanceState><metadataOptions>"
            f"<httpTokens>{tokens}</httpTokens><httpEndpoint>enabled</httpEndpoint></metadataOptions></item></instancesSet>")


def group(name: str, cidr: str = "0.0.0.0/0", ports: tuple[int, int] = (22, 22)) -> str:
    return (f"<groupId>{name}</groupId><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>{ports[0]}</fromPort><toPort>{ports[1]}"
            f"</toPort><ipRanges><item><cidrIp>{cidr}</cidrIp></item></ipRanges></item></ipPermissions>")


def card(group_id: str, machine_id: str, public: bool = True) -> str:
    return (f"<attachment><instanceId>{machine_id}</instanceId></attachment><groupSet><item><groupId>{group_id}</groupId></item></groupSet>"
            + ("<association><publicIp>198.51.100.7</publicIp></association>" if public else ""))


def aws_answers() -> dict[str, Say]:
    """An account that breaks every rule, beside things that look like it and do not."""
    user = f"arn:aws:iam::{ACCOUNT}:user/"
    everybody = '<R><Grant><Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee></Grant></R>'
    simulated = {(f"{user}climber", "iam:AttachUserPolicy"), (f"{user}boss", "iam:AttachUserPolicy"), (f"{user}boss", "s3:DeleteBucket"),
                 (f"{user}boss", "ec2:TerminateInstances"), (f"{user}boss", "kms:ScheduleKeyDeletion")}

    def simulate(asked: dict[str, str]) -> str:
        return iam("SimulatePrincipalPolicy", members("EvaluationResults", *(
            f"<EvalDecision>{'allowed' if (asked['PolicySourceArn'], v) in simulated else 'implicitDeny'}</EvalDecision>"
            for k, v in asked.items() if k.startswith("ActionNames"))))

    def keys(asked: dict[str, str]) -> str:
        rows = {"climber": [("Active", OLD), ("Inactive", OLD), ("Active", NEW)]}.get(asked["UserName"], [])
        return iam("ListAccessKeys", members("AccessKeyMetadata", *(f"<Status>{s}</Status><CreateDate>{d}</CreateDate>" for s, d in rows)))
    return {
        "sts GetCallerIdentity": f"<R><GetCallerIdentityResult><Arn>{user}auditor</Arn><Account>{ACCOUNT}</Account></GetCallerIdentityResult></R>",
        "ec2 DescribeRegions": ec2("regionInfo", "<regionName>eu-west-1</regionName>"),
        "iam ListGroupsForUser": iam("ListGroupsForUser", members("Groups", "<GroupName>auditors</GroupName>")),
        "iam ListAttachedUserPolicies": iam("ListAttachedUserPolicies", members(
            "AttachedPolicies", "<PolicyArn>arn:aws:iam::aws:policy/SecurityAudit</PolicyArn>")),
        "iam ListAttachedGroupPolicies": iam("ListAttachedGroupPolicies", members("AttachedPolicies", "<PolicyArn>arn:own</PolicyArn>")),
        "iam GetPolicy": iam("GetPolicy", "<Policy><DefaultVersionId>v2</DefaultVersionId></Policy>"),
        "iam GetPolicyVersion": iam("GetPolicyVersion", f"<PolicyVersion><Document>{policy(READING)}</Document></PolicyVersion>"),
        "iam ListUserPolicies": iam("ListUserPolicies", members("PolicyNames", "own")),
        "iam GetUserPolicy": iam("GetUserPolicy", f"<PolicyDocument>{policy(READING)}</PolicyDocument>"),
        "iam ListGroupPolicies": iam("ListGroupPolicies", members("PolicyNames")),
        "s3 /": "<R><Buckets>" + "".join(f"<Bucket><Name>{n}</Name></Bucket>" for n in ("open", "site", "held", "shut")) + "</Buckets></R>",
        "s3 publicAccessBlock": (404, "<Code>NoSuchPublicAccessBlockConfiguration</Code>"),
        "s3 location": "<LocationConstraint>eu-west-1</LocationConstraint>",
        "s3 /held publicAccessBlock": "<R><RestrictPublicBuckets>true</RestrictPublicBuckets><IgnorePublicAcls>true</IgnorePublicAcls></R>",
        "s3 policyStatus": "<R><IsPublic>true</IsPublic></R>", "s3 /shut policyStatus": (404, "<Code>NoSuchBucketPolicy</Code>"),
        "s3 acl": everybody, "s3 /shut acl": "<R/>",
        "s3 website": (404, "<Code>NoSuchWebsiteConfiguration</Code>"), "s3 /site website": "<R/>",
        "ec2 DescribeSnapshots": ec2("snapshotSet", "<snapshotId>snap-1</snapshotId>"),
        "ec2 GetSnapshotBlockPublicAccessState": "<R><state>unblocked</state></R>",
        "rds DescribeDBSnapshots": "<R><DescribeDBSnapshotsResult><DBSnapshots><DBSnapshot><DBSnapshotIdentifier>db1</DBSnapshotIdentifier>"
                                   "<DBSnapshotArn>arn:db1</DBSnapshotArn></DBSnapshot></DBSnapshots></DescribeDBSnapshotsResult></R>",
        "rds DescribeDBSnapshotAttributes": "<R><DBSnapshotAttribute><AttributeName>restore</AttributeName><AttributeValues>"
                                            "<AttributeValue>210987654321</AttributeValue></AttributeValues></DBSnapshotAttribute></R>",
        "rds DescribeDBClusterSnapshots": "<R/>",
        "ec2 DescribeSecurityGroups": ec2("securityGroupInfo", group("sg-open"), group("sg-off", ports=(3000, 4000)), group("sg-inner"),
                                          group("sg-office", "203.0.113.0/24"), group("sg-web", ports=(443, 443))),
        "ec2 DescribeInstances": ec2("reservationSet", machine("i-1"), machine("i-2", "stopped"), machine("i-3", tokens="required")),
        "ec2 DescribeNetworkInterfaces": ec2("networkInterfaceSet", card("sg-open", "i-1"), card("sg-off", "i-2"), card("sg-inner", "i-3", False)),
        "iam GetAccountSummary": iam("GetAccountSummary", "<SummaryMap><entry><key>AccountMFAEnabled</key><value>0</value></entry></SummaryMap>"),
        "iam ListEntitiesForPolicy": iam("ListEntitiesForPolicy", members("PolicyUsers", "<UserName>boss</UserName>", "<UserName>robot</UserName>")
                                         + members("PolicyGroups", "<GroupName>admins</GroupName>") + "<IsTruncated>false</IsTruncated>"),
        "iam GetGroup": iam("GetGroup", members("Users", "<UserName>careful</UserName>")),
        "iam GetLoginProfile": lambda a: (404, "<Code>NoSuchEntity</Code>") if a["UserName"] == "robot" else iam("GetLoginProfile", ""),
        "iam ListMFADevices": lambda a: iam("ListMFADevices", members("MFADevices", *(["<SerialNumber>x</SerialNumber>"] if a["UserName"]
                                                                                      == "careful" else []))),
        "iam ListUsers": iam("ListUsers", members("Users", *(f"<UserName>{n}</UserName><Arn>{user}{n}</Arn>" for n in ("climber", "boss")))),
        "iam ListAccessKeys": keys, "iam SimulatePrincipalPolicy": simulate,
        "cloudtrail DescribeTrails": {"trailList": [{"IsMultiRegionTrail": True, "HomeRegion": "eu-west-1", "TrailARN": "t"}]},
        "cloudtrail GetTrailStatus": {"IsLogging": False},
        "iam ListRoles": iam("ListRoles", members("Roles", *(f"<Arn>arn:{n}</Arn><AssumeRolePolicyDocument>{policy(s)}</AssumeRolePolicyDocument>"
                                                            for n, s in (
            ("anybody", {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}),
            ("limited", {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"x": "y"}}}),
            ("denied", {"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"}),
            ("own", {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"})))))}


def _said(value: Any, asked: dict[str, str]) -> calls.Answer:
    value = value(asked) if callable(value) else value
    status, text = value if isinstance(value, tuple) else (200, value)
    return calls.Answer(status, {"content-type": "x"}, text if isinstance(text, str) else json.dumps(text))


def _signed_by_the_client(method: str, url: str, headers: Any, body: bytes) -> bool:
    parts = headers["Authorization"].split("/")
    plain = {n: v for n, v in headers.items() if n.lower() not in ("authorization", "x-amz-date", "x-amz-content-sha256")}
    now = dt.datetime.strptime(headers["X-Amz-Date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.timezone.utc)
    return bool(aws.signed(method, url, body, plain, KEYS, service=parts[3], region=parts[2], now=now)["Authorization"]
                == headers["Authorization"])


def aws_answer(answers: dict[str, Say], method: str, url: str, headers: Any, body: bytes) -> calls.Answer:
    parts = urlsplit(url)
    if not _signed_by_the_client(method, url, headers, body):
        return calls.Answer(403, {}, "<Code>SignatureDoesNotMatch</Code>")
    asked = dict(parse_qsl(parts.query or (body.decode() if not body.startswith(b"{") else ""), keep_blank_values=True))
    service = "s3" if "s3" in parts.netloc else parts.netloc.split(".")[0]
    what = headers.get("X-Amz-Target", "").rpartition(".")[2] or asked.get("Action") or next(iter(asked), "") or \
        ("publicAccessBlock" if "s3-control" in parts.netloc else "/")
    own = answers.get(f"{service} {parts.path} {what}")
    return _said(answers[f"{service} {what}"] if own is None else own, asked)


@contextlib.contextmanager
def answering(answer: Callable[..., calls.Answer]) -> Iterator[list[tuple[str, str]]]:
    """Every request of the audits is given to `answer(method, url, headers, body)`; the list holds them."""
    asked: list[tuple[str, str]] = []

    async def send(_self: Any, method: str, url: str, headers: Any, body: bytes) -> calls.Answer:
        asked.append((method, url))
        return answer(method, url, headers, body)
    with mock.patch.object(calls.Caller, "_send", send):
        yield asked


def by_path(answers: dict[str, Say], tokens: tuple[str, ...]) -> Callable[..., calls.Answer]:
    """A JSON interface: "METHOD path" (without a query) to its answer, for the tokens it gave out."""
    def answer(method: str, url: str, headers: Any, body: bytes) -> calls.Answer:
        parts = urlsplit(url)
        if parts.path.endswith("/token"):
            return _said(answers["token"], {})
        if headers.get("Authorization", "").removeprefix("Bearer ") not in tokens:
            return calls.Answer(401, {}, "{}")
        value = answers.get(f"{method} {parts.path}")
        return calls.Answer(404, {}, "{}") if value is None else _said(value, {})
    return answer
