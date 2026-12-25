"""Where a model server is, what may be sent to it, and the login it is sent.

One rule decides whether prompts leave this machine, from the server's address and three
`ollama` keys, whatever the model is called (`ModelAccess.destination`):

- `this_machine`: a loopback base_url (serves_locally);
- `own_host`: a host listed in `ollama.own_hosts`, the operator's own model servers;
- `off_machine`: every other address, and any server while `ollama.forwards_remote` is true
  (a relay on this machine that passes the prompts on).

An off-machine server is used only with `ollama.allow_cloud_models: true`, and every prompt
to it passes cloud_redaction. A model named `*-cloud` or `*:cloud` is off-machine on any
server (ollama_client_context.is_cloud_model). The model client, the run-start check and
egress record (model_egress), the pacer and /health/details all read this rule.

The login (`ollama.api_key_env`) is read from the environment when the client is built and
goes only to the origin of base_url: over https, or plain http to this machine. No client
follows a redirect. The value has no readable form but the header itself.

`ollama.private_routing` asks openrouter.ai for providers that neither train on prompts nor
keep them (`routing_fields`).
"""
from __future__ import annotations

import base64
import ipaddress
import os
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

from harness.model_key_env import add_key_variable

THIS_MACHINE = "this_machine"
OWN_HOST = "own_host"
OFF_MACHINE = "off_machine"

# The hosted service whose own request fields and replies the client knows.
OPENROUTER_HOST = "openrouter.ai"


def host_of(url: str) -> str:
    """The host of `url`, lower case, without a trailing dot; "" when it has none."""
    try:
        return (urlsplit(str(url or "")).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def is_openrouter(url: str) -> bool:
    host = host_of(url)
    return host == OPENROUTER_HOST or host.endswith("." + OPENROUTER_HOST)


def serves_locally(base_url: str) -> bool:
    """Whether the model server at `base_url` is on this machine: a loopback address,
    0.0.0.0 or :: (a connect to either reaches this machine), `localhost` or
    `*.localhost` (RFC 6761). Any other name is not looked up and counts
    as remote."""
    try:
        host = (urlsplit(str(base_url or "")).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


_USER_INFO = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://)?[^/?#]*@")
UNREADABLE = "(unreadable address)"


def shown_url(url) -> str:
    """`url` without its `user:password@`: the form every log, error, status page and
    manifest shows, and the one the clients request. An address with a login that cannot
    be read apart is not shown at all."""
    text = str(url or "")
    if "@" not in text:
        return text
    bare = _USER_INFO.sub(r"\1", text, count=1)
    try:
        _ = urlsplit(bare if "://" in bare else f"//{bare}").port
    except ValueError:
        return UNREADABLE
    return bare


def basic_login(url: str) -> str:
    """The Basic Authorization header value for the `user:password@` in `url`, or ""."""
    try:
        parts = urlsplit(str(url or ""))
        user, password = unquote(parts.username or ""), unquote(parts.password or "")
    except ValueError:
        return ""
    if not user and not password:
        return ""
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode("ascii")


# -- the opt-in and the refusals -----------------------------------------------

def parse_allow_cloud_models(value) -> bool:
    """`ollama.allow_cloud_models`, strictly: unset means false. Anything but an
    unquoted boolean raises at startup, so the string "false" cannot be read as
    an opt-in (the same rule as privacy.external_lookups)."""
    if value is None:
        return False
    if type(value) is not bool:
        raise ValueError("invalid ollama config: ollama.allow_cloud_models must be an unquoted "
                         f"true or false, got {value!r}")
    return value


def cloud_refusal_reason(models) -> str:
    """The operator-facing reason a cloud model was refused."""
    names = ", ".join(sorted({str(m) for m in models if m}))
    return (f"cloud model(s) {names} refused: a -cloud/:cloud model runs off-host, so "
            "exchange content would leave this machine. Use a local model, or set "
            "ollama.allow_cloud_models: true in harness/config.local.yaml to accept that egress.")


def _resolve_all(host: str) -> list[str]:
    """Every address `host` resolves to; [] when it does not resolve (the model
    call then fails on its own, with its own error)."""
    import socket
    try:
        return sorted({str(info[4][0]) for info in socket.getaddrinfo(host, None)})
    except (OSError, UnicodeError):
        return []


def model_endpoint_refusal(base_url: str, resolver=None) -> str:
    """Why a model endpoint at `base_url` is refused, or "" when it may be used.

    An IP-literal host is judged as written; `localhost` and `*.localhost` are
    loopback by definition (RFC 6761) and are never looked up, so a passive analysis
    against a local model server makes no DNS lookup; any other name is judged by
    every address `resolver(host)` returns. With no resolver a name is not resolved
    ("" for it), so a client can apply the literal check without a DNS lookup."""
    from harness.address_ranges import metadata_reason
    try:
        host = (urlsplit(str(base_url or "")).hostname or "").strip()
    except ValueError:
        return ""
    if not host or host.lower().rstrip(".") == "localhost" \
            or host.lower().rstrip(".").endswith(".localhost"):
        return ""
    try:
        addresses = [str(ipaddress.ip_address(host))]
    except ValueError:
        addresses = list(resolver(host)) if resolver is not None else []
    for address in addresses:
        why = metadata_reason(address)
        if why:
            where = host if address == host else f"{host} (resolves to {address})"
            return (f"model endpoint {shown_url(base_url)} refused: {where} is {why}, not a model "
                    "server; prompts sent there would reach the host's metadata service. "
                    "Point the base_url at the model server.")
    return ""


# -- the settings --------------------------------------------------------------

def parse_own_hosts(value) -> frozenset[str]:
    """`ollama.own_hosts`: host names or addresses, without scheme, port, path or wildcard."""
    if value is None:
        return frozenset()
    if not isinstance(value, (list, tuple, set, frozenset)):
        raise ValueError("invalid ollama config: ollama.own_hosts must be a list of host names")
    hosts = set()
    for entry in value:
        name = entry.strip().lower().rstrip(".") if isinstance(entry, str) else ""
        bare = name.strip("[]")
        try:
            ipaddress.ip_address(bare)
        except ValueError:
            if not name or host_of(f"//{name}") != name or set(name) & set("*?#/:@% "):
                raise ValueError("invalid ollama config: ollama.own_hosts takes host names or "
                                 "addresses without scheme, port or wildcard, got "
                                 f"{entry!r}") from None
        if is_openrouter(f"//{name}"):
            raise ValueError(f"invalid ollama config: ollama.own_hosts lists {entry!r}, a hosted "
                             "service and not a server of your own")
        hosts.add(bare)
    return frozenset(hosts)


def origin_of(url: str) -> tuple[str, str, int] | None:
    """(scheme, host, port) of `url`, or None when it has none."""
    try:
        parts = urlsplit(str(url or ""))
        port = parts.port or {"https": 443, "http": 80}.get(parts.scheme.lower(), 0)
    except ValueError:
        return None
    host = host_of(url)
    return (parts.scheme.lower(), host, port) if host and port else None


class ApiKey:
    """A login read from the environment variable `env_name`. Its repr and str name the
    variable; only `bearer` and `secret_values` give the value."""
    __slots__ = ("env_name", "_value")

    def __init__(self, env_name: str, value: str):
        self.env_name, self._value = env_name, value

    def __repr__(self) -> str:
        return f"<key from ${self.env_name}>"

    def __reduce__(self):
        raise TypeError("a model key is not serialised")

    @property
    def bearer(self) -> str:
        return f"Bearer {self._value}"

    @property
    def secret_values(self) -> tuple[str, ...]:
        return (self._value,)


def key_transport_refusal(base_url: str) -> str:
    """Why no key may be sent to `base_url`, or "": it goes over https, and over plain
    http only to this machine."""
    origin = origin_of(base_url)
    if origin is not None and (origin[0] == "https"
                               or (origin[0] == "http" and serves_locally(base_url))):
        return ""
    return (f"a key is not sent to {host_of(base_url) or 'a base_url without a host'}: use an "
            "https:// base_url (plain http only to this machine)")


def read_key(env_name, base_url: str) -> ApiKey | None:
    """The key `ollama.api_key_env` names, or None when it names none. Every error leaves
    the value out, also of a setting that holds the key itself instead of a name."""
    if env_name is None:
        return None
    if not isinstance(env_name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,99}", env_name):
        raise ValueError("invalid ollama config: ollama.api_key_env takes the NAME of an "
                         "environment variable, never the key itself")
    refused = key_transport_refusal(base_url)
    if refused:
        raise ValueError(f"invalid ollama config: ollama.api_key_env is set, but {refused}")
    value = os.environ.get(env_name, "").strip()
    if not value:
        raise ValueError(f"ollama.api_key_env names ${env_name}, which is not set: set it in the "
                         "environment that starts the harness")
    if not re.fullmatch(r"[!-~]+", value):
        raise ValueError(f"the key in ${env_name} holds a space or a character a header cannot carry")
    add_key_variable(env_name)      # no process the harness starts inherits it
    return ApiKey(env_name, value)


@dataclass(frozen=True)
class ModelAccess:
    """The access rule for the one model server at `base_url` (without a login: shown_url)."""
    base_url: str
    forwards_remote: bool = False
    own_hosts: frozenset[str] = frozenset()
    key: ApiKey | None = None
    private_routing: bool = True
    # `ollama.mask_unlabelled_secrets`, for a prompt that leaves this machine (cloud_redaction).
    mask_unlabelled: bool = True
    # The header for a `user:password@` written in the configured address.
    basic: str = field(default="", repr=False)

    @property
    def destination(self) -> str:
        if self.forwards_remote:
            return OFF_MACHINE
        if serves_locally(self.base_url):
            return THIS_MACHINE
        return OWN_HOST if host_of(self.base_url) in self.own_hosts else OFF_MACHINE

    @property
    def off_machine(self) -> bool:
        return self.destination == OFF_MACHINE

    def refusal(self, allow_cloud: bool) -> str:
        """Why nothing may be sent to this server, or ""."""
        if allow_cloud or not self.off_machine:
            return ""
        host = host_of(self.base_url) or "(no host)"
        if self.forwards_remote:
            return (f"model server {host} refused: ollama.forwards_remote says it passes prompts "
                    "on to another machine, so exchange content would leave this one. Set "
                    "ollama.allow_cloud_models: true in harness/config.local.yaml to accept "
                    "that egress.")
        return (f"model server {host} refused: it is not on this machine, so exchange content "
                "would leave it. If it is your own server, list its host under ollama.own_hosts; "
                "otherwise set ollama.allow_cloud_models: true to accept that egress (both in "
                "harness/config.local.yaml).")


    def headers_for(self, url: str) -> dict[str, str]:
        """The login header for a request to `url`: {} unless a login is set and `url` is on
        this server's own origin."""
        if origin_of(url) != origin_of(self.base_url):
            return {}
        if self.key is None:
            return {"Authorization": self.basic} if self.basic else {}
        if key_transport_refusal(url):
            return {}
        return {"Authorization": self.key.bearer}

    @property
    def secret_values(self) -> tuple[str, ...]:
        basic = (self.basic, self.basic.removeprefix("Basic ")) if self.basic else ()
        return (self.key.secret_values if self.key is not None else ()) + basic

    def routing_fields(self) -> dict[str, Any]:
        """The request fields that keep openrouter.ai to providers which neither train on
        prompts nor retain them; {} for any other server or with private_routing off."""
        if not (self.private_routing and is_openrouter(self.base_url)):
            return {}
        return {"provider": {"data_collection": "deny", "zdr": True}}


def openai_root(base_url: str) -> str:
    """`base_url` without a trailing /v1, which the client's own paths start with."""
    return base_url[:-3] if base_url.endswith("/v1") else base_url


def _flag(values: dict[str, Any], name: str, default: bool) -> bool:
    value = values.pop(name, default)
    if type(value) is not bool:
        raise ValueError(f"invalid ollama config: ollama.{name} must be an unquoted "
                         f"true or false, got {value!r}")
    return value


def access_for(base_url: str, settings: dict[str, Any] | None = None) -> ModelAccess:
    """The rule for `base_url` from the `ollama` access keys (access_settings), validated."""
    values = dict(settings or {})
    forwards = _flag(values, "forwards_remote", False)
    private = _flag(values, "private_routing", True)
    mask_unlabelled = _flag(values, "mask_unlabelled_secrets", True)
    env_name = values.pop("api_key_env", None)
    own = parse_own_hosts(values.pop("own_hosts", None))
    if values:
        raise ValueError(f"unknown model access setting(s) {sorted(values)}")
    basic = basic_login(base_url)
    if basic and env_name is not None:
        raise ValueError("invalid ollama config: ollama.base_url holds a login (user:password@) and "
                         "ollama.api_key_env names a key; a request carries one, so remove the other")
    return ModelAccess(base_url=shown_url(base_url), forwards_remote=forwards, own_hosts=own,
                       key=read_key(env_name, base_url), private_routing=private,
                       mask_unlabelled=mask_unlabelled, basic=basic)


def access_settings(ollama) -> dict[str, Any]:
    """The access keys of the typed `ollama` section, as access_for takes them."""
    return {"forwards_remote": ollama.forwards_remote, "own_hosts": list(ollama.own_hosts),
            "api_key_env": ollama.api_key_env, "private_routing": ollama.private_routing,
            "mask_unlabelled_secrets": ollama.mask_unlabelled_secrets}
