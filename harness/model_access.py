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
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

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
            return (f"model endpoint {base_url} refused: {where} is {why}, not a model "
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


@dataclass(frozen=True)
class ModelAccess:
    """The access rule for the one model server at `base_url`."""
    base_url: str
    forwards_remote: bool = False
    own_hosts: frozenset[str] = frozenset()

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


def access_for(base_url: str, settings: dict[str, Any] | None = None) -> ModelAccess:
    """The rule for `base_url` from the `ollama` access keys (access_settings), validated."""
    values = dict(settings or {})
    forwards = values.pop("forwards_remote", False)
    if type(forwards) is not bool:
        raise ValueError("invalid ollama config: ollama.forwards_remote must be an unquoted "
                         f"true or false, got {forwards!r}")
    own = parse_own_hosts(values.pop("own_hosts", None))
    if values:
        raise ValueError(f"unknown model access setting(s) {sorted(values)}")
    return ModelAccess(base_url=str(base_url or ""), forwards_remote=forwards, own_hosts=own)


def access_settings(ollama) -> dict[str, Any]:
    """The access keys of the typed `ollama` section, as access_for takes them."""
    return {"forwards_remote": ollama.forwards_remote, "own_hosts": list(ollama.own_hosts)}
