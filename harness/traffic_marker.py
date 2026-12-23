"""traffic_marker.py -- the header that marks every request the harness sends to a target.

The `traffic_marker` settings (config_model; on by default) name one header and a
value template whose `{run_id}` is the run's id, so a target's logs can tell the
harness's traffic apart, run by run. Every send path adds it:

- TargetTransport (run_context) and the raw/h2 wire sends (wire_raw), as the last
  header step, replacing any copy a replayed capture carried;
- the sandboxed tools, on their own argv (ffuf `-H`, sqlmap `-H`);
- the egress proxy, to a plaintext request that lacks it (an HTTPS tunnel it cannot
  read is covered by the tool's argv);
- the Burp plane, which receives the marker with each plan dispatch;
- a send made without a run (GatedAsyncClient with no RunContext, ffuf or sqlmap
  launched for no run), with outside_run()'s marker: run id `harness-<pid>`.

A run refuses to start when the marker is on but unusable (`problems`), and the
start check (traffic_marker_check) proves each send path above carries it over a
fake transport. Turning the marker off is allowed and logged there. The
send paths that deliberately do not carry it are listed, with the reason, in
EXCEPTIONS.
"""
from __future__ import annotations

import contextlib
import contextvars
import logging
import re
from dataclasses import dataclass
from typing import Any, Iterator

log = logging.getLogger("harness.traffic_marker")

RUN_ID_PLACEHOLDER = "{run_id}"
# A header name is an RFC 9110 token.
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
# A value: visible ASCII and inner spaces/tabs only (no CR/LF, no control bytes).
_VALUE = re.compile(r"[\x21-\x7e](?:[\x20-\x7e\t]*[\x21-\x7e])?")
_MAX_VALUE = 256
# Names the transport or the request itself owns; a marker under one of them would
# be dropped, or would change what is sent.
_RESERVED = frozenset({"host", "connection", "keep-alive", "te", "trailer", "trailers",
                       "upgrade", "content-length", "transfer-encoding", "content-type",
                       "content-encoding", "expect", "cookie", "authorization"})
PROBE_RUN_ID = "marker-self-check"

# Send paths that do not carry the marker, each with the reason it would change what
# the path tests. harness/test_traffic_marker pins this table exactly.
EXCEPTIONS: dict[str, str] = {
    "browser_driver": (
        "Playwright legs (browser XSS, DOM XSS, cross-site submission) observe the browser's "
        "own requests: a custom header on every page request turns a simple cross-origin "
        "request into a CORS-preflighted one, which changes what the leg observes."),
}


class TrafficMarkerRefused(ValueError):
    """The marker is on but unusable, or a send path failed to carry it: the run
    does not start."""


@dataclass(frozen=True)
class Marker:
    """The marker one run sends: `header: value`, or nothing when disabled."""
    enabled: bool
    header: str
    value: str
    template: str = RUN_ID_PLACEHOLDER

    def pair(self) -> tuple[str, str] | None:
        return (self.header, self.value) if self.enabled else None

    def apply(self, headers: dict) -> dict:
        """`headers` with the marker set (any copy under another spelling replaced)."""
        if not self.enabled:
            return headers
        name = self.header.lower()
        out = {k: v for k, v in headers.items() if str(k or "").strip().lower() != name}
        out[self.header] = self.value
        return out

    def apply_pairs(self, headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
        """The ordered-pairs form of apply()."""
        if not self.enabled:
            return headers
        name = self.header.lower()
        return [(k, v) for k, v in headers if str(k or "").strip().lower() != name] + [
            (self.header, self.value)]

    def argv(self, flag: str = "-H") -> list[str]:
        """The tool option that sends the marker (`-H "Name: value"`); [] when off."""
        return [flag, f"{self.header}: {self.value}"] if self.enabled else []

    def describe(self) -> dict:
        """What a run manifest and report record about the marker in use."""
        return {"enabled": self.enabled, "header": self.header if self.enabled else None,
                "value": self.value if self.enabled else None, "value_template": self.template}


def settings(config: Any):
    from harness import config_model
    return config_model.section_of(config, "traffic_marker")


def problems(config: Any) -> list[str]:
    """Why the configured marker cannot be used (empty when it can, or when it is off)."""
    s = settings(config)
    if not s.enabled:
        return []
    out = []
    name = s.header.strip()
    if not _TOKEN.fullmatch(name):
        out.append(f"traffic_marker.header {s.header!r} is not an HTTP header name (a token)")
    elif name.lower() in _RESERVED or name.lower().startswith("proxy-"):
        out.append(f"traffic_marker.header {s.header!r} is a header the request itself owns")
    else:
        from harness import security
        if security.is_credential_header(name):
            out.append(f"traffic_marker.header {s.header!r} is a credential header")
    value = s.value.replace(RUN_ID_PLACEHOLDER, PROBE_RUN_ID).strip()
    if not value:
        out.append("traffic_marker.value is empty")
    elif len(value) > _MAX_VALUE or not _VALUE.fullmatch(value):
        out.append("traffic_marker.value must be at most 256 visible ASCII characters "
                   "(no line breaks or control characters)")
    return out


def build(config: Any, run_id: str) -> Marker:
    """The marker of run `run_id` under `config`; raises TrafficMarkerRefused when
    it is on but unusable."""
    s = settings(config)
    found = problems(config)
    if found:
        raise TrafficMarkerRefused("; ".join(found))
    if not s.enabled:
        return Marker(False, "", "", s.value)
    value = s.value.replace(RUN_ID_PLACEHOLDER, str(run_id or "")).strip()
    if not _VALUE.fullmatch(value) or len(value) > _MAX_VALUE:
        raise TrafficMarkerRefused(f"traffic_marker.value is not a header value for run {run_id!r}")
    return Marker(True, s.header.strip(), value, s.value)


def of(ctx) -> Marker:
    """The marker of run `ctx` (built from its config once, then kept on it)."""
    marker = getattr(ctx, "_traffic_marker", None)
    if marker is None:
        marker = build(getattr(ctx, "config", None) or {}, getattr(ctx, "run_id", ""))
        try:
            ctx._traffic_marker = marker
        except AttributeError:   # a stand-in run object without the slot
            pass
    return marker


# The marker of the run this context (task, or a thread call_cancellable starts)
# launches tools for; read by tool_runner for the egress proxy.
_BOUND: contextvars.ContextVar[Marker | None] = contextvars.ContextVar(
    "harness_traffic_marker", default=None)


@contextlib.contextmanager
def bound(marker: Marker | None) -> Iterator[None]:
    token = _BOUND.set(marker)
    try:
        yield
    finally:
        _BOUND.reset(token)


def bind(marker: Marker | None) -> contextvars.Token:
    return _BOUND.set(marker)


def current() -> Marker | None:
    return _BOUND.get()


def outside_run() -> Marker:
    """The marker a send made without a run carries (GatedAsyncClient with no
    RunContext, a host tool launched for no run): the marker of the run bound to
    this context, else the configured one (config.yaml) whose run id is this
    context's run tag -- the tag bound with tool_runner_tags.bind_run_tag, else this
    process's own `harness-<pid>`. Raises TrafficMarkerRefused when it is on but
    unusable."""
    marker = current()
    if marker is not None:
        return marker
    from harness import tool_runner_tags
    return build(None, tool_runner_tags.current_run_tag())


def for_tool(run_context) -> Marker:
    """The marker a tool launched for `run_context` sends; without a run, outside_run()."""
    return of(run_context) if run_context is not None else outside_run()


def dispatch_block(config: Any, run_id: str) -> dict | None:
    """The marker the Burp plane adds to a dispatched plan's sends: {header, value},
    or None when it is off."""
    marker = build(config, run_id)
    return {"header": marker.header, "value": marker.value} if marker.enabled else None


def report_line(config: Any) -> str:
    """The report's line naming the marker its runs sent (markdown)."""
    try:
        problems_found = problems(config)
        s = settings(config)
    except Exception as exc:  # boundary: the report renders, naming the unreadable setting
        return f"\n**Traffic marker:** unreadable setting ({type(exc).__name__}).\n"
    if problems_found:
        return "\n**Traffic marker:** unusable, runs refused: " + "; ".join(problems_found) + ".\n"
    if not s.enabled:
        return ("\n**Traffic marker:** off (`traffic_marker.enabled: false`); requests "
                "carried no marker header.\n")
    return (f"\n**Traffic marker:** every request to the target carried `{s.header.strip()}: "
            f"{s.value}` (`{RUN_ID_PLACEHOLDER}` is the run id).\n")


def manifest_block(config: Any, run_id: str) -> dict:
    """The run manifest's `traffic_marker` row: the marker in use, or the refusal."""
    try:
        return build(config, run_id).describe()
    except TrafficMarkerRefused as exc:
        return {"enabled": True, "refused": str(exc)}
