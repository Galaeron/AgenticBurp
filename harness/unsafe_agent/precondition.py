"""The unsafe agent's start condition and its pinned target.

The agent loop starts only when all of these hold, checked before any model call
or send:

  - unsafe mode is on and its acknowledgement is valid now
    (`unsafe_mode.run_start_refusal`);
  - the run's target is the acknowledged one: its host equals the host of
    `engagement_terms.target`;
  - the target is an absolute http(s) URL with a host;
  - the engagement's limits let the harness send to it: not captured-only operation or the
    passive-only profile, not an excluded host, not `max_phase: recon`, and (when the run
    starts or resumes) not outside the daily hours;
  - the model is a local one, or a cloud model while `ollama.allow_cloud_models`
    is true (the same switch safe mode honours; its prompts are then redacted
    on the send path, see cloud_redaction).

The harness then fixes the destination as a `PinnedTarget` (scheme, host,
port). The model only chooses a path, a query and the request's content;
every URL the agent sends to is built from the pinned target.
"""
from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from harness import unsafe_mode
from harness.engagement_terms import EngagementTerms, TermsError


class UnsafeAgentRefused(RuntimeError):
    """The unsafe agent may not start; the message says why."""


def host_of(value: str) -> str:
    """A URL's or bare host's host name, lowercased, without port ("" if none)."""
    text = (value or "").strip()
    if "//" not in text:
        text = "//" + text
    try:
        return (urlsplit(text).hostname or "").lower()
    except ValueError:
        return ""


@dataclass(frozen=True)
class PinnedTarget:
    """The one destination of an unsafe agent run, fixed by the harness."""
    scheme: str
    host: str
    port: int | None = None

    @classmethod
    def from_url(cls, url: str) -> "PinnedTarget":
        parts = urlsplit(url or "")
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise UnsafeAgentRefused(f"refused: target {url!r} is not an absolute http(s) URL")
        return cls(scheme=parts.scheme, host=parts.hostname.lower(), port=parts.port)

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}" if self.port else host

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.netloc}"

    def url(self, path: str, query: str = "") -> str:
        """The pinned URL for `path` and `query`. The path must be a plain
        absolute path: no scheme, no authority, no backslash, no fragment."""
        if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
            raise ValueError("path must start with a single '/'")
        if any(c in path for c in ("\\", "#", "\r", "\n", "\t", " ")) or "://" in path:
            raise ValueError("path may not carry a scheme, backslash, fragment or whitespace")
        if "?" in path:
            raise ValueError("pass the query separately, not inside the path")
        built = urlunsplit((self.scheme, self.netloc, path, query or "", ""))
        if not self.owns(built):
            raise ValueError("the built URL does not stay on the pinned host")
        return built

    def owns(self, url: str) -> bool:
        """Whether `url` is on this target: same scheme, host and port."""
        try:
            parts = urlsplit(url or "")
            port = parts.port
        except ValueError:
            return False
        return (parts.scheme == self.scheme and (parts.hostname or "").lower() == self.host
                and port == self.port)


def model_refusal(model_name: str, allow_cloud: bool = False) -> str:
    """Why `model_name` may not drive the unsafe agent, or "". A cloud model may
    only when `allow_cloud` (`ollama.allow_cloud_models`) is true; the refusal
    uses model_egress's wording."""
    from harness.ollama_client import cloud_refusal_reason, is_cloud_model
    if not (model_name or "").strip():
        return "refused: no model named for the unsafe agent"
    if is_cloud_model(model_name) and not allow_cloud:
        return f"refused: {cloud_refusal_reason([model_name])}"
    return ""


def cloud_allowed(settings: Any) -> bool:
    """`ollama.allow_cloud_models` of a LoadedConfig, typed settings or config dict."""
    from harness import model_egress
    return model_egress.allow_cloud_models(settings)


def start_refusal(settings: Any, target_url: str, *,
                  now: _dt.datetime | None = None) -> str:
    """Why the unsafe agent may not start against `target_url`, or "" when it may.
    `settings` is a LoadedConfig, typed settings, or a merged config dict."""
    if isinstance(settings, dict):
        from harness import config_model
        settings = config_model.build_config(settings)
    reason = unsafe_mode.run_start_refusal(settings, now)
    if reason:
        return reason
    try:
        terms = EngagementTerms.from_config(settings)
    except TermsError as e:
        return f"refused: engagement_terms are not valid: {e}"
    acknowledged = host_of(terms.target)
    try:
        target = PinnedTarget.from_url(target_url)
    except UnsafeAgentRefused as e:
        return str(e)
    if not acknowledged or target.host != acknowledged:
        return (f"refused: target host {target.host!r} is not the acknowledged target "
                f"{terms.target!r} (engagement_terms.target)")
    return _limit_refusal(settings, target)


def _limit_refusal(settings: Any, target: PinnedTarget) -> str:
    """Why the engagement's limits let nothing be sent to `target` at any time, or ""."""
    from harness import config_model
    from harness.target_request_policy import TargetRequestPolicy
    try:
        policy = TargetRequestPolicy.from_config(settings)
    except ValueError as e:
        return f"refused: the target policy cannot be read: {e}"
    if policy.captured_only:
        named = ("transport.captured_only is true"
                 if config_model.section_of(settings, "transport").captured_only
                 else "operating_profile is passive-only")
        return f"refused: {named}: no request may be sent to the target"
    reason = policy.terms.target_denial(target.origin) if policy.terms is not None else ""
    return f"refused: {reason}" if reason else ""


def _hours_refusal(settings: Any, now: _dt.datetime | None) -> str:
    """Why no run may start at `now`: outside the window or the daily hours. Not part of
    `start_refusal`, which the server asks again whenever a live run is looked at."""
    reason = EngagementTerms.from_config(settings).window_denial(now)
    return f"refused: {reason}" if reason else ""


def admit(settings: Any, target_url: str, model_name: str, *,
          now: _dt.datetime | None = None) -> PinnedTarget:
    """The pinned target, or UnsafeAgentRefused naming why the agent may not start."""
    reason = start_refusal(settings, target_url, now=now) or _hours_refusal(
        settings, now) or model_refusal(model_name, cloud_allowed(settings))
    if reason:
        raise UnsafeAgentRefused(reason)
    return PinnedTarget.from_url(target_url)
