"""Alerts to the operator's Slack, Discord or mail (`alerts`, off by default): a run
finished, a run stopped, a new proven issue.

    alerts = Alerts.of(settings)          # one a server; without `alerts.enabled` it does nothing
    alerts.run_started(job_id, base_url)
    alerts.run_ended(job_id, "done")
    alerts.status()                       # what the web page shows

What a message holds is made here from counts, a class of our own list, a severity, issue
numbers and the address of the local page. No evidence, request, secret or text of the target
is ever put into one, and the target's host only with `alerts.name_host`. Only what the issue
export calls proven is told (report_formats.items); an issue is new when none of its proofs
is older than the run.

The callers only put a note into a bounded queue. One thread of this module's own reads the
store, sends, waits and tries again, so a slow or failing service never stops or delays a
run. The number of messages an hour is limited; what is held back is counted and shown, and
the next message says so. How they leave: alert_channels.

`python -m harness.alerts` sends one test message over the channels that are set up.
"""
from __future__ import annotations

import functools
import logging
import queue
import re
import sys
import threading
import time
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from harness import alert_channels as ch
from harness.report_formats import items as it

log = logging.getLogger("harness.alerts")

ATTEMPTS, WAITS, LONGEST_WAIT = 3, (2.0, 10.0), 60.0
LOOK_EVERY = 30.0           # seconds between two looks for new proven issues while a run goes
_MOST_LISTED = 10
_FINISHED = {"done": "finished"}
_STOPPED = {"incomplete": "ended before its review was complete", "error": "stopped with an error",
            "cancelled": "was cancelled", "interrupted": "was interrupted", "paused": "is paused",
            "refused": "was refused", "cancel_failed": "was cancelled, but may still be sending"}


@dataclass
class _Run:
    job_id: str
    base_url: str
    started_at: float
    told: set[str] = field(default_factory=set)
    seen_proof: float = 0.0


@dataclass
class _Count:
    sent: int = 0
    failed: int = 0
    last_error: str = ""
    last_sent_at: float | None = None


def _channels(cfg: Any) -> tuple[list[Any], list[str]]:
    """(the channels that can be used, why the others cannot). A channel nobody set up is neither."""
    ready: list[Any] = []
    problems: list[str] = []

    def add(make: Callable[[], Any]) -> None:
        try:
            ready.append(make())
        except ch.SetupError as exc:
            problems.append(str(exc))
    for name, hook in ((ch.SLACK, cfg.slack), (ch.DISCORD, cfg.discord)):
        if hook.webhook_env or hook.webhook_file:
            add(functools.partial(_webhook, name, hook))
    mail = cfg.email
    if mail.server:
        add(lambda: ch.Mail(mail.server, mail.port, _starttls(mail.tls), mail.sender, tuple(mail.to), mail.user,
                            ch.read_secret("alerts.email", mail.secret_env, mail.secret_file)
                            if mail.user else ""))
    if not ready and not problems:
        problems.append("alerts: switched on, but no channel is set up; nothing is sent")
    return ready, problems


def _webhook(name: str, hook: Any) -> ch.Webhook:
    return ch.Webhook.parse(name, ch.read_secret(f"alerts.{name}", hook.webhook_env, hook.webhook_file))


def _starttls(word: str) -> bool:
    if word not in ("starttls", "tls"):
        raise ch.SetupError('alerts.email.tls is "starttls" or "tls"; mail without TLS is not sent')
    return word == "starttls"


def _class_words(cls: str) -> str:
    """A class of our own list in plain words; free text is not repeated."""
    from harness import categories
    return cls.replace("_", " ") if categories.is_known_class(cls) else "other"


def _count_line(items: list[it.Item]) -> str:
    by = Counter(i.severity for i in items)
    split = ", ".join(f"{by[s]} {s}" for s in reversed(it.SEVERITIES) if by[s])
    return f"Open proven issues on the target: {len(items)}" + (f" ({split})" if split else "") + "."


class Alerts:
    """The alerts of one server. Every public method returns at once and never raises."""

    def __init__(self, cfg: Any, *, port: int, config: Any = None, channels: list[Any] | None = None,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.time) -> None:
        self.enabled = bool(cfg.enabled)
        self._cfg, self._port, self._config, self._sleep, self._clock = cfg, port, config, sleep, clock
        self._channels: list[Any] = []
        self.problems: list[str] = []
        if self.enabled:
            self._channels, self.problems = (channels, []) if channels is not None else _channels(cfg)
            if cfg.on_new_issue not in ("", *it.SEVERITIES):
                self.problems.append(f"alerts.on_new_issue is one of {', '.join(it.SEVERITIES)}, or empty")
            for problem in self.problems:
                log.warning("%s", problem)
        self._counts = {c.name: _Count() for c in self._channels}
        self._queue: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=200)
        self._sent_at: deque[float] = deque()
        self._held = self._held_total = self._lost = 0
        self._runs: dict[str, _Run] = {}
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @classmethod
    def of(cls, settings: Any, config: Any = None) -> "Alerts":
        return cls(settings.alerts, port=settings.server.port, config=config)

    # --- what the server calls ---------------------------------------------------------

    def run_started(self, job_id: str, base_url: str) -> None:
        self._note("started", _Run(job_id, base_url, self._clock()))

    def run_ended(self, job_id: str, status: str, base_url: str = "") -> None:
        self._note("ended", (job_id, status, base_url))

    def status(self) -> dict[str, Any]:
        """What the web page shows: no address, no secret."""
        return {"enabled": self.enabled, "problems": list(self.problems), "waiting": self._queue.qsize(),
                "held_back": self._held_total, "lost": self._lost, "max_per_hour": self._cfg.max_per_hour,
                "channels": [{"name": name, "sent": c.sent, "failed": c.failed, "last_error": c.last_error,
                              "last_sent_at": c.last_sent_at} for name, c in self._counts.items()]}

    def wait(self, seconds: float = 10.0) -> bool:
        """Whether everything noted so far was handled within `seconds` (tests, the command line)."""
        end = time.monotonic() + seconds
        while self._queue.unfinished_tasks and time.monotonic() < end:
            time.sleep(0.01)
        return not self._queue.unfinished_tasks

    def _note(self, kind: str, what: Any) -> None:
        if not self._channels:
            return
        try:
            self._queue.put_nowait((kind, what))
        except queue.Full:
            self._lost += 1
            return
        with self._lock:
            if self._thread is None:
                self._thread = threading.Thread(target=self._work, name="harness-alerts", daemon=True)
                self._thread.start()

    # --- the thread --------------------------------------------------------------------

    def _work(self) -> None:
        while True:
            try:
                kind, what = self._queue.get(timeout=LOOK_EVERY if self._runs else None)
            except queue.Empty:
                for run in list(self._runs.values()):
                    self._guarded(self._look, run)
                continue
            try:
                self._guarded(self._handle, kind, what)
            finally:
                self._queue.task_done()

    def _guarded(self, step: Callable[..., None], *args: Any) -> None:
        try:
            step(*args)
        except Exception as exc:  # boundary: an alert that cannot be made is lost, never the thread
            self._lost += 1
            log.warning("an alert could not be made (%s)", type(exc).__name__)

    def _handle(self, kind: str, what: Any) -> None:
        if kind == "started":
            self._runs[what.job_id] = what
        elif kind == "ended":
            self._ended(*what)
        else:
            self._tell(*what)

    def _ended(self, job_id: str, status: str, base_url: str) -> None:
        run = self._runs.pop(job_id, None) or _Run(job_id, base_url, self._clock())
        wanted = self._cfg.on_run_finished if status in _FINISHED else self._cfg.on_run_stopped
        if not wanted:
            self._look(run)
            return
        how = _FINISHED.get(status) or _STOPPED.get(status, "ended")
        try:
            proven = self._proven(run)
            lines = [_count_line(proven), *self._new_lines(run, proven)]
        except Exception as exc:  # boundary: the end of the run is told even when its issues cannot be read
            log.warning("the issues for an alert could not be read (%s)", type(exc).__name__)
            lines = ["The issues could not be read; see the local page."]
        self._tell(f"Run {it.safe_id(job_id)} {how}", lines, run.base_url)

    def _look(self, run: _Run) -> None:
        """Tell of the new proven issues of a run that still goes."""
        from harness import store
        if not self._cfg.on_new_issue:
            return
        newest = store.newest_confirming_proof_at()
        if newest == run.seen_proof or newest < run.started_at:     # equal to the start: a clock with coarse steps
            return
        lines = self._new_lines(run, self._proven(run))
        run.seen_proof = newest
        if lines:
            self._tell(f"Run {it.safe_id(run.job_id)}: new proven issue", lines, run.base_url)

    def _proven(self, run: _Run) -> list[it.Item]:
        from harness import report_generator
        exports = report_generator.export_issues_for_host(run.base_url, config=self._config)
        return [i for i in map(it.item_of, exports) if i.state == it.PROVEN]

    def _new_lines(self, run: _Run, proven: list[it.Item]) -> list[str]:
        """The new issues from the chosen severity that were not told yet, a line each."""
        floor = self._cfg.on_new_issue
        if floor not in it.SEVERITIES:
            return []
        new = [i for i in proven if i.issue_id not in run.told and it.SEVERITIES.index(i.severity)
               >= it.SEVERITIES.index(floor) and _first_proof_at(i) >= run.started_at]
        run.told.update(i.issue_id for i in new)
        if not new:
            return []
        more = [f"and {len(new) - _MOST_LISTED} more"] if len(new) > _MOST_LISTED else []
        return [f"New proven issues ({floor} or higher): {len(new)}",
                *(f"- {i.severity}: {_class_words(i.export.get('vulnerability_class') or '')}, issue {i.issue_id}"
                  for i in new[:_MOST_LISTED]), *more]

    # --- sending -----------------------------------------------------------------------

    def _tell(self, subject: str, lines: list[str], base_url: str = "") -> None:
        now = self._clock()
        while self._sent_at and now - self._sent_at[0] >= 3600:
            self._sent_at.popleft()
        if len(self._sent_at) >= self._cfg.max_per_hour:
            self._held += 1
            self._held_total += 1
            return
        self._sent_at.append(now)
        lines = list(lines)
        if self._cfg.name_host and base_url:
            from harness import store
            lines.insert(0, "Host: " + re.sub(r"[^A-Za-z0-9.:\[\]-]", "_", store.host_of(base_url).rpartition("@")[2])[:200])
        if self._held:
            lines.append(f"{self._held} earlier alert(s) were held back by the hourly limit.")
            self._held = 0
        lines.append(f"Details, on the harness's own machine: http://127.0.0.1:{self._port}/ui")
        for channel in self._channels:
            self._send(channel, subject, "\n".join(lines))

    def _send(self, channel: Any, subject: str, text: str) -> None:
        count = self._counts[channel.name]
        for attempt in range(1, ATTEMPTS + 1):
            try:
                channel.send(subject, text)
            except ch.NotSent as exc:
                count.last_error, again = str(exc), exc.again
                wait = min(max(exc.after, WAITS[min(attempt, len(WAITS)) - 1]), LONGEST_WAIT)
            except Exception as exc:  # boundary: shown in the interface; its text could hold an address
                count.last_error, again, wait = f"failed ({type(exc).__name__})", False, 0.0
            else:
                count.sent, count.last_sent_at = count.sent + 1, self._clock()
                return
            if not again or attempt == ATTEMPTS:
                break
            self._sleep(wait)
        count.failed += 1
        log.warning("alert over %s not sent: %s", channel.name, count.last_error)


def _first_proof_at(item: it.Item) -> float:
    """When the issue was first proven, by its oldest confirming proof; 0.0 when none is dated."""
    from harness import store
    cases = {r.get("case_id") for r in item.export.get("proof_references") or ()
             if r.get("case_id") and r.get("verdict") == "confirmed"}
    return min((float(p.get("created_at") or 0) for case in cases for p in store.proofs_for_case(case)
                if p.get("verdict") == "confirmed"), default=0.0)


def main() -> int:
    """Send one test message over each channel that is set up. Exit 1 when one is not sent."""
    from harness import config_model
    settings = config_model.settings_from(config_model.load_config())
    alerts = Alerts.of(settings)
    if not alerts.enabled:
        print("alerts.enabled is off: nothing was sent.")
        return 1
    alerts._note("test", ("Test message", ["The alerts of the harness work."]))
    done = alerts.wait(120.0)
    status = alerts.status()
    for problem in status["problems"]:
        print(problem)
    for channel in status["channels"]:
        print(f"{channel['name']}: " + ("sent" if channel["sent"] else f"not sent: {channel['last_error'] or 'no answer yet'}"))
    return 0 if done and not status["problems"] and all(c["sent"] for c in status["channels"]) else 1


if __name__ == "__main__":
    sys.exit(main())
