"""The check of a code change, for a pipeline: test the routes a change touches, on a run the owner saved.

    HARNESS_ACCOUNT_TOKEN=... python -m harness.change_check --source . --since origin/main --profile shop-ci

It reads the source (harness.source_map) and the lines changed since a commit, picks the routes
that go through them, starts the saved run for those routes, waits, and ends with a code:

    0  every one of these routes was tested and nothing was proven at or over the threshold
    1  something was proven at or over the threshold (--fail-on, default low)
    2  it could not test: no route found, no profile, no answer, a run that did not finish, or
       a route on which no check reached a conclusion. "Nothing was tested" is always 2.

The target must already run the changed code; which target that is, the saved run says and the
change cannot. It writes no comment, pushes nothing and opens no pull request. File names,
branch names and text of the change go into no command, setting or prompt: a changed route is
used only when it is plain route text (run_focus.clean), and what is printed is plain text too.
"""
from __future__ import annotations

import argparse
import re
import sys
import time
from collections.abc import Callable
from typing import Any

from harness import run_focus
from harness.harness_client import HarnessClient, HarnessError, token_of

NOTHING_PROVEN, PROVEN, NOT_TESTED = 0, 1, 2
SEVERITIES = ("info", "low", "medium", "high", "critical")
_NOT_PLAIN = re.compile(r"[^A-Za-z0-9 _.,/{}()~-]")


class CannotTest(Exception):
    """Why there is no verdict; ends with code 2."""


def plain(text: object, most: int = 200) -> str:
    """A name for the pipeline's log: no control character, and none that a log reads as a command."""
    return _NOT_PLAIN.sub("?", str(text))[:most]


def affected(folder: str, since: str) -> list[str]:
    """The routes the change goes through. A route whose text is not plain cannot be tested by name."""
    from harness.config_model import ConfigError, load_config
    from harness.source_fix import change
    from harness.source_map.build import build
    from harness.source_map.folder import Limits
    try:
        settings = load_config().typed.source
        limits = Limits(**{name: getattr(settings, name) for name in Limits.__dataclass_fields__})
        found = build(folder, limits)
        made = change.since(folder, since, limits)
        routes = change.touched(found, made).rows(found, made)["routes"]
    except (ValueError, ConfigError) as e:
        raise CannotTest(f"the source was not read: {plain(e)}") from None
    except OSError as e:
        raise CannotTest(f"the source was not read: {type(e).__name__}") from None
    if found.ended:
        raise CannotTest("the source is larger than the limits of `source`, so routes may be missing")
    if not routes:
        raise CannotTest("the change goes through no route the source map knows")
    try:
        return run_focus.clean(routes)
    except run_focus.FocusRefused as e:
        raise CannotTest(f"the affected routes cannot be used: {e}") from None


def wait_for(client: HarnessClient, run_id: str, seconds: float, *, pause: float = 5.0,
             clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep) -> dict:
    """The finished run; a run that takes longer is stopped."""
    end, silent = clock() + seconds, 0
    while clock() < end:
        try:
            run = client.ask("GET", "automation", "runs", run_id)
            silent = 0
            if run["finished"]:
                return run
        except HarnessError as e:
            silent += e.status != 429       # too many calls this minute: only later
            if e.status in (401, 403, 404) or silent >= 5:
                raise CannotTest(str(e)) from None
        sleep(pause)
    try:
        client.ask("POST", "automation", "runs", run_id, "stop")
    except HarnessError as e:
        raise CannotTest(f"the run did not finish in time and could not be stopped: {plain(e)}") from None
    raise CannotTest("the run did not finish in time and was stopped")


def judge(run: dict, routes: list[str], fail_on: str) -> tuple[int, list[str]]:
    """The code and what to print for a finished run."""
    least = SEVERITIES.index(fail_on)

    def rank(severity: object) -> int:      # a severity nobody knows counts as the highest
        return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES)
    proven = [p for p in run.get("proven") or [] if rank(p.get("severity")) >= least]
    if proven:
        return PROVEN, [f"proven: {plain(p.get('severity'))} {plain(p.get('class'))} at {plain(p.get('where'))}" for p in proven]
    if run.get("status") != "done":
        return NOT_TESTED, [f"could not test: the run ended as {plain(run.get('status'))}"]
    rows = {row.get("route"): row for row in run.get("routes") or [] if isinstance(row, dict)}
    concluded = {route: row.get("checks_concluded") or 0 for route, row in rows.items()}
    untested = [route for route in routes if not concluded.get(route)]
    if untested:
        return NOT_TESTED, [f"could not test: no check reached a conclusion on {plain(route)}" for route in untested]
    lines = [f"tested: {plain(route)}, {concluded[route]} of {rows[route].get('checks_sent') or concluded[route]} checks "
             "reached a conclusion, nothing proven" for route in routes]
    if run.get("unproven"):
        lines.append(f"not proven: {plain(run['unproven'])} leads for a person to look at")
    review = run.get("model_review")
    if not isinstance(review, dict) or review.get("status") != "complete":
        said = plain(review.get("status")) if isinstance(review, dict) else "not recorded"
        lines.append(f"the model's review of this run: {said}, so what only it would see may be missing")
    return NOTHING_PROVEN, lines


def check(client: HarnessClient, routes: list[str], profile: str, fail_on: str, seconds: float, say: Callable[[str], Any],
          **waiting: Any) -> int:
    for route in routes:
        say(f"affected: {plain(route)}")
    try:
        run_id = client.ask("POST", "automation", "profiles", profile, "start", body={"routes": routes})["job_id"]
    except HarnessError as e:
        raise CannotTest(f"the run did not start: {plain(e)}") from None
    say(f"run: {plain(run_id)}")
    code, lines = judge(wait_for(client, run_id, seconds, **waiting), routes, fail_on)
    for line in lines:
        say(line)
    return code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.change_check",
                                     description="Test the routes a code change touches. 0 nothing proven, 1 proven, 2 could not test.")
    parser.add_argument("--source", required=True, metavar="FOLDER", help="the changed source, a git repository")
    parser.add_argument("--since", required=True, metavar="COMMIT", help="the commit the change is measured from")
    parser.add_argument("--profile", required=True, help="the saved run (python -m harness.team_profiles)")
    parser.add_argument("--server", default="http://127.0.0.1:8787", help="where the harness runs")
    parser.add_argument("--token-file", default="", help="a private file with the account's token (else HARNESS_ACCOUNT_TOKEN)")
    parser.add_argument("--fail-on", default="low", choices=SEVERITIES, help="the least severity that ends with 1")
    parser.add_argument("--max-minutes", type=float, default=60, help="how long to wait; then the run is stopped")
    args = parser.parse_args(argv)
    try:
        client = HarnessClient(args.server, token_of(args.token_file))
        if client.account()["role"] != "tester":
            raise CannotTest("the account is a reader; starting a run takes a tester")
        return check(client, affected(args.source, args.since), args.profile, args.fail_on, args.max_minutes * 60, print)
    except (CannotTest, HarnessError) as e:
        print(f"could not test: {plain(e, 400)}")
    except Exception as e:  # boundary: a pipeline must never read a crash as a clean or a proven result
        print(f"could not test: {type(e).__name__}")
    return NOT_TESTED


if __name__ == "__main__":
    sys.exit(main())
