# Error policy (review item 18)

A pentest harness that swallows an error can report "not vulnerable", "nothing found" or
"tested" when nothing was tested. That is failing open. This policy rules it out.

## Rule
1. An error is never a negative result, a covered/tested coverage cell, a passing check or a
   "secure" verdict. It becomes an explicit error, inconclusive or unknown outcome that the run
   records: `status="error"`/`"inconclusive"`, `CellStatus.ERROR`, an entry in the result's
   `errors`, or a count in the run's telemetry (`harness.telemetry.record_error`, served per run
   at `/telemetry`).
2. Catch the narrowest type you expect (`ImportError`, `(TypeError, ValueError)` for a malformed
   capture, `OSError`, `sqlite3.Error`). Unknown errors propagate.
3. A catch-all (`except:`, `except Exception`, `except BaseException`) is allowed only at:
   - a process or route boundary: a server route, a background job's top level, a CLI `main`;
   - one unit of a loop, when that unit's error is recorded and the loop goes on;
   - cleanup (closing a browser, a socket, a container) and fail-closed fallbacks (an unknown
     answer refuses, denies or runs the check anyway);
   - optional telemetry and bookkeeping that never decides a result.
   It logs with the exception type (`type(e).__name__`) and keeps the cause (`raise ... from e`)
   when it translates. Cleanup and telemetry may stay silent.
4. Mark each allowed catch-all on its `except` line: `except Exception as e:  # boundary: <why>`.
   A handler whose last statement is `raise` needs no marker.

## Enforcement
`python tools/error_policy.py` (CI job `static-checks`, and `harness/test_error_policy.py`) fails
when a file has more unmarked catch-alls than `tools/error_policy_baseline.txt` allows. The
baseline may only go down; new code gets no line.
