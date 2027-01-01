"""Durable job metadata; recovering status never schedules or executes work."""
from contextlib import closing
import ctypes
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time
from urllib.parse import quote

from harness import security, team_access

RUNNING = frozenset({'running', 'cancelling'})
# `incomplete`: the run ended by itself, but part of its model review did not take place
# (review_outcome.job_status).
TERMINAL = frozenset({'done', 'incomplete', 'error', 'cancelled', 'interrupted'})
_TERMINAL_SQL = "status IN ('done','incomplete','error','cancelled','interrupted')"
FIELDS = ('job_id', 'host', 'base_url', 'status', 'started_at', 'finished_at',
          'error', 'manifest_path', 'result', 'result_available', 'recovered',
          'result_ref', 'result_size_bytes', 'result_sha256', 'result_summary', 'delivery_error',
          'journal_root', 'attempt_run_ids')
INLINE_LIMIT = 2_000_000


# This process cannot have created a job that started before it loaded this module.
_LOADED_AT = time.time()

# --- schema -------------------------------------------------------------------------
# Numbered migrations of the job database, by the rules of store_migrations: append with
# the next number, never edit a released one, idempotent, each applied once in its own
# transaction. Version 1 is the database every earlier build created.


def _m1_baseline(conn):
    conn.execute('CREATE TABLE IF NOT EXISTS jobs (job_id TEXT PRIMARY KEY, '
                 'owner TEXT NOT NULL, pid INTEGER NOT NULL, status TEXT NOT NULL, '
                 'started REAL NOT NULL, finished REAL, payload TEXT NOT NULL)')
    conn.execute('CREATE TABLE IF NOT EXISTS job_results (job_id TEXT PRIMARY KEY, '
                 'content BLOB NOT NULL, sha256 TEXT NOT NULL)')


def _m2_job_summaries(conn):
    """The run list's row of each job: its payload without the result. A table of its own,
    so reading it never pages through the results. A job saved by an earlier build has no
    row until the first list that needs it (JobStatusStore.summaries)."""
    conn.execute('CREATE TABLE IF NOT EXISTS job_summaries (job_id TEXT PRIMARY KEY, '
                 'status TEXT NOT NULL, finished REAL, summary TEXT NOT NULL)')


_MIGRATIONS = ((1, 'baseline', _m1_baseline), (2, 'job-summaries', _m2_job_summaries))
SCHEMA_VERSION = _MIGRATIONS[-1][0]
_TABLES = frozenset({'jobs', 'job_results', 'job_summaries', 'schema_version'})


class JobStoreTooNew(RuntimeError):
    """The job database was migrated by a newer build than this one."""


def _version(conn):
    try:
        return int(conn.execute('SELECT MAX(version) FROM schema_version').fetchone()[0] or 0)
    except sqlite3.OperationalError:
        return 0


def migrate(conn):
    """Bring the job database `conn` is open on to SCHEMA_VERSION."""
    version = _version(conn)
    present = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if version == SCHEMA_VERSION and _TABLES <= present:
        return
    if version > SCHEMA_VERSION:
        raise JobStoreTooNew(f"job store schema version {version} is newer than this build's {SCHEMA_VERSION}")
    for number, name, function in _MIGRATIONS:
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            conn.execute('CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY, '
                         'name TEXT NOT NULL, applied_at REAL NOT NULL)')
            function(conn)
            conn.execute('INSERT OR IGNORE INTO schema_version VALUES (?,?,?)', (number, name, time.time()))


def result_summary(result):
    """The few facts of a run's result that its list row and headline show."""
    summary = {key: result[key][:128] if isinstance(result[key], str) else result[key]
               for key in ('run_id', 'request_count', 'confirmed_issues', 'partial')
               if key in result and isinstance(result[key], (int, bool, str))}
    if isinstance(result.get('findings'), list):
        summary['findings'] = len(result['findings'])
    if isinstance(result.get('model_review'), dict) and result['model_review']:
        summary['model_review'] = result['model_review']   # counts and one-line reasons
    checkpoint = (result.get('coverage') or {}).get('checkpoint') if isinstance(result.get('coverage'), dict) else None
    if isinstance(checkpoint, dict) and isinstance(checkpoint.get('context_key'), str):
        # What a resume must match (coverage_tracker.resume_context_key).
        summary['checkpoint_key'] = checkpoint['context_key'][:128]
    instrumentation = result.get('instrumentation')
    instrumentation = instrumentation if isinstance(instrumentation, dict) else {}
    # Model calls whose reply was discarded because the call did not fit
    # the model's context window (OllamaContextTruncatedError).
    client = (instrumentation.get('model_metrics') or {}).get('client')
    if isinstance(client, dict) and type(client.get('context_truncated')) is int:
        summary['context_truncated'] = client['context_truncated']
    # What the run's model calls cost (model_cost.RunSpend), when tracked.
    cost = result.get('model_cost')
    if isinstance(cost, dict) and type(cost.get('spent_usd')) in (int, float):
        summary['model_cost_usd'] = cost['spent_usd']
        summary['model_cost_stopped'] = bool(cost.get('stopped'))
    # Run-start warnings that a local model's window cannot hold the prompts.
    preflight = instrumentation.get('context_preflight')
    if isinstance(preflight, dict) and isinstance(preflight.get('warnings'), list):
        summary['context_window_warnings'] = len(preflight['warnings'])
    return summary


def process_alive(pid):
    """Read-only liveness check; unknown permissions conservatively mean alive."""
    if pid == os.getpid():
        return True
    if os.name == 'nt':
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.OpenProcess.argtypes = (ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32)
        kernel.OpenProcess.restype = ctypes.c_void_p
        kernel.GetExitCodeProcess.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32))
        kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            return ctypes.get_last_error() != 87  # invalid/nonexistent PID
        try:
            status = ctypes.c_uint32()
            return not kernel.GetExitCodeProcess(handle, ctypes.byref(status)) or status.value == 259
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _process_started(pid):
    """When process `pid` started (epoch seconds), or None when it cannot be read."""
    try:
        if os.name == 'nt':
            kernel = ctypes.WinDLL('kernel32', use_last_error=True)
            kernel.OpenProcess.argtypes = (ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32)
            kernel.OpenProcess.restype = ctypes.c_void_p
            kernel.GetProcessTimes.argtypes = (ctypes.c_void_p,) + (ctypes.POINTER(ctypes.c_uint64),) * 4
            kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
            handle = kernel.OpenProcess(0x1000, False, pid)
            if not handle:
                return None
            try:
                times = [ctypes.c_uint64() for _ in range(4)]
                ok = kernel.GetProcessTimes(handle, *(ctypes.byref(t) for t in times))
                return times[0].value / 1e7 - 11644473600 if ok else None   # 100 ns since 1601
            finally:
                kernel.CloseHandle(handle)
        stat = Path(f'/proc/{pid}/stat').read_text()
        ticks = int(stat.rsplit(')', 1)[1].split()[19])
        uptime = float(Path('/proc/uptime').read_text().split()[0])
        return time.time() - uptime + ticks / os.sysconf('SC_CLK_TCK')
    except (OSError, ValueError, IndexError):
        return None


def job_process_alive(pid, started):
    """Whether the process that started a job at `started` still runs. A restarted server or
    another program can hold the same pid: a process younger than the job is not its owner."""
    if not process_alive(pid):
        return False
    own = pid == os.getpid()
    born = _LOADED_AT if own else _process_started(pid)
    # Another process's start time is derived from the wall clock, which may be corrected.
    return born is None or not isinstance(started, (int, float)) or born <= started + (0 if own else 120)


def host_matches(stored, host):
    """Whether a job stored for `stored` belongs to `host`, on any port."""
    stored, host = str(stored or '').lower(), str(host or '').lower()
    return bool(host) and (stored == host or stored.startswith(host + ':'))


class JobCapacityError(Exception):
    pass


class JobStatusStore:
    def __init__(self, path, owner, *, retention=900.0, max_terminal=50, max_running=4):
        self.path = Path(path)
        self.owner = owner
        self.retention = retention
        self.max_terminal = max_terminal
        self.max_running = max_running

    def _connect(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=10)
        try:
            migrate(conn)
            return conn
        except Exception:
            conn.close()
            raise

    @staticmethod
    def _payload(job):
        data = security.sanitize_data({k: job.get(k) for k in FIELDS})
        data['base_url'] = security.redact_secrets_in_url(data.get('base_url') or '')
        data['result_available'] = data.get('result') is not None or bool(data.get('result_ref'))
        if len(json.dumps(data.get('result'), ensure_ascii=True)) > INLINE_LIMIT:
            data['result'] = None
            data['result_available'] = bool(data.get('result_ref'))
            if not data['result_available']:
                data['delivery_error'] = 'complete result has not been durably stored'
        return json.dumps(data, ensure_ascii=True, sort_keys=True)

    @staticmethod
    def _store_result(conn, job):
        """Commit result and job metadata together; no operator-controlled paths."""
        data = dict(job)
        if job.get('result') is not None:
            result = security.sanitize_data(job['result'])
            content = json.dumps(result, ensure_ascii=True, sort_keys=True).encode('utf-8')
            digest = hashlib.sha256(content).hexdigest()
            conn.execute('INSERT OR REPLACE INTO job_results VALUES (?,?,?)',
                         (job['job_id'], content, digest))
            data.update(result_ref=f"/engagement/{quote(job['host'], safe='')}/investigate/{quote(job['job_id'], safe='')}/result",
                        result_size_bytes=len(content), result_sha256=digest,
                        result_summary=result_summary(result), result_available=True, delivery_error=job.get('delivery_error'))
        return data

    def read_result(self, job_id):
        """Read and validate the managed JSON artifact; never follows a path."""
        with closing(self._connect()) as conn:
            row = conn.execute('SELECT content,sha256 FROM job_results WHERE job_id=?', (job_id,)).fetchone()
            job = conn.execute('SELECT payload FROM jobs WHERE job_id=?', (job_id,)).fetchone()
        if not row or not job or team_access.hidden(json.loads(job[0]).get('host')):
            raise ValueError('result artifact is missing')
        content, digest = row
        meta = json.loads(job[0])
        if (hashlib.sha256(content).hexdigest() != digest or digest != meta.get('result_sha256')
                or len(content) != meta.get('result_size_bytes')):
            raise ValueError('result artifact failed integrity validation')
        return content

    @classmethod
    def public_snapshot(cls, job):
        """Use the exact durable redaction and size contract for live polling."""
        return json.loads(cls._payload(job))

    def create(self, job):
        """Atomic admission; the same explicit identity never creates work twice.

        Announced on the one event stream (job id and status only); the
        jobs table is the sink. The job id is the run id (server_routes_investigate)."""
        from harness import events
        return events.emit("job_status", "job.create",
                           {"job_id": job.get("job_id"), "status": job.get("status")},
                           run_id=job.get("job_id") or "", sink=lambda _ev: self._create(job))

    def _create(self, job):
        with closing(self._connect()) as conn, conn:
            conn.execute('BEGIN IMMEDIATE')
            existing = conn.execute('SELECT payload FROM jobs WHERE job_id=?', (job['job_id'],)).fetchone()
            if existing:
                return json.loads(existing[0]), False
            count = conn.execute("SELECT count(*) FROM jobs WHERE status IN ('running','cancelling')").fetchone()[0]
            if count >= self.max_running:
                raise JobCapacityError('durable job capacity reached')
            saved = self._store_result(conn, job)
            conn.execute('INSERT INTO jobs VALUES (?,?,?,?,?,?,?)',
                         (job['job_id'], self.owner, os.getpid(), job['status'],
                          job['started_at'], job.get('finished_at'), self._payload(saved)))
            self._save_summary(conn, saved)
            return job, True

    def update(self, job):
        from harness import events
        return events.emit("job_status", "job.update",
                           {"job_id": job.get("job_id"), "status": job.get("status")},
                           run_id=job.get("job_id") or "", sink=lambda _ev: self._update(job))

    def _update(self, job):
        with closing(self._connect()) as conn, conn:
            conn.execute('BEGIN IMMEDIATE')
            saved = self._store_result(conn, job)
            changed = conn.execute('UPDATE jobs SET status=?,finished=?,payload=? WHERE job_id=? AND owner=?',
                                   (job['status'], job.get('finished_at'), self._payload(saved),
                                    job['job_id'], self.owner)).rowcount
            if changed != 1:
                raise ValueError('job ownership missing; durable status was not updated')
            self._save_summary(conn, saved)
        for key in ('result_ref', 'result_size_bytes', 'result_sha256', 'result_summary', 'delivery_error'):
            job[key] = saved.get(key)

    def recover_interrupted(self, *, now=None, is_alive=None):
        stamp = time.time() if now is None else now
        with closing(self._connect()) as conn, conn:
            conn.execute('BEGIN IMMEDIATE')
            rows = conn.execute("SELECT job_id,owner,pid,started,payload FROM jobs WHERE status IN ('running','cancelling')").fetchall()
            for job_id, owner, pid, started, payload in rows:
                if owner == self.owner or (is_alive(pid) if is_alive else job_process_alive(pid, started)):
                    continue
                job = json.loads(payload)
                job.update(status='interrupted', finished_at=stamp, recovered=True,
                           error='previous job process ended; no work was resumed')
                conn.execute('UPDATE jobs SET status=?,finished=?,payload=? WHERE job_id=?',
                             ('interrupted', stamp, self._payload(job), job_id))
                self._save_summary(conn, job)

    @staticmethod
    def _seen(job):
        """The job, or None when its host is hidden from the account that asks."""
        return None if job is None or team_access.hidden(job.get('host')) else job

    def get(self, job_id):
        with closing(self._connect()) as conn:
            row = conn.execute('SELECT payload FROM jobs WHERE job_id=?', (job_id,)).fetchone()
            return self._seen(json.loads(row[0])) if row else None

    @classmethod
    def summary(cls, job):
        """The list view of a job: its public fields without the result, never read from it."""
        data = {k: job.get(k) for k in FIELDS if k != 'result'}
        if data['result_summary'] is None and isinstance(job.get('result'), dict):
            data['result_summary'] = result_summary(job['result'])
        available = job.get('result') is not None or bool(data.get('result_ref')) or bool(job.get('result_available'))
        data = security.sanitize_data(data)
        data['base_url'] = security.redact_secrets_in_url(data.get('base_url') or '')
        data['result_available'] = available
        return data

    @classmethod
    def _save_summary(cls, conn, job):
        conn.execute('INSERT OR REPLACE INTO job_summaries VALUES (?,?,?,?)',
                     (job['job_id'], job['status'], job.get('finished_at'),
                      json.dumps(cls.summary(job), ensure_ascii=True, sort_keys=True)))

    # A summary that is missing, or that an older build's write left behind its job.
    _STALE = 's.job_id IS NULL OR s.status IS NOT j.status OR s.finished IS NOT j.finished'

    def _refill_summary(self, conn, job_id):
        """Write the summary of a job an earlier build saved, reading its result this once."""
        row = conn.execute('SELECT payload FROM jobs WHERE job_id=?', (job_id,)).fetchone()
        if row is None:
            return
        job = json.loads(row[0])
        result = job.get('result')
        if not isinstance(result, dict):
            stored = conn.execute('SELECT content FROM job_results WHERE job_id=?', (job_id,)).fetchone()
            try:
                result = json.loads(stored[0]) if stored else None
            except ValueError:
                result = None   # a corrupt result: the run's own page and result route say so
        if isinstance(result, dict):
            job['result_summary'] = {**(job.get('result_summary') or {}), **result_summary(result)}
        self._save_summary(conn, job)

    def _fresh_summaries(self, conn, where='', args=()):
        stale = [r[0] for r in conn.execute(
            f'SELECT j.job_id FROM jobs j LEFT JOIN job_summaries s ON s.job_id=j.job_id WHERE ({self._STALE}){where}', args)]
        for job_id in stale:
            with conn:
                self._refill_summary(conn, job_id)
        rows = conn.execute('SELECT s.summary FROM jobs j JOIN job_summaries s ON s.job_id=j.job_id '
                            f'WHERE 1=1{where} ORDER BY j.started DESC', args).fetchall()
        return [json.loads(row[0]) for row in rows]

    def summaries(self):
        """Every stored job's summary, newest first; no result is read, except once for a
        job saved before summaries were stored."""
        with closing(self._connect()) as conn:
            return [job for job in self._fresh_summaries(conn) if self._seen(job)]

    def get_summary(self, job_id):
        with closing(self._connect()) as conn:
            return self._seen(next(iter(self._fresh_summaries(conn, ' AND j.job_id=?', (job_id,))), None))

    def list(self, host):
        with closing(self._connect()) as conn:
            rows = conn.execute('SELECT payload FROM jobs ORDER BY started DESC').fetchall()
        return [job for row in rows if (job := json.loads(row[0])).get('host') == host and self._seen(job)]

    def delete_host(self, host):
        """Delete the finished jobs, and their results, of `host` or `host:port`
        (any case); how many jobs went. A running job's row stays: its owner still
        writes to it."""
        wanted = str(host or '').lower()
        if not wanted:
            return 0
        with closing(self._connect()) as conn, conn:
            conn.execute('BEGIN IMMEDIATE')
            rows = conn.execute("SELECT job_id,payload FROM jobs WHERE " + _TERMINAL_SQL).fetchall()
            gone = [(job_id,) for job_id, payload in rows if host_matches(json.loads(payload).get('host'), wanted)]
            conn.executemany('DELETE FROM jobs WHERE job_id=?', gone)
            conn.executemany('DELETE FROM job_results WHERE job_id=?', gone)
            conn.executemany('DELETE FROM job_summaries WHERE job_id=?', gone)
        return len(gone)

    def prune(self, *, now=None):
        stamp = time.time() if now is None else now
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM jobs WHERE " + _TERMINAL_SQL + " AND finished < ?",
                         (stamp - self.retention,))
            rows = conn.execute("SELECT job_id FROM jobs WHERE " + _TERMINAL_SQL + " ORDER BY finished DESC").fetchall()
            conn.executemany('DELETE FROM jobs WHERE job_id=?', rows[self.max_terminal:])
            conn.execute('DELETE FROM job_results WHERE job_id NOT IN (SELECT job_id FROM jobs)')
            conn.execute('DELETE FROM job_summaries WHERE job_id NOT IN (SELECT job_id FROM jobs)')
