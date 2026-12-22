"""
The owned process tree of one tool launch (tool_runner.run_process).

Windows: the tool starts suspended, joins a kill-on-close Job Object and only then
resumes, so no descendant escapes the job. POSIX: the tool leads a fresh session, so its
process group holds every descendant that does not start its own. Either way the tree is
terminated as a whole and proved empty (wait_empty) before the launch returns.
BoundedSink and drain keep a bounded head and tail of each output stream.
"""
from __future__ import annotations

import os
import time

_POLL_SECONDS = 0.05
_CREATE_SUSPENDED = 0x00000004


class ToolContainmentUnavailable(RuntimeError):
    """The tool's process tree could not be contained (Windows: no Job Object), so
    the tool was never started. A PID alone cannot find or prove gone a descendant
    whose parent has exited, so there is no unproven fallback."""


class BoundedSink:
    """Keeps the first quarter and the last three quarters of `limit` bytes and
    counts what was dropped in between; fed while the pipe is read."""

    def __init__(self, limit: int):
        self.head_limit = max(0, limit // 4)
        self.tail_limit = max(0, limit - self.head_limit)
        self.head = bytearray()
        self.tail = bytearray()
        self.dropped = 0

    def feed(self, data: bytes) -> None:
        if len(self.head) < self.head_limit:
            take = self.head_limit - len(self.head)
            self.head += data[:take]
            data = data[take:]
        if data:
            self.tail += data
            over = len(self.tail) - self.tail_limit
            if over > 0:
                del self.tail[:over]
                self.dropped += over

    def text(self) -> str:
        marker = (f"\n...[{self.dropped} bytes of output dropped]...\n".encode()
                  if self.dropped else b"")
        return (bytes(self.head) + marker + bytes(self.tail)).decode("utf-8", errors="replace")


def drain(stream, sink: BoundedSink) -> None:
    try:
        fd = stream.fileno()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            sink.feed(chunk)
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


class Win:
    """kernel32/ntdll calls for Job Object containment (Windows only)."""

    _k32 = None
    _ntdll = None

    @classmethod
    def _load(cls):
        if cls._k32 is None:
            import ctypes
            from ctypes import wintypes
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateJobObjectW.restype = wintypes.HANDLE
            k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
            k32.SetInformationJobObject.restype = wintypes.BOOL
            k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                                    ctypes.c_void_p, wintypes.DWORD]
            k32.AssignProcessToJobObject.restype = wintypes.BOOL
            k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            k32.TerminateJobObject.restype = wintypes.BOOL
            k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
            k32.QueryInformationJobObject.restype = wintypes.BOOL
            k32.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                                      ctypes.c_void_p, wintypes.DWORD,
                                                      ctypes.c_void_p]
            k32.CloseHandle.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.IsProcessInJob.restype = wintypes.BOOL
            k32.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE,
                                           ctypes.POINTER(wintypes.BOOL)]
            k32.WaitForSingleObject.restype = wintypes.DWORD
            k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            ntdll = ctypes.WinDLL("ntdll")
            ntdll.NtResumeProcess.restype = ctypes.c_long
            ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
            cls._k32, cls._ntdll = k32, ntdll
        return cls._k32

    @classmethod
    def create_kill_on_close_job(cls):
        import ctypes
        from ctypes import wintypes
        k32 = cls._load()

        class _Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64),
                        ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class _Io(ctypes.Structure):
            _fields_ = [(n, ctypes.c_ulonglong) for n in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class _Extended(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", _Basic), ("IoInfo", _Io),
                        ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        job = k32.CreateJobObjectW(None, None)
        if not job:
            raise ctypes.WinError(ctypes.get_last_error())
        info = _Extended()
        info.BasicLimitInformation.LimitFlags = 0x2000   # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
            err = ctypes.get_last_error()
            k32.CloseHandle(job)
            raise ctypes.WinError(err)
        return job

    @classmethod
    def assign(cls, job, proc) -> None:
        import ctypes
        if not cls._load().AssignProcessToJobObject(job, int(proc._handle)):
            raise ctypes.WinError(ctypes.get_last_error())

    @classmethod
    def resume(cls, proc) -> None:
        cls._load()
        status = cls._ntdll.NtResumeProcess(int(proc._handle))
        if status != 0:
            raise OSError(f"NtResumeProcess failed (0x{status & 0xFFFFFFFF:08x})")

    @classmethod
    def terminate_job(cls, job) -> None:
        cls._load().TerminateJobObject(job, 1)

    @classmethod
    def _accounting(cls, job):
        import ctypes
        from ctypes import wintypes

        class _Accounting(ctypes.Structure):
            _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64),
                        ("ThisPeriodTotalUserTime", ctypes.c_int64),
                        ("ThisPeriodTotalKernelTime", ctypes.c_int64),
                        ("TotalPageFaultCount", wintypes.DWORD),
                        ("TotalProcesses", wintypes.DWORD),
                        ("ActiveProcesses", wintypes.DWORD),
                        ("TotalTerminatedProcesses", wintypes.DWORD)]

        info = _Accounting()
        if not cls._load().QueryInformationJobObject(job, 1, ctypes.byref(info),
                                                     ctypes.sizeof(info), None):
            return None
        return info

    @classmethod
    def active_processes(cls, job) -> int:
        info = cls._accounting(job)
        return 1 if info is None else int(info.ActiveProcesses)   # cannot query: never empty

    @classmethod
    def total_processes(cls, job) -> int | None:
        """Processes ever associated with the job (nested jobs included)."""
        info = cls._accounting(job)
        return None if info is None else int(info.TotalProcesses)

    @classmethod
    def member_pids(cls, job) -> list[int] | None:
        """PIDs of the job's active members; None when the list cannot be read."""
        import ctypes
        from ctypes import wintypes
        size = 64
        while size <= 65536:
            class _IdList(ctypes.Structure):
                _fields_ = [("NumberOfAssignedProcesses", wintypes.DWORD),
                            ("NumberOfProcessIdsInList", wintypes.DWORD),
                            ("ProcessIdList", ctypes.c_size_t * size)]

            info = _IdList()
            if cls._load().QueryInformationJobObject(job, 3, ctypes.byref(info),
                                                     ctypes.sizeof(info), None):
                return [int(info.ProcessIdList[i]) for i in range(info.NumberOfProcessIdsInList)]
            if ctypes.get_last_error() != 234:    # not ERROR_MORE_DATA
                return None
            size *= 4
        return None

    @classmethod
    def hold_member(cls, job, pid: int):
        """A SYNCHRONIZE handle to `pid` while it is still this job's member; 0 when that
        member is already gone; None when this cannot be established."""
        import ctypes
        from ctypes import wintypes
        k32 = cls._load()
        handle = k32.OpenProcess(0x00100000 | 0x1000, False, pid)  # SYNCHRONIZE | QUERY_LIMITED
        if not handle:
            # ERROR_INVALID_PARAMETER: no such process, so its object is already freed.
            return 0 if ctypes.get_last_error() == 87 else None
        member = wintypes.BOOL()
        if not k32.IsProcessInJob(handle, job, ctypes.byref(member)):
            k32.CloseHandle(handle)
            return None
        if not member.value:    # the PID was reused: the member it named is gone
            k32.CloseHandle(handle)
            return 0
        return handle

    @classmethod
    def exited(cls, handle) -> bool:
        return cls._load().WaitForSingleObject(handle, 0) == 0    # WAIT_OBJECT_0

    @classmethod
    def close(cls, job) -> None:
        cls._load().CloseHandle(job)


class OwnedTree:
    """Every process a launched tool starts. Windows: the tool starts suspended, is
    placed in a kill-on-close Job Object and only then resumed, so no descendant can
    escape; the job's ActiveProcesses and the stopped members' own handles prove
    emptiness. Without a job the tool is never resumed (ToolContainmentUnavailable).
    POSIX: a fresh session, so the process group holds every descendant that does
    not create its own."""

    def __init__(self):
        self._proc = None
        self._job = None
        self._held = []           # Windows: handles to the members a terminate stopped
        self._unproved = False    # Windows: a stopped member could not be held
        self.kind = ""
        self.kill_requested = False   # set by kill_run; the owning run_process stops it

    @staticmethod
    def popen_kwargs() -> dict:
        if os.name == "nt":
            return {"creationflags": _CREATE_SUSPENDED}
        return {"start_new_session": True}

    def attach(self, proc) -> None:
        self._proc = proc
        if os.name != "nt":
            self.kind = "process-group"
            return
        try:
            self._job = Win.create_kill_on_close_job()
            Win.assign(self._job, proc)
        except OSError as exc:
            self.close()
            # Fail closed: the old PID-only fallback reported cleanup not_needed once
            # the root exited, while a child it started kept running.
            raise ToolContainmentUnavailable(
                f"no Job Object for pid {proc.pid}; the tool was not started: {exc}") from exc
        self.kind = "job"
        Win.resume(proc)

    def terminate(self) -> None:
        if os.name == "nt":
            # ActiveProcesses drops to 0 as soon as the job is terminated, while its
            # members are still exiting, and the launched process may be only a
            # launcher (a venv python.exe, a console-script shim) whose exit says
            # nothing about the tool. Hold every member first, so emptiness is
            # proved by the members' own exit.
            total = Win.total_processes(self._job)
            pids = Win.member_pids(self._job)
            for pid in pids or ():
                handle = Win.hold_member(self._job, pid)
                if handle is None:
                    self._unproved = True
                elif handle:
                    self._held.append(handle)
            Win.terminate_job(self._job)
            # A member that joined after the snapshot is stopped too, but its exit
            # cannot be awaited: never prove such a tree empty.
            if pids is None or total is None or Win.total_processes(self._job) != total:
                self._unproved = True
            return
        import signal
        try:
            os.killpg(self._proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def alive(self) -> int:
        """Members still running; 0 means none is left."""
        if os.name == "nt":
            return (Win.active_processes(self._job) + int(self._unproved)
                    + sum(not Win.exited(handle) for handle in self._held))
        try:
            os.killpg(self._proc.pid, 0)
        except ProcessLookupError:
            return 0
        except PermissionError:
            return 1
        return 1

    def close(self) -> None:
        for handle in self._held:
            Win.close(handle)
        self._held = []
        if self._job is not None:
            Win.close(self._job)
            self._job = None


def wait_empty(tree: OwnedTree, seconds: float) -> bool:
    end = time.monotonic() + seconds
    while True:
        if tree.alive() == 0:
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(_POLL_SECONDS)
