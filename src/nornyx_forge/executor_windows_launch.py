"""The Windows launch platform: the system calls behind `executor_launcher`.

WHAT THIS IS. `WindowsLaunchPlatform` implements the launcher's
`LaunchPlatform` protocol on the running Windows host:
  logon          LogonUserW, as a batch logon of a local account;
  token facts    GetTokenInformation: the user, every group with its
                 attributes, the logon SID, the integrity level, the
                 elevation, the elevation type, whether a linked token
                 exists and the Windows session; of the logon's token and, through
                 OpenProcessToken, of the suspended process's own;
  profile        LoadUserProfileW, UnloadUserProfile and DeleteProfileW;
  desktop        the station and desktop the plan's policy names, each made
                 with a DACL that grants the run's logon SID the plan's mask
                 and nothing else. A private station is made unnamed, and
                 Windows names it after the creator's logon session; one that
                 exists is refused, never shared. It grants the creator's
                 logon SID too, only until its desktop is made, and is then
                 narrowed to the run's logon SID alone. A desktop whose DACL
                 does not read back as the plan's is refused: CreateDesktopW
                 opens one that already exists under the name. A start under
                 a token is refused the inherited desktop, which
                 CreateProcessWithTokenW would widen;
  job            CreateJobObjectW with the plan's limits;
  start          CreateProcessWithTokenW, suspended, with the plan's
                 environment block, working directory and desktop, and its
                 output on pipes that are drained while it runs;
  end            TerminateJobObject, TerminateProcess, and a close for every
                 handle;
  observer       WTSEnumerateProcessesExW on a thread of its own, every
                 OBSERVER_INTERVAL_SECONDS while the run lasts, keeping each
                 process of an observed SID (`ProcessPoller`). It needs an
                 elevated creator: without one the listing leaves other
                 accounts' processes unattributed, so it refuses to start.
                 A process that lives between two listings is not seen.
Every failure is an OSError carrying the Windows error; a desktop step's
names the call that refused it. None of them puts a
secret in its text: the password is copied into one buffer, which is wiped
when the logon returns.

WHAT IT NEEDS. CreateProcessWithTokenW needs the impersonate privilege, and
loading a profile needs the backup and restore privileges, which this
platform enables on its own process token. In practice the creator is an
elevated administrator.

THE DESKTOP IS MADE IN THE PROCESS'S STATION. CreateDesktopW makes a desktop
in the calling process's own window station. So the platform switches this
process to the station the plan names for that one call and back again. The
switch is process-wide: one start at a time per process.

WHAT IT DOES NOT DO. It makes no account and grants no right; it judges
nothing (`executor_launch.judge_token` does); and it ends no process started
outside the job, which its observer may only see.
"""

from __future__ import annotations

import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from nornyx_forge.executor_launch import (
    MAX_CAPTURE_BYTES,
    Captured,
    LaunchPlan,
    ObservedProcess,
    RunObservation,
    Secret,
    Station,
    TokenFacts,
    command_line_problem,
)

LOGON32_LOGON_BATCH = 4
LOGON32_PROVIDER_DEFAULT = 0
#: The interactive window station's name, as Windows defines it.
INTERACTIVE_STATION = "WinSta0"
SE_GROUP_ENABLED = 0x00000004
SE_GROUP_LOGON_ID = 0xC0000000
WAIT_TIMEOUT = 0x102
ERROR_FILE_NOT_FOUND = 2
ERROR_PATH_NOT_FOUND = 3
#: How long collecting output waits for the pipes to close once the job has
#: ended, in seconds.
OUTPUT_GRACE_SECONDS = 10
#: How long ending a job or a process waits for what it ended to be gone, in
#: seconds. Termination is asynchronous: TerminateJobObject and
#: TerminateProcess return before the processes have exited.
END_GRACE_SECONDS = 10
#: CreateWindowStationW's flag that refuses a station that already exists:
#: without it, a second create in one logon session returns the first's
#: station (measured), and two runs would share it.
CWF_CREATE_ONLY = 0x0001
WRITE_DAC = 0x00040000
READ_CONTROL = 0x00020000
DESKTOP_NOT_NEW = (
    "the run's desktop does not carry the plan's DACL, so it is not one this run made: "
    "CreateDesktopW opens a desktop that already exists under the name, and that desktop "
    "keeps its own DACL")
STATION_NOT_NARROWED = "the run's station does not carry the run's DACL after it was narrowed"
#: Why a start under a token is refused the inherited desktop.
INHERITED_DESKTOP_REFUSED = (
    "a start under the run's token is refused the inherited desktop: "
    "CreateProcessWithTokenW would grant the account the creator's window "
    "station and desktop, and nothing takes that grant back")
ERROR_MORE_DATA = 234
#: TOKEN_ELEVATION_TYPE's default type: a token without a linked token.
TOKEN_ELEVATION_TYPE_DEFAULT = 1
#: The mandatory label SID's prefix: its last part is the integrity RID.
MANDATORY_LABEL_PREFIX = "S-1-16-"
#: How often the observer lists the host's processes, in seconds.
OBSERVER_INTERVAL_SECONDS = 0.05
#: How long stopping the observer waits for its thread, in seconds.
OBSERVER_STOP_SECONDS = 10
#: The most processes a job's listing is grown to hold.
MAX_LISTED_PROCESSES = 1 << 16

_API: Any = None


def _api() -> Any:
    """The Windows functions and structures this module calls, built once."""
    global _API
    if _API is not None:
        return _API
    if sys.platform != "win32":
        raise OSError("the Windows launch platform runs on Windows hosts only")
    import ctypes  # noqa: PLC0415 - Windows only
    from ctypes import wintypes  # noqa: PLC0415
    from types import SimpleNamespace  # noqa: PLC0415

    c_void_p, DWORD, HANDLE, BOOL = (ctypes.c_void_p, wintypes.DWORD, wintypes.HANDLE,
                                     wintypes.BOOL)
    LPCWSTR, LPWSTR, WORD = wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.WORD
    SIZE_T, LARGE = ctypes.c_size_t, ctypes.c_longlong
    P = ctypes.POINTER

    class SID_AND_ATTRIBUTES(ctypes.Structure):  # noqa: N801
        _fields_ = [("Sid", c_void_p), ("Attributes", DWORD)]

    class SECURITY_ATTRIBUTES(ctypes.Structure):  # noqa: N801
        _fields_ = [("nLength", DWORD), ("lpSecurityDescriptor", c_void_p),
                    ("bInheritHandle", BOOL)]

    class STARTUPINFOW(ctypes.Structure):  # noqa: N801
        _fields_ = [("cb", DWORD), ("lpReserved", LPWSTR), ("lpDesktop", LPWSTR),
                    ("lpTitle", LPWSTR), ("dwX", DWORD), ("dwY", DWORD), ("dwXSize", DWORD),
                    ("dwYSize", DWORD), ("dwXCountChars", DWORD), ("dwYCountChars", DWORD),
                    ("dwFillAttribute", DWORD), ("dwFlags", DWORD), ("wShowWindow", WORD),
                    ("cbReserved2", WORD), ("lpReserved2", c_void_p), ("hStdInput", HANDLE),
                    ("hStdOutput", HANDLE), ("hStdError", HANDLE)]

    class PROCESS_INFORMATION(ctypes.Structure):  # noqa: N801
        _fields_ = [("hProcess", HANDLE), ("hThread", HANDLE), ("dwProcessId", DWORD),
                    ("dwThreadId", DWORD)]

    class PROFILEINFOW(ctypes.Structure):  # noqa: N801
        _fields_ = [("dwSize", DWORD), ("dwFlags", DWORD), ("lpUserName", LPWSTR),
                    ("lpProfilePath", LPWSTR), ("lpDefaultPath", LPWSTR),
                    ("lpServerName", LPWSTR), ("lpPolicyPath", LPWSTR), ("hProfile", HANDLE)]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):  # noqa: N801
        _fields_ = [("PerProcessUserTimeLimit", LARGE), ("PerJobUserTimeLimit", LARGE),
                    ("LimitFlags", DWORD), ("MinimumWorkingSetSize", SIZE_T),
                    ("MaximumWorkingSetSize", SIZE_T), ("ActiveProcessLimit", DWORD),
                    ("Affinity", SIZE_T), ("PriorityClass", DWORD), ("SchedulingClass", DWORD)]

    class IO_COUNTERS(ctypes.Structure):  # noqa: N801
        _fields_ = [(n, ctypes.c_ulonglong) for n in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):  # noqa: N801
        _fields_ = [("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                    ("IoInfo", IO_COUNTERS), ("ProcessMemoryLimit", SIZE_T),
                    ("JobMemoryLimit", SIZE_T), ("PeakProcessMemoryUsed", SIZE_T),
                    ("PeakJobMemoryUsed", SIZE_T)]

    class JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):  # noqa: N801
        _fields_ = [("TotalUserTime", LARGE), ("TotalKernelTime", LARGE),
                    ("ThisPeriodTotalUserTime", LARGE), ("ThisPeriodTotalKernelTime", LARGE),
                    ("TotalPageFaultCount", DWORD), ("TotalProcesses", DWORD),
                    ("ActiveProcesses", DWORD), ("TotalTerminatedProcesses", DWORD)]

    class LUID(ctypes.Structure):
        _fields_ = [("LowPart", DWORD), ("HighPart", wintypes.LONG)]

    class WTS_PROCESS_INFO_EXW(ctypes.Structure):  # noqa: N801
        _fields_ = [("SessionId", DWORD), ("ProcessId", DWORD), ("pProcessName", c_void_p),
                    ("pUserSid", c_void_p), ("NumberOfThreads", DWORD), ("HandleCount", DWORD),
                    ("PagefileUsage", DWORD), ("PeakPagefileUsage", DWORD),
                    ("WorkingSetSize", DWORD), ("PeakWorkingSetSize", DWORD),
                    ("UserTime", LARGE), ("KernelTime", LARGE)]

    class TOKEN_PRIVILEGES_2(ctypes.Structure):  # noqa: N801
        _fields_ = [("PrivilegeCount", DWORD), ("Luid0", LUID), ("Attributes0", DWORD),
                    ("Luid1", LUID), ("Attributes1", DWORD)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    userenv = ctypes.WinDLL("userenv", use_last_error=True)
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    wts = ctypes.WinDLL("wtsapi32", use_last_error=True)

    def declare(function: Any, restype: Any, *argtypes: Any) -> None:
        function.restype, function.argtypes = restype, argtypes

    declare(kernel.GetCurrentProcess, HANDLE)
    declare(kernel.CloseHandle, BOOL, HANDLE)
    declare(kernel.LocalFree, c_void_p, c_void_p)
    declare(kernel.CreatePipe, BOOL, P(HANDLE), P(HANDLE), P(SECURITY_ATTRIBUTES), DWORD)
    declare(kernel.SetHandleInformation, BOOL, HANDLE, DWORD, DWORD)
    declare(kernel.ReadFile, BOOL, HANDLE, c_void_p, DWORD, P(DWORD), c_void_p)
    declare(kernel.CreateJobObjectW, HANDLE, c_void_p, LPCWSTR)
    declare(kernel.SetInformationJobObject, BOOL, HANDLE, ctypes.c_int, c_void_p, DWORD)
    declare(kernel.AssignProcessToJobObject, BOOL, HANDLE, HANDLE)
    declare(kernel.TerminateJobObject, BOOL, HANDLE, ctypes.c_uint)
    declare(kernel.QueryInformationJobObject, BOOL, HANDLE, ctypes.c_int, c_void_p, DWORD,
            P(DWORD))
    declare(kernel.IsProcessInJob, BOOL, HANDLE, HANDLE, P(BOOL))
    declare(kernel.OpenProcess, HANDLE, DWORD, BOOL, DWORD)
    declare(kernel.TerminateProcess, BOOL, HANDLE, ctypes.c_uint)
    declare(kernel.ResumeThread, DWORD, HANDLE)
    declare(kernel.WaitForSingleObject, DWORD, HANDLE, DWORD)
    declare(kernel.GetExitCodeProcess, BOOL, HANDLE, P(DWORD))
    declare(kernel.CreateProcessW, BOOL, LPCWSTR, LPWSTR, c_void_p, c_void_p, BOOL, DWORD,
            c_void_p, LPCWSTR, P(STARTUPINFOW), P(PROCESS_INFORMATION))
    declare(advapi.LogonUserW, BOOL, LPCWSTR, LPCWSTR, c_void_p, DWORD, DWORD, P(HANDLE))
    declare(advapi.GetTokenInformation, BOOL, HANDLE, ctypes.c_int, c_void_p, DWORD, P(DWORD))
    declare(advapi.ConvertSidToStringSidW, BOOL, c_void_p, P(ctypes.c_wchar_p))
    declare(advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW, BOOL, LPCWSTR, DWORD,
            P(c_void_p), P(wintypes.ULONG))
    declare(advapi.CreateProcessWithTokenW, BOOL, HANDLE, DWORD, LPCWSTR, LPWSTR, DWORD,
            c_void_p, LPCWSTR, P(STARTUPINFOW), P(PROCESS_INFORMATION))
    declare(advapi.OpenProcessToken, BOOL, HANDLE, DWORD, P(HANDLE))
    declare(advapi.LookupPrivilegeValueW, BOOL, LPCWSTR, LPCWSTR, P(LUID))
    declare(advapi.AdjustTokenPrivileges, BOOL, HANDLE, BOOL, P(TOKEN_PRIVILEGES_2), DWORD,
            c_void_p, c_void_p)
    declare(userenv.LoadUserProfileW, BOOL, HANDLE, P(PROFILEINFOW))
    declare(userenv.UnloadUserProfile, BOOL, HANDLE, HANDLE)
    declare(userenv.DeleteProfileW, BOOL, LPCWSTR, LPCWSTR, LPCWSTR)
    declare(user32.CreateWindowStationW, HANDLE, LPCWSTR, DWORD, DWORD, P(SECURITY_ATTRIBUTES))
    declare(user32.GetUserObjectInformationW, BOOL, HANDLE, ctypes.c_int, c_void_p, DWORD,
            P(DWORD))
    declare(user32.OpenWindowStationW, HANDLE, LPCWSTR, BOOL, DWORD)
    declare(user32.CloseWindowStation, BOOL, HANDLE)
    declare(user32.GetProcessWindowStation, HANDLE)
    declare(user32.SetProcessWindowStation, BOOL, HANDLE)
    declare(user32.CreateDesktopW, HANDLE, LPCWSTR, LPCWSTR, c_void_p, DWORD, DWORD,
            P(SECURITY_ATTRIBUTES))
    declare(user32.CloseDesktop, BOOL, HANDLE)
    declare(user32.SetUserObjectSecurity, BOOL, HANDLE, P(DWORD), c_void_p)
    declare(user32.GetUserObjectSecurity, BOOL, HANDLE, P(DWORD), c_void_p, DWORD, P(DWORD))
    declare(advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW, BOOL, c_void_p, DWORD,
            DWORD, P(ctypes.c_wchar_p), c_void_p)
    declare(wts.WTSEnumerateProcessesExW, BOOL, HANDLE, P(DWORD), DWORD, P(c_void_p), P(DWORD))
    declare(wts.WTSFreeMemoryExW, BOOL, ctypes.c_int, c_void_p, wintypes.ULONG)

    def error(code: int | None = None) -> OSError:
        code = ctypes.get_last_error() if code is None else code
        return ctypes.WinError(code)

    _API = SimpleNamespace(
        ctypes=ctypes, wintypes=wintypes, DWORD=DWORD, HANDLE=HANDLE,
        SID_AND_ATTRIBUTES=SID_AND_ATTRIBUTES, SECURITY_ATTRIBUTES=SECURITY_ATTRIBUTES,
        STARTUPINFOW=STARTUPINFOW, PROCESS_INFORMATION=PROCESS_INFORMATION,
        PROFILEINFOW=PROFILEINFOW, LUID=LUID, TOKEN_PRIVILEGES_2=TOKEN_PRIVILEGES_2,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION=JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION=JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
        WTS_PROCESS_INFO_EXW=WTS_PROCESS_INFO_EXW,
        kernel=kernel, advapi=advapi, userenv=userenv, user32=user32, wts=wts, error=error)
    return _API


@dataclass
class Logon:
    token: Any


@dataclass
class Desktop:
    #: What STARTUPINFO's lpDesktop names; None to inherit the creator's.
    name: str | None
    station: Any = None
    desktop: Any = None
    close_station: bool = False


@dataclass
class Process:
    handle: Any
    thread: Any
    pid: int
    readers: list[threading.Thread] = field(default_factory=list)
    read_ends: list[Any] = field(default_factory=list)
    out: dict[str, bytearray] = field(default_factory=dict)
    truncated: list[bool] = field(default_factory=lambda: [False])


def _token_bytes(w: Any, token: Any, info_class: int) -> Any:
    size = w.DWORD()
    w.advapi.GetTokenInformation(token, info_class, None, 0, w.ctypes.byref(size))
    if not size.value:
        raise w.error()
    buffer = w.ctypes.create_string_buffer(size.value)
    if not w.advapi.GetTokenInformation(token, info_class, buffer, size, w.ctypes.byref(size)):
        raise w.error()
    return buffer


def _sid_text(w: Any, sid: Any) -> str:
    text = w.ctypes.c_wchar_p()
    if not w.advapi.ConvertSidToStringSidW(sid, w.ctypes.byref(text)):
        raise w.error()
    try:
        return str(text.value)
    finally:
        w.kernel.LocalFree(text)


def integrity_rid_of(label_sid: str) -> int:
    """The integrity RID a mandatory label SID names: S-1-16-8192 is 0x2000."""
    rid = label_sid[len(MANDATORY_LABEL_PREFIX):]
    if not label_sid.startswith(MANDATORY_LABEL_PREFIX) or not rid.isdigit():
        raise OSError(f"the token's integrity label {label_sid!r} is not a mandatory label")
    return int(rid)


def token_facts_of(token: Any) -> TokenFacts:
    """Every fact `judge_token` judges, read from `token`. A read that fails
    raises: no fact is guessed."""
    w = _api()
    user = _token_bytes(w, token, 1)  # TokenUser
    user_sid = _sid_text(w, w.ctypes.cast(user, w.ctypes.POINTER(w.SID_AND_ATTRIBUTES))[0].Sid)
    raw = _token_bytes(w, token, 2)  # TokenGroups
    count = w.DWORD.from_buffer(raw).value
    offset = w.ctypes.sizeof(w.ctypes.c_void_p)  # the array is pointer-aligned
    rows = (w.SID_AND_ATTRIBUTES * count).from_buffer(raw, offset)
    groups, logon_sid, attributes = set(), None, []
    for row in rows:
        sid = _sid_text(w, row.Sid)
        attributes.append((sid, int(row.Attributes)))
        if row.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID:
            logon_sid = sid
        if row.Attributes & SE_GROUP_ENABLED:
            groups.add(sid)
    label = _token_bytes(w, token, 25)  # TokenIntegrityLevel: TOKEN_MANDATORY_LABEL
    integrity_rid = integrity_rid_of(
        _sid_text(w, w.ctypes.cast(label, w.ctypes.POINTER(w.SID_AND_ATTRIBUTES))[0].Sid))
    elevation = _token_bytes(w, token, 20)  # TokenElevation
    elevated = bool(w.DWORD.from_buffer(elevation).value)
    elevation_type = int(w.DWORD.from_buffer(_token_bytes(w, token, 18)).value)
    if elevation_type == TOKEN_ELEVATION_TYPE_DEFAULT:
        # A token of the default type has no linked token, as documented.
        linked_token = False
    else:
        linked = _token_bytes(w, token, 19)  # TokenLinkedToken: a handle to it
        _close(w, w.HANDLE.from_buffer(linked).value)
        linked_token = True
    session_id = int(w.DWORD.from_buffer(_token_bytes(w, token, 12)).value)  # TokenSessionId
    return TokenFacts(user_sid=user_sid, logon_sid=logon_sid, groups=frozenset(groups),
                      elevated=elevated, integrity_rid=integrity_rid,
                      group_attributes=tuple(sorted(attributes)),
                      elevation_type=elevation_type, linked_token=linked_token,
                      session_id=session_id)


def _creator_elevated(w: Any) -> bool:
    """Whether this process's own token is elevated."""
    token = w.HANDLE()
    if not w.advapi.OpenProcessToken(w.kernel.GetCurrentProcess(), 0x0008,  # TOKEN_QUERY
                                     w.ctypes.byref(token)):
        raise w.error()
    try:
        return bool(w.DWORD.from_buffer(_token_bytes(w, token, 20)).value)  # TokenElevation
    finally:
        _close(w, token)


#: One row of a process listing: its id, its owner's SID (None if the listing
#: gave none), its Windows session and its image name.
Row = tuple[int, str | None, int, str]


class ProcessPoller:
    """Lists the host's processes every `interval` seconds on a thread of its
    own, from `start` until `stop`, and keeps each process of `sids` the first
    time it is seen. A listing that fails is recorded and the polling goes
    on; the first listing, made by `start` itself, raises instead, so an
    observer that cannot list never starts."""

    def __init__(self, list_processes: Any, sids: tuple[str, ...],
                 interval: float = OBSERVER_INTERVAL_SECONDS,
                 stop_seconds: float = OBSERVER_STOP_SECONDS) -> None:
        self._list = list_processes
        self._sids = tuple(sids)
        self._wanted = frozenset(sids)
        self._interval = interval
        self._stop_seconds = stop_seconds
        self._seen: dict[tuple[int, str, str], ObservedProcess] = {}
        self._unattributed: dict[str, None] = {}
        self._errors: list[str] = []
        self._polls = 0
        self._stopping = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> ProcessPoller:
        self._poll()
        self._thread.start()
        return self

    def stop(self) -> RunObservation:
        """Stop polling, list once more, and return what was seen."""
        self._stopping.set()
        self._thread.join(self._stop_seconds)
        if self._thread.is_alive():
            self._errors.append(f"the observer's thread had not stopped "
                                f"{self._stop_seconds} s after it was asked to")
        else:
            self._attempt()
        return RunObservation(
            sids=self._sids, interval_seconds=self._interval, polls=self._polls,
            processes=tuple(self._seen.values()), unattributed=tuple(self._unattributed),
            errors=tuple(self._errors))

    def _run(self) -> None:
        while not self._stopping.wait(self._interval):
            self._attempt()

    def _attempt(self) -> None:
        try:
            self._poll()
        except Exception as e:  # noqa: BLE001 - every failed listing is recorded
            self._errors.append(f"{type(e).__name__}: {e}")

    def _poll(self) -> None:
        rows = list(self._list())
        self._polls += 1
        for pid, owner, session, image in rows:
            if owner is None:
                if pid != 0:  # the idle process has no owner
                    self._unattributed.setdefault(f"{pid} {image}")
            elif owner in self._wanted:
                self._seen.setdefault((pid, owner, image),
                                      ObservedProcess(pid, owner, session, image))


def _close(w: Any, handle: Any) -> None:
    if handle and not w.kernel.CloseHandle(handle):
        raise w.error()


def _enable_privileges(w: Any, first: str, second: str) -> None:
    """Enable two privileges this process's token holds."""
    token = w.HANDLE()
    # TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY
    if not w.advapi.OpenProcessToken(w.kernel.GetCurrentProcess(), 0x0020 | 0x0008,
                                     w.ctypes.byref(token)):
        raise w.error()
    try:
        privileges = w.TOKEN_PRIVILEGES_2()
        privileges.PrivilegeCount = 2
        if not w.advapi.LookupPrivilegeValueW(None, first, w.ctypes.byref(privileges.Luid0)):
            raise w.error()
        if not w.advapi.LookupPrivilegeValueW(None, second, w.ctypes.byref(privileges.Luid1)):
            raise w.error()
        privileges.Attributes0 = 0x00000002  # SE_PRIVILEGE_ENABLED
        privileges.Attributes1 = 0x00000002
        w.ctypes.set_last_error(0)
        ok = w.advapi.AdjustTokenPrivileges(token, False, w.ctypes.byref(privileges), 0,
                                            None, None)
        code = w.ctypes.get_last_error()
        if not ok or code:  # ERROR_NOT_ALL_ASSIGNED is a success with a code
            raise w.error(code or None)
    finally:
        _close(w, token)


def _security_attributes(w: Any, sddl: str) -> tuple[Any, Any]:
    descriptor = w.ctypes.c_void_p()
    if not w.advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, w.ctypes.byref(descriptor), None):
        raise w.error()
    attributes = w.SECURITY_ATTRIBUTES()
    attributes.nLength = w.ctypes.sizeof(attributes)
    attributes.lpSecurityDescriptor = descriptor
    attributes.bInheritHandle = False
    return attributes, descriptor


def check_token_command_line(command_line: str) -> None:
    """Refuse, before anything is made, a command line that
    CreateProcessWithTokenW cannot take. The plan already refuses one; this
    holds for a plan built any other way."""
    problem = command_line_problem(command_line)
    if problem is not None:
        raise OSError(problem)


def grant_sddl(logon_sid: str, mask: int, creator_sid: str | None = None,
               creator_mask: int = 0) -> str:
    """A protected DACL granting `logon_sid` exactly `mask`, and no one else;
    or, with `creator_sid`, also granting that SID `creator_mask`."""
    sddl = f"D:P(A;;{mask:#x};;;{logon_sid})"
    if creator_sid is not None:
        sddl += f"(A;;{creator_mask:#x};;;{creator_sid})"
    return sddl


def _dacl_text(w: Any, descriptor: Any) -> str:
    """The DACL of `descriptor`, as SDDL."""
    text = w.ctypes.c_wchar_p()
    # SDDL_REVISION_1, DACL_SECURITY_INFORMATION
    if not w.advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor, 1, 0x00000004, w.ctypes.byref(text), None):
        raise _named("ConvertSecurityDescriptorToStringSecurityDescriptorW", w.error())
    try:
        return str(text.value)
    finally:
        w.kernel.LocalFree(text)


def _planned_dacl(w: Any, sddl: str) -> str:
    """`sddl`'s DACL as Windows writes it back, so that it compares with what
    an object reads back."""
    attributes, descriptor = _security_attributes(w, sddl)
    del attributes
    try:
        return _dacl_text(w, descriptor)
    finally:
        w.kernel.LocalFree(descriptor)


def _object_dacl(w: Any, handle: Any) -> str:
    """The DACL a station or desktop carries, as SDDL."""
    which, needed = w.DWORD(0x00000004), w.DWORD()  # DACL_SECURITY_INFORMATION
    w.user32.GetUserObjectSecurity(handle, w.ctypes.byref(which), None, 0,
                                   w.ctypes.byref(needed))
    buffer = w.ctypes.create_string_buffer(max(needed.value, 1))
    if not w.user32.GetUserObjectSecurity(handle, w.ctypes.byref(which), buffer,
                                          needed.value, w.ctypes.byref(needed)):
        raise _named("GetUserObjectSecurity", w.error())
    return _dacl_text(w, buffer)


def _named(call: str, error: OSError) -> OSError:
    """`error`, its text prefixed with the call that raised it."""
    error.strerror = f"{call}: {error.strerror}"
    return error


def _creator_logon_sid(w: Any) -> str:
    """The logon SID of this process's own token."""
    token = w.HANDLE()
    if not w.advapi.OpenProcessToken(w.kernel.GetCurrentProcess(), 0x0008,  # TOKEN_QUERY
                                     w.ctypes.byref(token)):
        raise w.error()
    try:
        logon_sid = token_facts_of(token).logon_sid
    finally:
        _close(w, token)
    if logon_sid is None:
        raise OSError("this process's token carries no logon SID")
    return logon_sid


class WindowsLaunchPlatform:
    """`LaunchPlatform` on the running Windows host."""

    def __init__(self) -> None:
        self._w = _api()

    # --- the logon ------------------------------------------------------------

    def logon(self, account: str, password: Secret) -> Logon:
        w = self._w
        domain, _, name = account.rpartition("\\")
        secret = w.ctypes.create_unicode_buffer(password.reveal())
        token = w.HANDLE()
        try:
            ok = w.advapi.LogonUserW(name, domain or ".", secret, LOGON32_LOGON_BATCH,
                                     LOGON32_PROVIDER_DEFAULT, w.ctypes.byref(token))
            code = w.ctypes.get_last_error()
        finally:
            w.ctypes.memset(secret, 0, w.ctypes.sizeof(secret))
        if not ok:
            raise w.error(code)
        return Logon(token)

    def token_facts(self, logon: Logon) -> TokenFacts:
        return token_facts_of(logon.token)

    def process_token_facts(self, process: Process) -> TokenFacts:
        """The suspended process's own token, read through its handle."""
        w = self._w
        token = w.HANDLE()
        if not w.advapi.OpenProcessToken(process.handle, 0x0008,  # TOKEN_QUERY
                                         w.ctypes.byref(token)):
            raise _named("OpenProcessToken", w.error())
        try:
            return token_facts_of(token)
        finally:
            _close(w, token)

    # --- the observer ---------------------------------------------------------

    def start_observer(self, sids: tuple[str, ...]) -> ProcessPoller:
        if not _creator_elevated(self._w):
            raise OSError("the observer needs an elevated creator: without one the "
                          "process listing leaves other accounts' processes unattributed")
        return ProcessPoller(self._list_processes, sids).start()

    def stop_observer(self, observer: ProcessPoller) -> RunObservation:
        return observer.stop()

    def _list_processes(self) -> list[Row]:
        """Every process on the host, through WTSEnumerateProcessesExW."""
        w = self._w
        level, info, count = w.DWORD(1), w.ctypes.c_void_p(), w.DWORD()
        if not w.wts.WTSEnumerateProcessesExW(None, w.ctypes.byref(level), 0xFFFFFFFE,
                                              w.ctypes.byref(info), w.ctypes.byref(count)):
            raise _named("WTSEnumerateProcessesExW", w.error())
        try:
            listed = w.ctypes.cast(info, w.ctypes.POINTER(w.WTS_PROCESS_INFO_EXW))
            rows: list[Row] = []
            for i in range(count.value):
                row = listed[i]
                image = w.ctypes.wstring_at(row.pProcessName) if row.pProcessName else ""
                owner = _sid_text(w, row.pUserSid) if row.pUserSid else None
                rows.append((int(row.ProcessId), owner, int(row.SessionId), image))
            return rows
        finally:
            w.wts.WTSFreeMemoryExW(1, info, count)  # WTSTypeProcessInfoLevel1

    def close_logon(self, logon: Logon) -> None:
        _close(self._w, logon.token)

    # --- the profile ----------------------------------------------------------

    def load_profile(self, logon: Logon, account: str) -> Any:
        w = self._w
        _enable_privileges(w, "SeBackupPrivilege", "SeRestorePrivilege")
        name = w.ctypes.create_unicode_buffer(account.rpartition("\\")[2])
        info = w.PROFILEINFOW()
        info.dwSize = w.ctypes.sizeof(info)
        info.dwFlags = 1  # PI_NOUI
        info.lpUserName = w.ctypes.cast(name, w.wintypes.LPWSTR)
        if not w.userenv.LoadUserProfileW(logon.token, w.ctypes.byref(info)):
            raise w.error()
        return info.hProfile

    def unload_profile(self, logon: Logon, profile: Any) -> None:
        w = self._w
        if not w.userenv.UnloadUserProfile(logon.token, profile):
            raise w.error()

    def delete_profile(self, user_sid: str) -> None:
        w = self._w
        if not w.userenv.DeleteProfileW(user_sid, None, None):
            code = w.ctypes.get_last_error()
            if code not in (ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND):
                raise w.error(code)

    # --- the desktop ----------------------------------------------------------

    def open_desktop(self, logon: Logon, plan: LaunchPlan, logon_sid: str) -> Desktop:
        spec = plan.desktop
        if spec.station is Station.INHERITED:
            if logon.token is not None:
                raise OSError(INHERITED_DESKTOP_REFUSED)
            return Desktop(None)
        w = self._w
        held = Desktop(None)
        try:
            if spec.station is Station.PRIVATE:
                assert spec.station_access is not None
                # Making a desktop in a station is checked against the
                # station's DACL for the caller, not against the caller's
                # handle. So the creator's logon SID is granted the station
                # too, with WRITE_DAC and READ_CONTROL (to narrow it, and to
                # read back that it was narrowed), until the desktop is made;
                # the station
                # is then narrowed to the run's logon SID alone, before
                # anything runs in it. Measured on a hosted runner: with the
                # run's logon SID alone, as the creator and as the run's
                # logon, the desktop step was refused as access denied.
                creator_access = spec.station_access | WRITE_DAC | READ_CONTROL
                attributes, descriptor = _security_attributes(
                    w, grant_sddl(logon_sid, spec.station_access,
                                  _creator_logon_sid(w), creator_access))
                try:
                    # Unnamed: a station cannot be made under a chosen name.
                    # Windows names it after the creator's logon session, and
                    # CWF_CREATE_ONLY refuses one that exists rather than
                    # share it. The creator keeps its handle until the run is
                    # torn down.
                    held.station = w.user32.CreateWindowStationW(
                        None, CWF_CREATE_ONLY, creator_access, w.ctypes.byref(attributes))
                    code = w.ctypes.get_last_error()
                finally:
                    w.kernel.LocalFree(descriptor)
                if not held.station:
                    raise _named("CreateWindowStationW", w.error(code))
                held.close_station = True
                station_name = self._object_name(held.station)
            else:
                # MAXIMUM_ALLOWED: the creator needs only to make a desktop in it.
                held.station = w.user32.OpenWindowStationW(INTERACTIVE_STATION, False,
                                                           0x02000000)
                if not held.station:
                    raise _named("OpenWindowStationW", w.error())
                held.close_station = True
                station_name = INTERACTIVE_STATION
            assert spec.desktop_name is not None and spec.desktop_access is not None
            desktop_sddl = grant_sddl(logon_sid, spec.desktop_access)
            attributes, descriptor = _security_attributes(w, desktop_sddl)
            try:
                held.desktop = self._in_station(held.station, lambda: w.user32.CreateDesktopW(
                    spec.desktop_name, None, None, 0, 0x1FF | 0x000F0000,
                    w.ctypes.byref(attributes)))
            finally:
                w.kernel.LocalFree(descriptor)
            # A desktop that already existed under the name is opened, not
            # made, and keeps its own DACL; one this run made reads back as
            # the plan's (measured).
            if _object_dacl(w, held.desktop) != _planned_dacl(w, desktop_sddl):
                raise OSError(DESKTOP_NOT_NEW)
            if spec.station is Station.PRIVATE:
                station_sddl = grant_sddl(logon_sid, spec.station_access)
                self._narrow(held.station, station_sddl)
                if _object_dacl(w, held.station) != _planned_dacl(w, station_sddl):
                    raise OSError(STATION_NOT_NARROWED)
            held.name = f"{station_name}\\{spec.desktop_name}"
            return held
        except BaseException:
            try:
                self.close_desktop(held)
            except OSError:
                pass  # the error being raised is the one to report
            raise

    def _narrow(self, station: Any, sddl: str) -> None:
        """Replace the station's DACL with the protected one `sddl` names."""
        w = self._w
        attributes, descriptor = _security_attributes(w, sddl)
        del attributes
        try:
            # DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
            which = w.DWORD(0x00000004 | 0x80000000)
            if not w.user32.SetUserObjectSecurity(station, w.ctypes.byref(which), descriptor):
                raise _named("SetUserObjectSecurity", w.error())
        finally:
            w.kernel.LocalFree(descriptor)

    def _object_name(self, handle: Any) -> str:
        w = self._w
        name, needed = w.ctypes.create_unicode_buffer(256), w.DWORD()
        if not w.user32.GetUserObjectInformationW(handle, 2, name, w.ctypes.sizeof(name),
                                                  w.ctypes.byref(needed)):  # UOI_NAME
            raise _named("GetUserObjectInformationW", w.error())
        return name.value

    def _in_station(self, station: Any, make: Any) -> Any:
        w = self._w
        previous = w.user32.GetProcessWindowStation()
        if not previous or not w.user32.SetProcessWindowStation(station):
            raise _named("SetProcessWindowStation", w.error())
        try:
            made = make()
            code = w.ctypes.get_last_error()
        finally:
            if not w.user32.SetProcessWindowStation(previous):
                # this process is left in the run's station
                raise _named("SetProcessWindowStation", w.error())
        if not made:
            raise _named("CreateDesktopW", w.error(code))
        return made

    def close_desktop(self, desktop: Desktop) -> None:
        w = self._w
        failures = []
        if desktop.desktop and not w.user32.CloseDesktop(desktop.desktop):
            failures.append(w.error())
        desktop.desktop = None
        if desktop.station and desktop.close_station and not w.user32.CloseWindowStation(
                desktop.station):
            failures.append(w.error())
        desktop.station = None
        if failures:
            raise failures[0]

    # --- the job --------------------------------------------------------------

    def create_job(self, limit_flags: int) -> Any:
        w = self._w
        job = w.kernel.CreateJobObjectW(None, None)
        if not job:
            raise w.error()
        limits = w.JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        limits.BasicLimitInformation.LimitFlags = limit_flags
        if not w.kernel.SetInformationJobObject(job, 9, w.ctypes.byref(limits),
                                                w.ctypes.sizeof(limits)):
            error = w.error()
            w.kernel.CloseHandle(job)
            raise error
        return job

    def assign(self, job: Any, process: Process) -> None:
        if not self._w.kernel.AssignProcessToJobObject(job, process.handle):
            raise self._w.error()

    def end_job(self, job: Any) -> None:
        """End every process in the job and wait until each has exited.

        TerminateJobObject returns before its processes have exited, and the
        job stops counting a process before that process has. So each process
        still in the job is opened first, and waited on after the job is ended;
        and the job is ended again until it counts none. A process this
        creator cannot open is not waited on by handle: the count still covers
        it.

        A listing that fails does not stop the job being ended: the job is
        ended and counted down all the same, and the failure is raised after,
        because then some process was waited on by the count alone."""
        w = self._w
        deadline = time.monotonic() + END_GRACE_SECONDS
        accounting = w.JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
        unlisted: OSError | None = None
        while True:
            try:
                members = self._members(job)
            except OSError as error:
                members, unlisted = [], error
            try:
                if not w.kernel.TerminateJobObject(job, 1):
                    raise w.error()
                for member in members:
                    left = max(0, int((deadline - time.monotonic()) * 1000))
                    if w.kernel.WaitForSingleObject(member, left) != 0:
                        raise OSError(f"a process of the job had not exited "
                                      f"{END_GRACE_SECONDS} s after it was ended")
            finally:
                for member in members:
                    w.kernel.CloseHandle(member)
            if not w.kernel.QueryInformationJobObject(job, 1, w.ctypes.byref(accounting),
                                                      w.ctypes.sizeof(accounting), None):
                raise w.error()
            if accounting.ActiveProcesses == 0:
                break
            if time.monotonic() >= deadline:
                raise OSError(f"{accounting.ActiveProcesses} process(es) of the job had not "
                              f"exited {END_GRACE_SECONDS} s after it was ended")
            time.sleep(0.05)
        if unlisted is not None:
            raise OSError(f"the job was ended and counts no process, but its processes "
                          f"could not all be listed to wait on each: {unlisted}")

    def _members(self, job: Any, capacity: int = 1024) -> list[Any]:
        """A waitable handle to each process now in the job that this creator
        can open, each checked to be in the job after it was opened.

        The list is read into a buffer that grows until it holds every
        process the job has, as the structure's documentation requires: a
        partial list would leave processes unwaited."""
        w = self._w
        id_size = w.ctypes.sizeof(w.ctypes.c_size_t)
        while True:
            # JOBOBJECT_BASIC_PROCESS_ID_LIST: NumberOfAssignedProcesses and
            # NumberOfProcessIdsInList, two DWORDs, then a ULONG_PTR per id.
            buffer = (w.ctypes.c_char * (8 + capacity * id_size))()
            ok = w.kernel.QueryInformationJobObject(job, 3, buffer, w.ctypes.sizeof(buffer),
                                                    None)
            if not ok and w.ctypes.get_last_error() != ERROR_MORE_DATA:
                raise w.error()
            assigned, listed = (w.DWORD * 2).from_buffer(buffer)
            if ok and listed >= assigned:
                break
            if capacity >= MAX_LISTED_PROCESSES:
                raise OSError(f"the job holds {assigned} processes, more than "
                              f"{MAX_LISTED_PROCESSES} can be listed")
            capacity = min(MAX_LISTED_PROCESSES, max(capacity * 2, assigned + 64))
        members = []
        for pid in (w.ctypes.c_size_t * listed).from_buffer(buffer, 8):
            # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
            handle = w.kernel.OpenProcess(0x00100000 | 0x1000, False, pid)
            if not handle:
                continue
            inside = w.wintypes.BOOL()
            if w.kernel.IsProcessInJob(handle, job, w.ctypes.byref(inside)) and inside.value:
                members.append(handle)
            else:
                w.kernel.CloseHandle(handle)
        return members

    def close_job(self, job: Any) -> None:
        _close(self._w, job)

    # --- the process ----------------------------------------------------------

    def create_suspended(self, logon: Logon, plan: LaunchPlan, desktop: Desktop,
                         environment_block: str) -> Process:
        return self._create(logon.token, plan, desktop, environment_block)

    def _create(self, token: Any, plan: LaunchPlan, desktop: Desktop,
                environment_block: str) -> Process:
        """Start the plan's process suspended: with `token` through
        CreateProcessWithTokenW, or, with None, as this process's own user
        through CreateProcessW (the harness's path, which needs no privilege)."""
        if token is not None:
            check_token_command_line(plan.command_line)
            if desktop.name is None:
                raise OSError(INHERITED_DESKTOP_REFUSED)
        w = self._w
        ends: list[Any] = []
        try:
            stdin_r, stdin_w = self._pipe()
            ends += [stdin_r, stdin_w]
            out_r, out_w = self._pipe()
            ends += [out_r, out_w]
            err_r, err_w = self._pipe()
            ends += [err_r, err_w]
            self._keep(stdin_w, out_r, err_r)
            info = w.STARTUPINFOW()
            info.cb = w.ctypes.sizeof(info)
            desktop_name = (w.ctypes.create_unicode_buffer(desktop.name)
                            if desktop.name is not None else None)
            if desktop_name is not None:
                info.lpDesktop = w.ctypes.cast(desktop_name, w.wintypes.LPWSTR)
            info.dwFlags = 0x00000100  # STARTF_USESTDHANDLES
            info.hStdInput, info.hStdOutput, info.hStdError = stdin_r, out_w, err_w
            command = w.ctypes.create_unicode_buffer(plan.command_line)
            encoded = environment_block.encode("utf-16-le")
            block = (w.ctypes.c_char * len(encoded)).from_buffer_copy(encoded)
            del encoded
            created = w.PROCESS_INFORMATION()
            if token is None:
                ok = w.kernel.CreateProcessW(plan.executable, command, None, None, True,
                                             plan.creation_flags, block,
                                             plan.working_directory, w.ctypes.byref(info),
                                             w.ctypes.byref(created))
            else:
                ok = w.advapi.CreateProcessWithTokenW(token, 0, plan.executable, command,
                                                      plan.creation_flags, block,
                                                      plan.working_directory,
                                                      w.ctypes.byref(info),
                                                      w.ctypes.byref(created))
            w.ctypes.memset(block, 0, w.ctypes.sizeof(block))
            if not ok:
                raise w.error()
        except BaseException:
            for end in ends:
                w.kernel.CloseHandle(end)
            raise
        # The child holds its own copies; ours of its ends are closed so that
        # the pipes end when it and its descendants do.
        for end in (stdin_r, out_w, err_w, stdin_w):
            w.kernel.CloseHandle(end)
        process = Process(created.hProcess, created.hThread, created.dwProcessId,
                          read_ends=[out_r, err_r])
        for name, end in (("stdout", out_r), ("stderr", err_r)):
            process.out[name] = bytearray()
            reader = threading.Thread(target=self._drain, args=(end, process, name),
                                      daemon=True)
            reader.start()
            process.readers.append(reader)
        return process

    def _pipe(self) -> tuple[Any, Any]:
        w = self._w
        attributes = w.SECURITY_ATTRIBUTES()
        attributes.nLength = w.ctypes.sizeof(attributes)
        attributes.bInheritHandle = True
        read, write = w.HANDLE(), w.HANDLE()
        if not w.kernel.CreatePipe(w.ctypes.byref(read), w.ctypes.byref(write),
                                   w.ctypes.byref(attributes), 0):
            raise w.error()
        return read.value, write.value

    def _keep(self, *handles: Any) -> None:
        """Make this process's own ends of the pipes uninheritable."""
        w = self._w
        for handle in handles:
            if not w.kernel.SetHandleInformation(handle, 1, 0):  # HANDLE_FLAG_INHERIT
                raise w.error()

    def _drain(self, end: Any, process: Process, name: str) -> None:
        w = self._w
        chunk = w.ctypes.create_string_buffer(65536)
        got = w.DWORD()
        sink = process.out[name]
        while w.kernel.ReadFile(end, chunk, len(chunk), w.ctypes.byref(got), None):
            if not got.value:
                break
            room = MAX_CAPTURE_BYTES - len(sink)
            if got.value > room:
                process.truncated[0] = True
            sink += chunk.raw[:max(0, min(room, got.value))]

    def resume(self, process: Process) -> None:
        if self._w.kernel.ResumeThread(process.thread) == 0xFFFFFFFF:
            raise self._w.error()

    def wait(self, process: Process, timeout_seconds: int) -> int | None:
        w = self._w
        result = w.kernel.WaitForSingleObject(process.handle, timeout_seconds * 1000)
        if result == WAIT_TIMEOUT:
            return None
        if result != 0:
            raise w.error()
        code = w.DWORD()
        if not w.kernel.GetExitCodeProcess(process.handle, w.ctypes.byref(code)):
            raise w.error()
        return int(code.value)

    def output(self, process: Process) -> Captured:
        for reader in process.readers:
            reader.join(OUTPUT_GRACE_SECONDS)
        if any(reader.is_alive() for reader in process.readers):
            raise OSError("the output is still held open after the job ended: a process "
                          "outside the job holds it")
        return Captured(bytes(process.out.get("stdout", b"")),
                        bytes(process.out.get("stderr", b"")), process.truncated[0])

    def end_process(self, process: Process) -> None:
        """End the process unless it has exited. Whether it has is its
        handle's signaled state: its exit code cannot say, because a process
        may itself exit with STILL_ACTIVE's value, 259."""
        w = self._w
        state = w.kernel.WaitForSingleObject(process.handle, 0)
        if state == 0:
            return
        if state != WAIT_TIMEOUT:
            raise w.error()
        if not w.kernel.TerminateProcess(process.handle, 1):
            raise w.error()
        result = w.kernel.WaitForSingleObject(process.handle, END_GRACE_SECONDS * 1000)
        if result == WAIT_TIMEOUT:
            raise OSError(f"the process had not exited {END_GRACE_SECONDS} s after it "
                          "was ended")
        if result != 0:
            raise w.error()

    def close_process(self, process: Process) -> None:
        w = self._w
        failures = []
        for handle in (process.thread, process.handle, *process.read_ends):
            if handle and not w.kernel.CloseHandle(handle):
                failures.append(w.error())
        process.thread = process.handle = None
        process.read_ends = []
        if failures:
            raise failures[0]
