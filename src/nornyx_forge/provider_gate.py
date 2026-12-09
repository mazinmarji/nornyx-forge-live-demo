"""An opt-in way to start a provider through a hash-pinned run-act gate.

WHAT THIS IS. The two worker adapters, `claude_worker` and `codex_worker`,
start their provider CLI directly. Each now takes an optional `launch`. With
`launch=None`, the default, nothing in this module runs and the worker starts
its provider exactly as before: the same argument vector, the same
`_provider_env()` environment, the same working directory, timeout and
capture. With a `GateLaunch`, the worker builds the same argument vector it
always builds and hands it here, and this module starts Windows PowerShell 5.1
on a gate script instead, with exactly this vector:

    <system directory>\\WindowsPowerShell\\v1.0\\powershell.exe
        -NoProfile -NonInteractive -ExecutionPolicy <policy>
        -Command <the command below, as one argument>

and that command:

    $ErrorActionPreference = 'Stop';
    & '<gate script>' -Action Run -AuthorizedSha256 '<PINNED_RUN_ACT_SHA256>'
        -Role '<role>' -ProviderExe '<provider executable>'
        -ProviderArgs ([string[]]@('<argument 1>', '<argument 2>', ...));
    exit $LASTEXITCODE

`-ProviderArgs` is an ARRAY, one element per argument the worker built after
the executable, because the gate hands the provider an argument vector, not a
command line. Every value is a PowerShell single-quoted literal: inside one,
the only special characters are PowerShell's single quotes (U+0027, U+2018,
U+2019, U+201A, U+201B), each of which is doubled, so nothing in a value is
ever parsed -- a value beginning with a dash is not a parameter name, and one
ending in whitespace keeps it. An array cannot be passed through `-File`:
measured on Windows PowerShell 5.1, values after `-ProviderArgs` bind to the
next positional parameters, and a comma list arrives as one string. Hence a
command.

The command is ONE argument, quoted by the Windows command-line convention
(`subprocess.list2cmdline`, which is what `CreateProcess` receives), and
powershell.exe reverses that quoting: measured on Windows PowerShell 5.1 for
every case in this module's tests, double quotes, backslashes before them,
smart double quotes and backslashes at a value's end included. It is not
`-EncodedCommand`. That carries the same command as base64 of its UTF-16LE
bytes, 8/3 characters of the line per UTF-16 unit, so a goal the Provider
Contract accepts -- 8000 characters, each of which may be two units -- would
not fit Windows' bound.

The command stops at its first error and exits with the script's own status,
so a script PowerShell will not run (its execution policy refuses it, or it
is not there) exits 1, which is none of the gate's codes, rather than 0.

THE CREDENTIAL'S CHANNEL. The gate reads the run's credential from its own
standard input, one line, and refuses a console there. This module holds no
credential and reads none: it hands the gate its OWN standard input,
descriptor 0, unread, and refuses before any process unless that input is a
pipe. A console would echo what is typed into a stream read, a file would hold
the credential at rest, and the NUL device carries nothing; `GetFileType`
reports a console and the NUL device as character devices and a file as a
disk file, so only a pipe passes. What the pipe carries is the caller's. The
gate's output streams are this process's, and nothing is captured.

WHAT IS REFUSED, AND WHEN. Every refusal below is decided before any process
exists, and each is reported as a `WorkerResult` in the Provider Contract's
`error` class (`REFUSED_BEFORE_START_RETURNCODE`), never as an exception:

  * a `launch` that is not a `GateLaunch`;
  * a host with no Windows system directory (the gate is Windows-only);
  * an execution policy outside PowerShell's own names, a role that is not a
    short identifier, a gate script that is not absolute by this host's rules
    (it is opened here) or a provider executable that is not an absolute
    Windows path (it is only named to the gate), or either holding a NUL or a
    double quote;
  * a worker whose executable is not the gate's provider executable, so the
    recorded command and the process the gate starts name one file;
  * an argument holding a NUL, which no process's command line can hold, or
    any value holding a lone surrogate, which is not text;
  * a command line longer than Windows accepts (32767 UTF-16 code units,
    terminator included). A character of a value costs at most two units of
    the line: one outside the Basic Multilingual Plane is two, a single quote
    is doubled, and a double quote, with any backslashes before it, is
    escaped by the command-line convention. So a goal at the Provider
    Contract's ceiling of 8000 characters fits whatever it holds;
  * a standard input that is not a pipe (above);
  * a gate script whose bytes do not have the SHA-256 `PINNED_RUN_ACT_SHA256`,
    or that cannot be read as one regular file.

THE HASH AND THE START ARE ONE HOLD. On Windows the script is opened once,
with a share mode that admits other readers and refuses writers, renames and
deletion; its bytes are read and hashed through that handle, and the handle is
held until the gate process has exited. So the file PowerShell opens by path
is the file hashed, unless a directory on its path is replaced -- that is not
closed here. The gate also checks its own SHA-256 against `-AuthorizedSha256`,
which is the pin. Off Windows the read is one `O_NOFOLLOW` descriptor checked
as a regular file; nothing is started there, because there is no system
directory.

WHAT THE GATE PROCESS GETS. Only `-Action Run`: nothing here can spell
another action, a `-NoCredential`, a step or a confirmation, since every value
from outside is inside a literal. The environment is CONSTRUCTED, not filtered
-- `SystemRoot`, `windir`, `ComSpec` and `PATH` derived from the system
directory, plus the fixed names in `GATE_ENVIRONMENT_INHERITED` copied when
present. No `FORGE_*` variable, no provider key and no provider home variable
can pass, because none is named. There is NO timeout: the worker's
`timeout_seconds` does not apply on this path, because killing the gate
mid-cycle would leave its cycle open. PowerShell is started by its absolute
path under the system directory the operating system reports
(`GetSystemDirectoryW`), never through PATH and never from `SystemRoot`.

WHAT IS NOT CLAIMED. Nothing here establishes how the gate logs the provider
on, that the provider is separated from Forge, or that any provider is
eligible: eligibility is decided by the Provider Contract's own table, which
this module neither reads nor changes. Passing this module's checks means only
that the gate script's bytes are the pinned bytes, the vector is the
documented one, and the gate's standard input is a pipe this module did not
read.

WHAT THIS PATH CANNOT DO YET. The gate gives the provider its own fresh run
directory, not Forge's workspace, and releases what the provider produced only
after later actions this module never takes. So no provider output reaches the
worker's workspace, and a gate run is NEVER reported as a successful worker
run: `success` is False for every exit code. The gate's own status is named
in the output ("The gate exited N", with its meaning from
`GATE_EXIT_MEANINGS`), and the result's returncode is always
`GATE_RAN_RETURNCODE`, whatever the gate exited: a gate status of 124 or 127
passed through would read as a timeout or an absent executable, and neither
is true here, so every gate exit is classified `error`. Handing the
workspace in and the output back is a separate decision.

A START FAILURE IS NOT AN ABSENT EXECUTABLE. If Windows PowerShell cannot be
started, the result is `unavailable` (127) only when the operating system
reports the file not found (`FileNotFoundError`, Windows error 2 or 3);
every other start failure -- an over-long command line (Windows error 206)
among them -- is Forge's refusal before start (`REFUSED_BEFORE_START_RETURNCODE`)
with the operating system's words. The length preflight counts the command
line in UTF-16 code units, as `CreateProcessW` does.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import PurePath, PureWindowsPath
from typing import Any

from .models import WorkerResult


class LaunchVia(str, Enum):
    """How a worker starts its provider. `direct` is today's path and the
    default; `d3g_gate` is the opt-in path through the run-act gate, the gate
    this module pins."""

    DIRECT = "direct"
    D3G_GATE = "d3g_gate"


#: The SHA-256 of the only gate script this path will start, lower-case hex.
#: Not configurable: a caller names WHERE the script is, never which bytes are
#: acceptable. The same value is passed to the gate as `-AuthorizedSha256`.
PINNED_RUN_ACT_SHA256 = "2b788b7d7bf0d2a9b36175d128c077f4bcf526d99501888a31ce5dfc130034b3"

#: The gate's exit codes and what each means. Every one of them is reported
#: with `success=False`: see the module docstring.
GATE_EXIT_MEANINGS: Mapping[int, str] = {
    0: ("the gate completed its Run action and holds the cycle, waiting for "
        "the run's credential to be invalidated; nothing was released"),
    10: "the gate refused before opening a cycle; nothing was changed",
    20: ("the gate failed with its cycle open; the cycle stays open and the "
         "next run is refused until it is completed or closed"),
}

#: Forge's refusal before any process exists. Equal to both workers'
#: MALFORMED_INVOCATION_RETURNCODE (a test holds the three equal) and distinct
#: from every gate exit code, so a refusal by Forge cannot read as the gate's.
REFUSED_BEFORE_START_RETURNCODE = 2

#: Windows PowerShell is not where the system directory says: the operating
#: system reported the file not found. The workers' value for an absent
#: executable, used for nothing else here.
NOT_STARTED_RETURNCODE = 127

#: The returncode of EVERY result whose gate process ran, whatever it exited.
#: Not 0, 124 or 127, so `classify_result` reads it as `error`; distinct from
#: the refusal's 2. The gate's own status is in the output.
GATE_RAN_RETURNCODE = 3

#: The Windows errors that mean the file to start was not found.
_FILE_NOT_FOUND_WINERRORS = (2, 3)

#: PowerShell's own execution-policy names. The value is one argument either
#: way; the list keeps it from being anything but a policy.
EXECUTION_POLICIES = frozenset({
    "AllSigned", "Bypass", "Default", "RemoteSigned", "Restricted", "Undefined",
    "Unrestricted",
})

#: The variables copied from Forge's environment, when present, by name
#: (compared without regard to case, as Windows compares them). Nothing else
#: is copied: no FORGE_* variable, no provider key, no provider home.
GATE_ENVIRONMENT_INHERITED = (
    "SystemDrive", "TEMP", "TMP", "USERPROFILE", "USERNAME", "USERDOMAIN",
    "COMPUTERNAME", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "OS",
    "PATHEXT", "ALLUSERSPROFILE", "ProgramData", "ProgramFiles",
    "CommonProgramFiles", "APPDATA", "LOCALAPPDATA",
)

#: The longest command line Windows accepts, terminator included; the
#: workers' WINDOWS_COMMAND_LINE_LIMIT (a test holds them equal).
WINDOWS_COMMAND_LINE_LIMIT = 32767

#: The characters PowerShell reads as a single quote. Inside a single-quoted
#: string each one ends the string, and each one doubled is itself once; no
#: other character is special there.
POWERSHELL_SINGLE_QUOTES = "'\u2018\u2019\u201a\u201b"

#: The Windows file type of a pipe (`GetFileType`): an anonymous or named pipe.
_FILE_TYPE_PIPE = 3

_ROLE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")


@dataclass(frozen=True)
class GateLaunch:
    """Where the gate is, and what it is asked to start. Validated when used,
    not when built, so a bad value is a refusal the worker reports."""

    gate_script: str
    provider_exe: str
    role: str
    execution_policy: str

    @property
    def via(self) -> LaunchVia:
        return LaunchVia.D3G_GATE


def powershell_literal(text: str) -> str:
    """`text` as a PowerShell single-quoted string: every single-quote
    character doubled, nothing else changed. Nothing inside it is parsed."""
    return "'" + "".join(c + c if c in POWERSHELL_SINGLE_QUOTES else c for c in text) + "'"


def build_gate_command(launch: GateLaunch, worker_args: Sequence[str]) -> str:
    """The PowerShell command the vector carries. Every value is one literal;
    the worker's arguments are the elements of one `[string[]]`."""
    elements = ", ".join(powershell_literal(arg) for arg in worker_args)
    return (
        "$ErrorActionPreference = 'Stop'; "
        f"& {powershell_literal(launch.gate_script)} -Action Run"
        f" -AuthorizedSha256 {powershell_literal(PINNED_RUN_ACT_SHA256)}"
        f" -Role {powershell_literal(launch.role)}"
        f" -ProviderExe {powershell_literal(launch.provider_exe)}"
        f" -ProviderArgs ([string[]]@({elements})); exit $LASTEXITCODE"
    )


def build_gate_argv(launch: GateLaunch, worker_args: Sequence[str], *,
                    system_dir: str) -> tuple[str, ...]:
    """The exact vector this module starts. Builds; refuses nothing. Every
    value must already be text (`_arguments_problem`), or encoding raises."""
    command = build_gate_command(launch, worker_args)
    return (
        str(PureWindowsPath(system_dir, "WindowsPowerShell", "v1.0", "powershell.exe")),
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy", launch.execution_policy,
        "-Command", command,
    )


def build_gate_environment(environ: Mapping[str, str], *, system_dir: str) -> dict[str, str]:
    """The gate process's whole environment: constructed, never filtered."""
    system = PureWindowsPath(system_dir)
    folded = {key.casefold(): value for key, value in environ.items()}
    env = {name: folded[name.casefold()] for name in GATE_ENVIRONMENT_INHERITED
           if name.casefold() in folded}
    env["SystemRoot"] = str(system.parent)
    env["windir"] = str(system.parent)
    env["ComSpec"] = str(system / "cmd.exe")
    env["PATH"] = ";".join((str(system), str(system.parent), str(system / "Wbem"),
                            str(system / "WindowsPowerShell" / "v1.0")))
    return env


def launch_through_gate(launch: Any, command: Sequence[str], *, role: str, goal: str,
                        worker: str) -> WorkerResult:
    """Start `command`'s provider through the gate, or refuse before starting.

    `command` is the worker's whole vector, executable first. The defaults
    are resolved here, at call time, so nothing a caller passes can replace
    the input check, the system directory, the script read or the runner."""
    return _launch(launch, command, role=role, goal=goal, worker=worker,
                   system_directory=_system_directory, input_is_pipe=_input_is_pipe,
                   read_script=_read_script, runner=_run_with_standard_input,
                   environ=os.environ)


def _launch(launch: Any, command: Sequence[str], *, role: str, goal: str, worker: str,
            system_directory: Callable[[], str | None], input_is_pipe: Callable[[], bool],
            read_script: Callable[[str], tuple[bytes, Callable[[], None]]],
            runner: Callable[[tuple[str, ...], dict[str, str], str], int],
            environ: Mapping[str, str]) -> WorkerResult:
    def refuse(reason: str, argv: tuple[str, ...] = ()) -> WorkerResult:
        return WorkerResult(
            role=role, goal=goal, success=False,
            output=f"{worker} gate launch refused before any process started: {reason}",
            command=argv, returncode=REFUSED_BEFORE_START_RETURNCODE)

    if not isinstance(launch, GateLaunch):
        return refuse(f"launch is {type(launch).__name__}, not a GateLaunch")
    system_dir = system_directory()
    if not system_dir:
        return refuse("this host reports no Windows system directory; the gate runs only on Windows")
    problem = _field_problem(launch, command) or _arguments_problem(launch, command)
    if problem:
        return refuse(problem)
    argv = build_gate_argv(launch, command[1:], system_dir=system_dir)
    problem = _argv_problem(argv)
    if problem:
        return refuse(problem, argv)
    if not input_is_pipe():
        return refuse("this process's standard input is not a pipe, and the gate reads the "
                      "run's credential from it: a console would echo it, a file would hold "
                      "it, and the NUL device carries none", argv)
    try:
        data, release = read_script(launch.gate_script)
    except OSError as exc:
        return refuse(f"the gate script could not be read as one regular file: {exc}", argv)
    try:
        digest = hashlib.sha256(data).hexdigest()
        if digest != PINNED_RUN_ACT_SHA256:
            return refuse(f"the gate script's SHA-256 is {digest}, not the pinned "
                          f"{PINNED_RUN_ACT_SHA256}", argv)
        env = build_gate_environment(environ, system_dir=system_dir)
        try:
            returncode = runner(argv, env, system_dir)
        except ValueError as exc:
            return refuse(f"the vector could not be formed: {exc}", argv)
        except OSError as exc:
            if _file_not_found(exc):
                return WorkerResult(
                    role=role, goal=goal, success=False,
                    output=(f"{worker} gate launch could not start Windows PowerShell: "
                            f"the operating system reports it not found at {argv[0]}: {exc}"),
                    command=argv, returncode=NOT_STARTED_RETURNCODE)
            return refuse(f"the operating system refused to start Windows PowerShell: {exc}",
                          argv)
    finally:
        release()
    meaning = GATE_EXIT_MEANINGS.get(
        returncode, "that is not one of the gate's exit codes (0, 10, 20)")
    return WorkerResult(
        role=role, goal=goal, success=False,
        output=(f"{worker} started through the run-act gate (-Action Run). The gate "
                f"exited {returncode}: {meaning}. No provider output reaches the "
                "workspace on this path, so this is not a successful worker run. "
                f"The returncode is {GATE_RAN_RETURNCODE}, Forge's code for a gate "
                "run, whatever the gate exited."),
        command=argv, returncode=GATE_RAN_RETURNCODE)


def _file_not_found(exc: OSError) -> bool:
    """Whether a start failure means the file to start does not exist: a
    `FileNotFoundError` whose Windows error, when there is one, is 2 or 3.
    CPython raises `FileNotFoundError` for Windows error 206 too (an
    over-long command line), which is not an absent file."""
    if not isinstance(exc, FileNotFoundError):
        return False
    winerror = getattr(exc, "winerror", None)
    return winerror is None or winerror in _FILE_NOT_FOUND_WINERRORS


def _command_line_units(argv: Sequence[str]) -> int:
    """The command line `CreateProcessW` receives, in UTF-16 code units, with
    its terminator: what its 32767 bound counts. A character outside the Basic
    Multilingual Plane is two units; `surrogatepass` counts a lone surrogate
    as the one unit it is."""
    line = subprocess.list2cmdline(list(argv))
    return len(line.encode("utf-16-le", "surrogatepass")) // 2 + 1


def _field_problem(launch: GateLaunch, command: Sequence[str]) -> str | None:
    fields = (("gate_script", launch.gate_script), ("provider_exe", launch.provider_exe),
              ("role", launch.role), ("execution_policy", launch.execution_policy))
    for name, value in fields:
        if not isinstance(value, str):
            return f"{name} is not a string"
    if launch.execution_policy not in EXECUTION_POLICIES:
        return f"execution policy {launch.execution_policy!r} is not one of PowerShell's"
    if not _ROLE.fullmatch(launch.role):
        return f"role {launch.role!r} is not a letter followed by up to 63 letters, digits or underscores"
    # The script is opened HERE, so it is absolute by this host's rules; the
    # executable is only named to the gate, which runs on Windows.
    paths = (("gate_script", launch.gate_script, PurePath(launch.gate_script)),
             ("provider_exe", launch.provider_exe, PureWindowsPath(launch.provider_exe)))
    for name, value, path in paths:
        if "\0" in value or '"' in value or not path.is_absolute():
            return f"{name} {value!r} is not an absolute path without a NUL or a quote"
    if isinstance(command, str) or not all(isinstance(item, str) for item in command):
        return "the worker's vector is not a sequence of strings"
    if not command or command[0] != launch.provider_exe:
        first = command[0] if command else None
        return (f"the worker's executable {first!r} is not the gate's provider "
                f"executable {launch.provider_exe!r}")
    return None


def _arguments_problem(launch: GateLaunch, command: Sequence[str]) -> str | None:
    """What the command line cannot carry: a NUL, which no process's
    command line holds, and a lone surrogate, which is not text."""
    if any("\0" in item for item in command[1:]):
        return "an argument holds a NUL"
    for item in (launch.gate_script, launch.provider_exe, *command[1:]):
        try:
            item.encode("utf-8")
        except UnicodeEncodeError:
            return (f"{item[:40]!r}... holds a lone surrogate, which is not text and "
                    "cannot be carried")
    return None


def _argv_problem(argv: tuple[str, ...]) -> str | None:
    length = _command_line_units(argv)
    if length > WINDOWS_COMMAND_LINE_LIMIT:
        return (f"the command line is {length} UTF-16 code units with its terminator, "
                f"over Windows' {WINDOWS_COMMAND_LINE_LIMIT}")
    return None


def _system_directory() -> str | None:
    """The system directory the operating system reports, or None off Windows.
    Read with `GetSystemDirectoryW`, so no environment variable moves it."""
    if os.name != "nt":
        return None
    import ctypes  # noqa: PLC0415 - Windows only

    buffer = ctypes.create_unicode_buffer(32768)
    length = ctypes.WinDLL("kernel32", use_last_error=True).GetSystemDirectoryW(buffer, 32768)
    if length <= 0 or length >= 32768:
        return None
    return buffer.value


def _input_is_pipe() -> bool:
    """Whether this process's standard input is a pipe, the one channel the
    gate takes its credential from. `GetFileType` answers from the handle: a
    console and the NUL device are character devices and a file is a disk
    file, so none of them passes. False off Windows."""
    if os.name != "nt":
        return False
    import ctypes  # noqa: PLC0415 - Windows only
    from ctypes import wintypes  # noqa: PLC0415

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetStdHandle.restype = wintypes.HANDLE
    kernel32.GetStdHandle.argtypes = (wintypes.DWORD,)
    kernel32.GetFileType.restype = wintypes.DWORD
    kernel32.GetFileType.argtypes = (wintypes.HANDLE,)
    handle = kernel32.GetStdHandle(wintypes.DWORD(-10 & 0xFFFFFFFF))  # STD_INPUT_HANDLE
    if not handle or handle == wintypes.HANDLE(-1).value:
        return False
    return kernel32.GetFileType(handle) == _FILE_TYPE_PIPE


#: The most a gate script may be; larger is not the pinned file.
_SCRIPT_READ_LIMIT = 16 * 1024 * 1024


def _read_script(path: str) -> tuple[bytes, Callable[[], None]]:
    """The script's bytes through ONE handle, and the call that releases it.

    On Windows the handle refuses other writers, renames and deletion while it
    is held, and it is held until the gate has exited. Elsewhere the read is
    one `O_NOFOLLOW` descriptor checked as a regular file. Raises OSError."""
    if os.name == "nt":
        return _read_script_windows(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError(f"{path!r} is not a regular file")
        data = _read_bounded(descriptor)
    finally:
        os.close(descriptor)
    return data, lambda: None


def _read_bounded(descriptor: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(descriptor, 1 << 20)
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > _SCRIPT_READ_LIMIT:
            raise OSError("the gate script is larger than any script this path starts")
        chunks.append(chunk)


def _read_script_windows(path: str) -> tuple[bytes, Callable[[], None]]:
    import ctypes  # noqa: PLC0415 - Windows only
    import msvcrt  # noqa: PLC0415
    from ctypes import wintypes  # noqa: PLC0415

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                     wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD,
                                     wintypes.HANDLE)
    generic_read, file_share_read, open_existing = 0x80000000, 0x00000001, 3
    file_attribute_normal, open_reparse_point = 0x80, 0x00200000
    handle = kernel32.CreateFileW(path, generic_read, file_share_read, None, open_existing,
                                  file_attribute_normal | open_reparse_point, None)
    if handle is None or handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY)
    except BaseException:
        kernel32.CloseHandle(wintypes.HANDLE(handle))
        raise
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_reparse_tag", 0):
            raise OSError(f"{path!r} is not a regular file")
        data = _read_bounded(descriptor)
    except BaseException:
        os.close(descriptor)
        raise
    return data, lambda: os.close(descriptor)


def _run_with_standard_input(argv: tuple[str, ...], env: dict[str, str], cwd: str) -> int:
    """Start the gate with this process's standard input -- descriptor 0,
    handed on unread -- and its output streams, wait for it with no capture
    and no timeout, and return its exit code."""
    return subprocess.run(argv, env=env, cwd=cwd, stdin=0, check=False).returncode  # noqa: S603
