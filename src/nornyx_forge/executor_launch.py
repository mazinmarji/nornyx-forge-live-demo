"""The launch plan: one start of a runner's first process, decided as data.

WHAT THIS IS. Given an admitted executor contract and one run's inputs, a
plan fixes everything the start decides before anything starts: the runner
and the account SID its logon must yield, the executable and its command line,
the working directory, the environment block, the desktop the process gets,
the creation flags and the job's limits. It also judges the logon's token and
searches captured output for a secret. `executor_launcher.launch` carries a
plan out on a platform. This module starts nothing and reads nothing from the
host.

THE ENVIRONMENT IS CONSTRUCTED, NEVER INHERITED. The block holds exactly the
contract's environment names, each with a value the run supplies, and nothing
else: no variable of the creator's environment reaches the process. A name
the contract lists and the run does not supply refuses, and so does one the
run supplies and the contract does not list. The block is sorted the way
Windows sorts one: by name, without regard to case.

A SECRET IS A VALUE, NOT A NAME. The run wraps each value it must not disclose
(the provider's key, say) in `Secret`. A plan's document shows that name with
its value withheld, and so does every record made from it. The value is
revealed in one place only, `LaunchPlan.environment_block`, which the
launcher hands to the start of that one process and to nothing else.

THE DESKTOP FOLLOWS THE CONTRACT'S POLICY (`DesktopPlan`):
  null              no station or desktop named: the process inherits its
                    creator's;
  private station   a station and its one desktop, both made for this run;
  per-run desktop   a desktop made for this run in the interactive station,
                    which the plan names and does not change.
A created object grants the run's logon SID `RUN_DESKTOP_ACCESS` or
`RUN_STATION_ACCESS`, and nothing else. Which policy works in which context is
measured, not argued: the contract may name only a policy that passed.

THE TOKEN IS JUDGED BEFORE IT IS USED (`judge_token`), by one judgement for
the logon's token and for the process's. A token passes only if it belongs to
the runner's SID; is a batch logon and not an interactive one; carries a logon
SID; is below High integrity; is not elevated; has the default elevation type
and no linked token, as a structurally non-administrator account's token has;
and holds Administrators, if at all, deny-only and not enabled, judged from
every group's attributes and not from the enabled groups alone. A fact the
platform did not read is None, and None never passes. The token's Windows
session is read and recorded, and a token whose session was not read is
refused; which sessions are acceptable is not fixed here, so no session
value is judged. The logon's token is
judged before a profile, a desktop or a process exists; the process's own
token is judged once the process exists, suspended, and before it is resumed,
and must also be the judged logon's (`judge_process_token`).

THE OBSERVED SIDS. A plan names the SIDs whose processes are recorded while
the run lasts: the runner's and every sandbox account's of the contract
(`observed_sids`). Codex's sandbox starts its commands under its own accounts,
in logons it makes itself, outside the job; they are seen, not judged.

THE START IS SUSPENDED, IN A JOB. The process is created suspended
(`CREATION_FLAGS`), put in a job that kills every process in it when the
job's last handle closes and that permits no breakaway (`JOB_LIMIT_FLAGS`),
and only then resumed. A process a service starts on the run's behalf, such
as the secondary logon service's, is not in that job; seeing those is the
process observer's work, not the job's.

WHAT A PLAN DOES NOT ESTABLISH. That the host matches the contract (the
preflight's work), that the start is authorized, or any confinement property.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from nornyx_forge.executor_contract import (
    ADMINISTRATORS_SID,
    DesktopPolicy,
    ExecutorContract,
    Kind,
    Role,
    StateClass,
)

SCHEMA = "nornyx.forge.executor_launch_plan.v2"

#: The logon-type SIDs a token carries: S-1-5-3 for a batch logon, S-1-5-4
#: for an interactive one.
BATCH_LOGON_SID = "S-1-5-3"
INTERACTIVE_LOGON_SID = "S-1-5-4"

#: A group's attribute bits, as TOKEN_GROUPS carries them.
SE_GROUP_ENABLED = 0x00000004
SE_GROUP_USE_FOR_DENY_ONLY = 0x00000010

#: The mandatory label's relative identifier at High integrity (S-1-16-12288).
#: A token at it or above is refused.
SECURITY_MANDATORY_HIGH_RID = 0x3000

#: TOKEN_ELEVATION_TYPE: 1 is the default type, which a token without a
#: linked token has; 2 (full) and 3 (limited) are the two halves of an
#: administrator's split token. Only the default type is accepted.
TOKEN_ELEVATION_TYPE_DEFAULT = 1
ACCEPTABLE_ELEVATION_TYPES = frozenset({TOKEN_ELEVATION_TYPE_DEFAULT})

#: CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW. The
#: process is created suspended so that it is in its job before its first
#: instruction; its environment block is UTF-16; it gets a console with no
#: window, which the console programs it starts inherit instead of each
#: opening one of their own.
CREATE_SUSPENDED = 0x00000004
CREATE_UNICODE_ENVIRONMENT = 0x00000400
CREATE_NO_WINDOW = 0x08000000
CREATION_FLAGS = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW

#: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION.
#: Neither breakaway limit is set (JOB_OBJECT_LIMIT_BREAKAWAY_OK 0x800,
#: JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK 0x1000), so no process of the job can
#: start one outside it.
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
JOB_BREAKAWAY_LIMITS = 0x00000800 | 0x00001000
JOB_LIMIT_FLAGS = (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                   | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION)

#: What the run's logon SID is granted on a desktop made for the run:
#: DESKTOP_READOBJECTS, _CREATEWINDOW, _CREATEMENU, _ENUMERATE and
#: _WRITEOBJECTS (0x01 | 0x02 | 0x04 | 0x40 | 0x80). Not hook control, journal
#: record or playback, which observe or inject input, nor switching the input
#: desktop. Desktop rights run from 0x001 to 0x100, so all of them is 0x1ff.
#: 0x37f is the window-station mask: on a desktop it misses _WRITEOBJECTS and
#: sets an undefined bit, and a process on such a desktop in the interactive
#: station fails to initialise user32 (measured: "An internal error occurred").
RUN_DESKTOP_ACCESS = 0x00C7
#: What it is granted on a station made for the run: the nine
#: window-station-specific rights, from enumerating desktops through reading
#: the screen (0x37f), and READ_CONTROL. The station is the run's own; nothing
#: else is on it. Measured on a hosted runner, as a separate account with a
#: batch logon in the creator's own session: with 0x37f alone the process
#: started and user32 failed to initialise ("A dynamic link library (DLL)
#: initialization routine failed"); with READ_CONTROL added it initialised,
#: as it did with every standard right. A process of the station's owner gets
#: READ_CONTROL implicitly, which is why 0x37f alone ran as the creator. The
#: desktop needs no READ_CONTROL (measured: with the owner's implicit rights
#: cancelled, user32 initialises on a desktop granting 0xc7 alone).
RUN_STATION_ACCESS = 0x0002037F

#: The longest command line a run may have, in UTF-16 code units, its NUL
#: excluded. A runner's process is started under its own token, through
#: CreateProcessWithTokenW, whose documentation limits the command line to
#: 1024 characters: wide characters, so a character outside the Basic
#: Multilingual Plane takes two. 1023 fits that limit whether or not it
#: counts the NUL. CreateProcess's own limit, 32766, is not the one that
#: applies.
MAX_COMMAND_LINE = 1_023


def command_line_units(command_line: str) -> int:
    """The UTF-16 code units `command_line` takes as a wide string: Python's
    len() counts a character outside the Basic Multilingual Plane as one,
    and Windows as two."""
    return len(command_line.encode("utf-16-le", "surrogatepass")) // 2


def command_line_problem(command_line: str) -> str | None:
    """Why the token start cannot take `command_line`, or None if it can."""
    units = command_line_units(command_line)
    if units > MAX_COMMAND_LINE:
        return (f"the command line is {units} UTF-16 code units; "
                f"CreateProcessWithTokenW takes at most {MAX_COMMAND_LINE}")
    return None

#: The most each of stdout and stderr is kept, in bytes; a platform truncates
#: beyond it and says so.
MAX_CAPTURE_BYTES = 1 << 20

#: The longest a run may be given, in seconds: one day.
MAX_TIMEOUT_SECONDS = 86_400

_RUN_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
_SID = re.compile(r"S-1-[0-9]+(-[0-9]+)+")


class LaunchRefused(ValueError):
    """The start may not proceed. `problems` holds every reason found."""

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = tuple(problems)
        super().__init__("; ".join(self.problems))


class Secret:
    """A value the run must not disclose. Its text never appears in a repr,
    a str or a format; `reveal` is the one way to read it."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str):
            raise TypeError("a secret's value is a str")
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret(<withheld>)"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return repr(self)

    def __reduce__(self) -> Any:
        raise TypeError("a secret is not serialized")


class Station(str, Enum):
    """The window station a run's process connects to."""

    INHERITED = "inherited"
    PRIVATE = "private"
    INTERACTIVE = "interactive"


@dataclass(frozen=True)
class DesktopPlan:
    policy: DesktopPolicy
    station: Station
    #: The station's name, where the plan chooses it. None throughout: a
    #: station the run makes is named by Windows after the logon session it
    #: is made in (a window station cannot be made under a chosen name), the
    #: interactive station's name the platform knows, and an inherited one
    #: is the creator's.
    station_name: str | None
    #: The desktop's name, None when the process inherits its creator's.
    desktop_name: str | None
    create_station: bool
    create_desktop: bool
    #: What the run's logon SID is granted on what the run makes; None where
    #: it makes nothing.
    station_access: int | None
    desktop_access: int | None

    def as_document(self) -> dict[str, Any]:
        return {
            "policy": self.policy.value,
            "station": self.station.value,
            "station_name": self.station_name,
            "desktop_name": self.desktop_name,
            "create_station": self.create_station,
            "create_desktop": self.create_desktop,
            "station_access": self.station_access,
            "desktop_access": self.desktop_access,
        }


def desktop_plan(policy: DesktopPolicy, run_id: str) -> DesktopPlan:
    name = f"nornyx-run-{run_id}"
    if policy is DesktopPolicy.NULL:
        return DesktopPlan(policy, Station.INHERITED, None, None, False, False, None, None)
    if policy is DesktopPolicy.PRIVATE_STATION:
        return DesktopPlan(policy, Station.PRIVATE, None, "Default", True, True,
                           RUN_STATION_ACCESS, RUN_DESKTOP_ACCESS)
    if policy is DesktopPolicy.PER_RUN_DESKTOP_IN_INTERACTIVE_STATION:
        return DesktopPlan(policy, Station.INTERACTIVE, None, name, False, True,
                           None, RUN_DESKTOP_ACCESS)
    raise ValueError(f"no desktop plan for {policy!r}")  # pragma: no cover - closed enum


def windows_command_line(argv: Sequence[str]) -> str:
    """The command line whose parse by CommandLineToArgvW, and by the C
    runtime's, is `argv`. The first element is the program's path, which
    Windows reads up to its closing quote with no escape, so it may not hold
    a quote; every element after it is quoted where it must be, with the
    backslashes before a quote, and before the closing quote, doubled."""
    if not argv:
        raise ValueError("a command line names its program")
    program, *rest = argv
    if not program or '"' in program:
        raise ValueError("the program's path is non-empty and holds no quote")
    parts = [f'"{program}"']
    for arg in rest:
        if arg and not any(c in arg for c in ' \t\n\v"'):
            parts.append(arg)
            continue
        out, backslashes = ['"'], 0
        for c in arg:
            if c == "\\":
                backslashes += 1
            elif c == '"':
                out.append("\\" * (2 * backslashes + 1) + '"')
                backslashes = 0
            else:
                out.append("\\" * backslashes + c)
                backslashes = 0
        out.append("\\" * (2 * backslashes) + '"')
        parts.append("".join(out))
    return " ".join(parts)


@dataclass(frozen=True)
class Captured:
    """What a run's process wrote, up to MAX_CAPTURE_BYTES of each stream."""

    stdout: bytes
    stderr: bytes
    truncated: bool


@dataclass(frozen=True)
class TokenFacts:
    """What a token holds, as a platform read it. A fact the platform did not
    read is None, and `judge_token` refuses it."""

    user_sid: str
    #: The logon SID, None if the token carries none.
    logon_sid: str | None
    #: The SIDs of the token's enabled groups.
    groups: frozenset[str]
    elevated: bool
    #: The mandatory label's relative identifier: 0x2000 is Medium.
    integrity_rid: int | None = None
    #: Every group the token holds, enabled or not, with its attribute bits,
    #: sorted by SID.
    group_attributes: tuple[tuple[str, int], ...] | None = None
    #: TOKEN_ELEVATION_TYPE.
    elevation_type: int | None = None
    #: Whether the token has a linked token.
    linked_token: bool | None = None
    #: The token's Windows session (TokenSessionId). Read and recorded; no
    #: value is judged, because the acceptable sessions are not fixed here.
    session_id: int | None = None

    def as_document(self) -> dict[str, Any]:
        return {"user_sid": self.user_sid, "logon_sid": self.logon_sid,
                "groups": sorted(self.groups), "elevated": self.elevated,
                "integrity_rid": self.integrity_rid,
                "group_attributes": (None if self.group_attributes is None else
                                     [{"sid": s, "attributes": a}
                                      for s, a in self.group_attributes]),
                "elevation_type": self.elevation_type,
                "linked_token": self.linked_token,
                "session_id": self.session_id}


@dataclass(frozen=True)
class ObservedProcess:
    """A process of an observed SID, as the observer first saw it."""

    pid: int
    owner_sid: str
    session_id: int
    image: str

    def as_document(self) -> dict[str, Any]:
        return {"pid": self.pid, "owner_sid": self.owner_sid,
                "session_id": self.session_id, "image": self.image}


@dataclass(frozen=True)
class RunObservation:
    """What the process observer saw while a run lasted.

    It lists the host's processes every `interval_seconds` and keeps each
    process of an observed SID the first time it is seen. A process that
    starts and ends between two listings is not seen: an observation is a
    lower bound on what ran, never the whole of it. `unattributed` names the
    processes the listing gave no owner, which may have been an observed
    SID's. `errors` holds every listing that failed; an observation with an
    error, or with no listing at all, is not complete."""

    sids: tuple[str, ...]
    interval_seconds: float
    polls: int
    processes: tuple[ObservedProcess, ...]
    unattributed: tuple[str, ...]
    errors: tuple[str, ...]

    @property
    def complete(self) -> bool:
        return self.polls > 0 and not self.errors

    def as_document(self) -> dict[str, Any]:
        return {"sids": list(self.sids), "interval_seconds": self.interval_seconds,
                "polls": self.polls, "complete": self.complete,
                "processes": [p.as_document() for p in self.processes],
                "unattributed": list(self.unattributed), "errors": list(self.errors)}


@dataclass(frozen=True)
class LaunchPlan:
    run_id: str
    contract_sha256: str
    runner: str
    account_sid: str
    image: str
    executable: str
    arguments: tuple[str, ...]
    command_line: str
    working_directory: str
    #: (name, value) in block order; a Secret stays wrapped.
    environment: tuple[tuple[str, str | Secret], ...]
    desktop: DesktopPlan
    creation_flags: int
    job_limit_flags: int
    timeout_seconds: int
    #: The SIDs whose processes are observed while the run lasts: the
    #: runner's and every sandbox account's, sorted.
    observed_sids: tuple[str, ...] = ()

    @property
    def secrets(self) -> tuple[tuple[str, Secret], ...]:
        return tuple((n, v) for n, v in self.environment if isinstance(v, Secret))

    def environment_block(self) -> str:
        """The block CreateProcess takes with CREATE_UNICODE_ENVIRONMENT:
        NAME=value entries, each ended by NUL, and one more NUL. The one
        place a secret's value is revealed."""
        entries = [f"{n}={v.reveal() if isinstance(v, Secret) else v}"
                   for n, v in self.environment]
        return "".join(f"{e}\0" for e in entries) + "\0"

    def as_document(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "run_id": self.run_id,
            "contract_sha256": self.contract_sha256,
            "runner": self.runner,
            "account_sid": self.account_sid,
            "image": self.image,
            "executable": self.executable,
            "arguments": list(self.arguments),
            "command_line": self.command_line,
            "working_directory": self.working_directory,
            "environment": [
                {"name": n, "withheld": True} if isinstance(v, Secret)
                else {"name": n, "value": v}
                for n, v in self.environment],
            "desktop": self.desktop.as_document(),
            "creation_flags": self.creation_flags,
            "job_limit_flags": self.job_limit_flags,
            "timeout_seconds": self.timeout_seconds,
            "observed_sids": list(self.observed_sids),
        }


def _has_nul(text: str) -> bool:
    return "\0" in text


def plan_launch(contract: ExecutorContract, *, run_id: str, runner: str, image: str,
                arguments: Sequence[str], working_directory: str,
                environment: Mapping[str, str | Secret],
                timeout_seconds: int) -> LaunchPlan:
    """A plan for starting `image` as `runner`, or LaunchRefused with every
    reason found. `working_directory` names one of the contract's run
    directories; `environment` supplies a value for each of its names."""
    problems: list[str] = []
    if not isinstance(run_id, str) or not _RUN_ID.fullmatch(run_id):
        problems.append(f"run_id {run_id!r} is not 1 to 32 of a-z, 0-9 and '-', "
                        "starting with a letter or digit")
    principal = next((p for p in contract.principals if p.id == runner), None)
    if principal is None:
        problems.append(f"runner {runner!r} is not a principal of the contract")
    elif principal.role is not Role.RUNNER:
        problems.append(f"{runner!r} is a {principal.role.value} principal, not a runner")
    elif not principal.enabled:
        problems.append(f"runner {runner!r} is a disabled account")

    executable = ""
    entry = next((i for i in contract.images
                  if i.object == image and i.opened_by == runner), None)
    if entry is None:
        problems.append(f"no image of the contract is {image!r} opened by {runner!r}")
    elif entry.in_process_of is not None:
        problems.append(f"{image!r} is loaded in the process of {entry.in_process_of!r}, "
                        "not a process's executable")
    else:
        executable = contract.object(image).path

    workdir = next((o for o in contract.objects if o.id == working_directory), None)
    if workdir is None:
        problems.append(f"working_directory {working_directory!r} is not an object "
                        "of the contract")
    elif workdir.state is not StateClass.RUN or workdir.kind is not Kind.DIRECTORY:
        problems.append(f"working_directory {working_directory!r} is a "
                        f"{workdir.state.value} {workdir.kind.value}, not a run directory")

    if isinstance(arguments, (str, bytes)):
        problems.append("arguments is a sequence of arguments, not one string")
        arguments = ()
    args = tuple(arguments)
    for n, arg in enumerate(args):
        if not isinstance(arg, str):
            problems.append(f"arguments[{n}] is not a str")
        elif _has_nul(arg):
            problems.append(f"arguments[{n}] holds a NUL")

    wanted, supplied = set(contract.environment_names), set(environment)
    for name in sorted(wanted - supplied):
        problems.append(f"the environment has no value for {name!r}, which the contract names")
    for name in sorted(supplied - wanted, key=str):
        problems.append(f"the environment supplies {name!r}, which the contract does not name")
    for name in sorted(wanted & supplied):
        value = environment[name]
        if isinstance(value, Secret):
            if _has_nul(value.reveal()):
                problems.append(f"the value of {name!r} holds a NUL")
        elif not isinstance(value, str):
            problems.append(f"the value of {name!r} is neither a str nor a Secret")
        elif _has_nul(value):
            problems.append(f"the value of {name!r} holds a NUL")

    if (isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int)
            or not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS):
        problems.append(f"timeout_seconds {timeout_seconds!r} is not a whole number "
                        f"of seconds from 1 to {MAX_TIMEOUT_SECONDS}")
    command_line = ""
    if executable and all(isinstance(a, str) and not _has_nul(a) for a in args):
        command_line = windows_command_line((executable, *args))
        too_long = command_line_problem(command_line)
        if too_long is not None:
            problems.append(too_long)
    if problems:
        raise LaunchRefused(problems)

    assert principal is not None and workdir is not None
    return LaunchPlan(
        run_id=run_id,
        contract_sha256=contract.sha256,
        runner=runner,
        account_sid=principal.sid,
        image=image,
        executable=executable,
        arguments=args,
        command_line=command_line,
        working_directory=workdir.path,
        environment=tuple((n, environment[n])
                          for n in sorted(wanted, key=lambda n: (n.upper(), n))),
        desktop=desktop_plan(contract.desktop_policy, run_id),
        creation_flags=CREATION_FLAGS,
        job_limit_flags=JOB_LIMIT_FLAGS,
        timeout_seconds=timeout_seconds,
        observed_sids=tuple(sorted({principal.sid} | {
            p.sid for p in contract.principals if p.role is Role.SANDBOX})),
    )


def judge_token(plan: LaunchPlan, facts: TokenFacts, *,
                subject: str = "the logon's token") -> list[str]:
    """Every reason `facts`, a token named `subject`, may not start the plan's
    process. The one judgement, for the logon's token and the process's."""
    problems: list[str] = []
    if facts.user_sid != plan.account_sid:
        problems.append(f"{subject} belongs to {facts.user_sid}, "
                        f"not to the runner's {plan.account_sid}")
    if BATCH_LOGON_SID not in facts.groups:
        problems.append(f"{subject} is not a batch logon's")
    if INTERACTIVE_LOGON_SID in facts.groups:
        problems.append(f"{subject} is an interactive logon's")
    if facts.logon_sid is None or not _SID.fullmatch(facts.logon_sid):
        problems.append(f"{subject} carries no logon SID")
    if facts.integrity_rid is None:
        problems.append(f"{subject}'s integrity level was not read")
    elif facts.integrity_rid >= SECURITY_MANDATORY_HIGH_RID:
        problems.append(f"{subject} is at integrity 0x{facts.integrity_rid:x}, "
                        "not below High")
    if facts.elevated:
        problems.append(f"{subject} is elevated")
    if facts.elevation_type is None:
        problems.append(f"{subject}'s elevation type was not read")
    elif facts.elevation_type not in ACCEPTABLE_ELEVATION_TYPES:
        problems.append(f"{subject} has elevation type {facts.elevation_type}, not the "
                        "default type of a token without a linked token")
    if facts.linked_token is None:
        problems.append(f"whether {subject} has a linked token was not read")
    elif facts.linked_token:
        problems.append(f"{subject} has a linked token")
    if facts.session_id is None:
        problems.append(f"{subject}'s session was not read")
    if ADMINISTRATORS_SID in facts.groups:
        problems.append(f"{subject} has Administrators enabled")
    if facts.group_attributes is None:
        problems.append(f"{subject}'s groups' attributes were not read")
    else:
        attributes = dict(facts.group_attributes)
        administrators = attributes.get(ADMINISTRATORS_SID)
        if administrators is not None and (
                administrators & SE_GROUP_ENABLED
                or not administrators & SE_GROUP_USE_FOR_DENY_ONLY):
            problems.append(f"{subject} holds Administrators other than deny-only")
        enabled = frozenset(s for s, a in facts.group_attributes if a & SE_GROUP_ENABLED)
        if enabled != facts.groups:
            problems.append(f"{subject}'s enabled groups do not match its groups' "
                            "attributes")
    return problems


def judge_process_token(plan: LaunchPlan, logon: TokenFacts,
                        process: TokenFacts) -> list[str]:
    """Every reason the suspended process's own token may not be resumed: the
    judgement of `judge_token`, and that it is the judged logon's token."""
    subject = "the process's token"
    problems = judge_token(plan, process, subject=subject)
    if process.user_sid != logon.user_sid or process.logon_sid != logon.logon_sid:
        problems.append(f"{subject} is not the judged logon's: it belongs to "
                        f"{process.user_sid} in logon {process.logon_sid}, and the "
                        f"logon's to {logon.user_sid} in {logon.logon_sid}")
    return problems


def disclosed(plan: LaunchPlan, *captured: bytes) -> tuple[str, ...]:
    """The names of the plan's secrets whose value appears in any captured
    output, in UTF-8 or in UTF-16. A run whose output holds one has disclosed
    it, and its record withholds that output."""
    found = []
    for name, secret in plan.secrets:
        value = secret.reveal()
        if not value:
            continue
        forms = {value.encode("utf-8"), value.encode("utf-16-le")}
        if any(form in blob for blob in captured for form in forms):
            found.append(name)
    return tuple(found)
