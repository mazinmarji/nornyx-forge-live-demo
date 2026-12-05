"""The observer: read from this host the facts an executor contract names.

WHAT THIS IS. The adapter that feeds `executor_preflight.evaluate`.
`observe` asks a host for every fact one admitted contract names and returns
an `Observation`. `WindowsHost` answers from the running Windows host
through its own interfaces: Authz, LSA, the account database, the
terminal-services process list, the service control manager and the
registry. It only reads. It creates no account, changes no right or ACL,
starts no process and writes no file.

IT READS AS A NATIVE PROCESS OR NOT AT ALL. Under WOW64, a 32-bit process's
reads of the system directory are redirected to the 32-bit one, while the
path it records still names the native one; the closure would then judge
64-bit images against modules no 64-bit loader sees. So `WindowsHost`
refuses to exist, before any read, in a process that runs under WOW64, as
IsWow64Process2 reports it. Every fact is then unobserved and no report is
written.

A FACT IT COULD NOT READ IS None. A read that fails with an operating-system
error, or that the host declares incomplete (`Unobservable`), becomes None,
and the preflight refuses None as FACT_NOT_OBSERVED. Any other exception is
a defect and propagates.

HOW EACH FACT IS READ:
  launch      this process's token: its user SID and its elevation, and its
              session: 0 is "service", the active console session is
              "console", and any other is "remote";
  principals  existence and account kind by LookupAccountSid, for a SID in
              this machine's own account domain only: an executor contract
              names local accounts, and every read below assumes one, so a
              SID outside that domain (a domain account, a built-in or
              well-known group) does not exist as any principal. A SID that
              names a group where the role names an account, or the reverse,
              does not exist as that principal either. A user account is
              enabled unless its account flags disable it, read from the
              local account database and taken only if the account read
              there has the SID asked for; a group has no disabled state and
              reads as enabled. Groups are the ones Authz
              computes for the SID, with the logon SIDs below added. Logon
              rights are the ones LSA holds for the SID and for each of those
              groups. Processes come from the terminal-services list of every
              session, read only with an elevated token, because without one
              that list leaves every other account's processes unattributed.
              Even elevated, Windows attributes no owner to a few of its own
              processes (the secure kernel's, and those isolated from
              administrators). So a principal's count is exact only when
              every process has an owner. Otherwise a principal with an
              attributed process has at least that many, and one with none
              counts zero only if no logon session belongs to it: every
              process runs on a token, and every token on a logon session. A
              logon session that records no SID is attributed by the account
              name it records; one that records neither belongs to no
              account, and no logon for an account creates one. A logon
              session that cannot be read, or whose name names no account,
              leaves the count unobserved. The profile is the ProfileList
              registry key, its `.bak` spelling included;
  objects     each path is opened once, without following a reparse point.
              Its kind comes from that handle (a reparse point is a kind of
              its own); a file's SHA-256 is read through that handle, which is
              shared for reading only, so nothing can open the file to write
              or delete it while it is hashed; and each principal's effective
              access is AuthzAccessCheck's maximum-allowed mask over that
              handle's owner, group and DACL;
  ancestors   the same open, for each protected ancestor. One that is not a
              plain directory reads as unobserved for every principal: a
              reparse point there means the path names something whose own
              ancestors were never read;
  services    present when the service control manager opens it by name;
  modules     every path each image's loading closure looks at, which
              `executor_preflight.loading_closure` itself names: the observer
              walks the closure with a reader of this host, so it reads
              exactly the paths the preflight judges. Each is opened as an
              object is, shared for reading only, and read whole; its SHA-256
              and its import tables are taken from those same bytes, so the
              tables judged are those of the digest recorded. The access read
              is that of each account that opens an image. The system
              directory is the one this process's own system calls report;
  API sets    for each API set a module of the closure imports, whether this
              host's loader implements it, as IsApiSetImplemented answers
              for the set's contract name (its import name without ".dll").
              A host without that query leaves every API set unobserved.

THE LOGON SIDS. Authz computes a SID's groups from the account database and
the always-present well-known SIDs. It does not add the SIDs a logon itself
carries, so the observer adds the ones a contract fixes: LOCAL and "Local
account" for every account principal, and the SID of the logon type its role
must hold the right for (`LOGON_RIGHT_OF`): BATCH for a runner, INTERACTIVE
for a sandbox account. The contract and the observer read that type from one
table, so the token read here is the logon the contract requires. This assumes the principals are
local accounts, which is what an executor contract names. A group principal
is read as its own SID alone, without groups: the access granted through
that group.

WHAT IT DOES NOT READ. Privileges (backup, restore, take ownership, debug):
the contract does not name them, and a principal that holds one can bypass
the access read here; one that can create tokens can also run a process
under an account on another account's logon session. The per-session logon
SID, which a logon adds and no file ACL is expected to name. Mandatory integrity labels. And nothing read
here is still known to hold once the call returns.
"""

from __future__ import annotations

import hashlib
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Protocol, TypeVar

from nornyx_forge.executor_contract import (
    ACCOUNT_ROLES,
    LOGON_RIGHT_OF,
    LOGON_RIGHTS,
    ExecutorContract,
    Kind,
    Principal,
    Role,
    StateClass,
)
from nornyx_forge.executor_preflight import (
    LaunchFacts,
    ModuleFacts,
    ObjectFacts,
    Observation,
    PrincipalFacts,
    loading_closure,
)
from nornyx_forge.pe_imports import ImageRefused, read_imports

LOCAL = "S-1-2-0"
LOCAL_ACCOUNT = "S-1-5-113"
BATCH = "S-1-5-3"
INTERACTIVE = "S-1-5-4"

#: The SID a logon adds for its type, by the logon right that type needs.
LOGON_TYPE_SID: Mapping[str, str] = {
    "SeBatchLogonRight": BATCH,
    "SeInteractiveLogonRight": INTERACTIVE,
}

#: The SIDs a logon adds that Authz does not, by the principal's role: the
#: logon type is the one the contract makes the role hold (LOGON_RIGHT_OF).
LOGON_SIDS: Mapping[Role, tuple[str, ...]] = {
    role: () if role is Role.SANDBOX_GROUP else (LOCAL, LOCAL_ACCOUNT) + tuple(
        LOGON_TYPE_SID[LOGON_RIGHT_OF[role]] for _ in (0,) if role in LOGON_RIGHT_OF)
    for role in Role
}

#: What `Host.account_kind` answers.
USER, GROUP, NONE, OTHER = "user", "group", "none", "other"

DIRECTORY, FILE, REPARSE_POINT = "directory", "file", "reparse_point"


class Unobservable(OSError):
    """A fact this host cannot read completely. It reads as None."""


@dataclass(frozen=True)
class Subject:
    """Whose effective access, and as which token, is read."""

    sid: str
    #: SIDs added to what Authz computes: the logon SIDs.
    extra: tuple[str, ...] = ()
    #: False reads the SID alone, without the groups it is in.
    with_groups: bool = True


def subject_of(principal: Principal) -> Subject:
    return Subject(principal.sid, LOGON_SIDS[principal.role],
                   principal.role is not Role.SANDBOX_GROUP)


@dataclass(frozen=True)
class Processes:
    #: The owner SID of every process the host attributed one to.
    owners: tuple[str, ...]
    #: Every process it could not, as "pid name".
    unattributed: tuple[str, ...] = ()


@dataclass(frozen=True)
class Examined:
    exists: bool
    kind: str | None = None
    sha256: str | None = None
    #: The effective access mask of each subject's SID; None where unread.
    access: Mapping[str, int | None] = field(default_factory=dict)
    #: A file's whole content, where it was asked for.
    content: bytes | None = None


class Host(Protocol):
    """What the observer asks. Each read raises OSError when it cannot answer."""

    def token_user(self) -> str: ...
    def token_elevated(self) -> bool: ...
    def session_kind(self) -> str: ...
    def account_kind(self, sid: str) -> str: ...
    def user_disabled(self, sid: str) -> bool: ...
    def groups(self, subject: Subject) -> frozenset[str]: ...
    def account_rights(self, sid: str) -> frozenset[str]: ...
    def processes(self) -> Processes: ...
    def logon_session_users(self) -> frozenset[str]: ...
    def profile_present(self, sid: str) -> bool: ...
    def examine(self, path: str, *, digest: bool, subjects: Sequence[Subject]) -> Examined: ...
    def service_present(self, name: str) -> bool: ...
    def system_directory(self) -> str: ...
    def module(self, path: str, *, subjects: Sequence[Subject]) -> Examined: ...
    def api_set_implemented(self, name: str) -> bool: ...


T = TypeVar("T")


def _read(read: Callable[[], T]) -> T | None:
    try:
        return read()
    except OSError:
        return None


def observe(contract: ExecutorContract, host: Host) -> Observation:
    """Every fact `contract` names, as `host` reads it."""
    launch = LaunchFacts(user_sid=_read(host.token_user), session=_read(host.session_kind),
                         elevated=_read(host.token_elevated))
    processes = _read(host.processes)
    sessions = (_read(host.logon_session_users)
                if processes is not None and processes.unattributed else None)
    principals = {p.sid: _principal(host, p, _process_count(processes, sessions, p.sid))
                  for p in contract.principals}
    subjects = {p.id: subject_of(p) for p in contract.principals}
    objects: dict[str, ObjectFacts] = {}
    for o in contract.objects:
        if o.state is StateClass.RUN:
            wanted: tuple[Subject, ...] = ()
            digest = False
        else:
            wanted = tuple(subjects[rule.principal] for rule in o.access)
            digest = o.kind is Kind.FILE and o.sha256 is not None
        seen = _examine(host, o.path, digest, wanted)
        objects[o.id] = ObjectFacts() if seen is None else ObjectFacts(
            exists=seen.exists, kind=seen.kind, sha256=seen.sha256,
            access={s.sid: seen.access.get(s.sid) for s in wanted})
    others = tuple(subjects[p.id] for p in contract.others)
    ancestors: dict[str, dict[str, int | None]] = {}
    for path in contract.protected_ancestors:
        seen = _examine(host, path, False, others)
        plain = seen is not None and seen.exists and seen.kind == DIRECTORY
        ancestors[path] = {s.sid: seen.access.get(s.sid) if seen is not None and plain else None
                           for s in others}
    services = {name: _service(host, name) for name in contract.services_absent}
    system = _read(host.system_directory)
    files: dict[str, ModuleFacts] = {}
    api_sets: dict[str, bool | None] = {}
    if system is not None:
        openers = tuple(subjects[pid] for pid in sorted({i.opened_by for i in contract.images}))

        def look(path: str) -> ModuleFacts:
            key = path.lower()
            if key not in files:
                files[key] = _module(host, path, openers)
            return files[key]

        def implemented(name: str) -> bool | None:
            key = name.lower()
            if key not in api_sets:
                api_sets[key] = _read(lambda: host.api_set_implemented(name))
            return api_sets[key]

        loading_closure(contract, system, look, implemented)
    return Observation(launch=launch, principals=principals, objects=objects,
                       services=services, ancestors=ancestors, system_directory=system,
                       files=files, api_sets=api_sets)


def _module(host: Host, path: str, subjects: tuple[Subject, ...]) -> ModuleFacts:
    seen = _read(lambda: host.module(path, subjects=subjects))
    if seen is None:
        return ModuleFacts()
    if not seen.exists:
        return ModuleFacts(exists=False)
    access = {s.sid: seen.access.get(s.sid) for s in subjects}
    if seen.kind != FILE or seen.content is None:
        return ModuleFacts(exists=True, kind=seen.kind, access=access)
    sha256 = hashlib.sha256(seen.content).hexdigest()
    try:
        imports = read_imports(seen.content)
    except ImageRefused:
        return ModuleFacts(exists=True, kind=FILE, sha256=sha256, image=False, access=access)
    return ModuleFacts(exists=True, kind=FILE, sha256=sha256, image=True,
                       machine=imports.machine, static=imports.static,
                       delayed=imports.delayed, access=access)


def _examine(host: Host, path: str, digest: bool,
             subjects: tuple[Subject, ...]) -> Examined | None:
    return _read(lambda: host.examine(path, digest=digest, subjects=subjects))


def _service(host: Host, name: str) -> bool | None:
    return _read(lambda: host.service_present(name))


def _process_count(processes: Processes | None, sessions: frozenset[str] | None,
                   sid: str) -> int | None:
    """How many processes run under `sid`: exact when every process has an
    owner; otherwise at least the attributed ones, and zero only for a SID
    no logon session belongs to."""
    if processes is None:
        return None
    attributed = processes.owners.count(sid)
    if attributed or not processes.unattributed:
        return attributed
    if sessions is not None and sid not in sessions:
        return 0
    return None


def _principal(host: Host, p: Principal, count: int | None) -> PrincipalFacts:
    kind = _read(lambda: host.account_kind(p.sid))
    if kind is None:
        return PrincipalFacts()
    if kind != (GROUP if p.role is Role.SANDBOX_GROUP else USER):
        return PrincipalFacts(exists=False)
    if kind == GROUP:
        enabled: bool | None = True
    else:
        disabled = _read(lambda: host.user_disabled(p.sid))
        enabled = None if disabled is None else not disabled
    groups = _read(lambda: host.groups(subject_of(p)))
    rights = None if groups is None else _rights(host, (p.sid, *sorted(groups)))
    processes = profile = None
    if p.role in ACCOUNT_ROLES:
        processes = count
        profile = _read(lambda: host.profile_present(p.sid))
    return PrincipalFacts(exists=True, enabled=enabled, groups=groups, rights=rights,
                          processes=processes, profile_present=profile)


def _rights(host: Host, sids: Sequence[str]) -> frozenset[str] | None:
    held: set[str] = set()
    for sid in sids:
        try:
            held |= host.account_rights(sid) & LOGON_RIGHTS
        except OSError:
            return None
    return frozenset(held)


def windows_host() -> WindowsHost:
    """This host's reader, or `Unobservable` where this host is not Windows or
    this process runs under WOW64."""
    if sys.platform != "win32":
        raise Unobservable("the executor observer reads Windows hosts only")
    return WindowsHost()


def observe_this_host(contract: ExecutorContract) -> Observation:
    with windows_host() as host:
        return observe(contract, host)


# --- the Windows reader --------------------------------------------------------

_SID_TYPES = {1: USER, 2: GROUP, 4: GROUP, 5: GROUP, 6: NONE}
_ERROR_NONE_MAPPED = 1332
_ABSENT_PATH = frozenset({2, 3})  # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
_SERVICE_DOES_NOT_EXIST = 1060
_STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
_STATUS_NO_SUCH_LOGON_SESSION = 0xC000005F
_PROFILE_LIST = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"


#: What IsWow64Process2 reports as the process machine of a process that
#: does not run under WOW64 (IMAGE_FILE_MACHINE_UNKNOWN).
NOT_WOW64 = 0


def refuse_redirected(process_machine: int | None) -> None:
    """Refuse an observer whose reads of the system directory are redirected.

    `process_machine` is what IsWow64Process2 reports for this process, or
    None where it could not say: that refuses too."""
    if process_machine is None:
        raise Unobservable("whether this observer runs under WOW64 could not be read")
    if process_machine != NOT_WOW64:
        raise Unobservable(
            f"this observer runs under WOW64 (machine {process_machine:#06x}), so its reads "
            "of the system directory are redirected to the 32-bit one; run it with a "
            "64-bit interpreter")


def _process_machine(w: Any) -> int | None:
    if w.IsWow64Process2 is None:
        return None
    process, native = w.ctypes.c_ushort(), w.ctypes.c_ushort()
    if not w.IsWow64Process2(w.kernel.GetCurrentProcess(), w.ctypes.byref(process),
                             w.ctypes.byref(native)):
        return None
    return process.value


class WindowsHost:
    """Reads the running Windows host. Use it as a context manager.

    Refuses, as `Unobservable`, in a process that runs under WOW64."""

    def __init__(self) -> None:
        self._w = _windows_api()
        refuse_redirected(_process_machine(self._w))
        self._rm: Any = None
        self._policy: Any = None
        self._domain: str | None = None
        self._contexts: dict[Subject, Any] = {}

    def __enter__(self) -> WindowsHost:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        w = self._w
        for handle in self._contexts.values():
            w.authz.AuthzFreeContext(handle)
        self._contexts.clear()
        if self._rm is not None:
            w.authz.AuthzFreeResourceManager(self._rm)
            self._rm = None
        if self._policy is not None:
            w.advapi.LsaClose(self._policy)
            self._policy = None

    # -- this process ------------------------------------------------------

    @contextmanager
    def _token(self) -> Iterator[Any]:
        w = self._w
        handle = w.HANDLE()
        if not w.advapi.OpenProcessToken(w.kernel.GetCurrentProcess(), 0x0008,
                                         w.ctypes.byref(handle)):
            raise w.error()
        try:
            yield handle
        finally:
            w.kernel.CloseHandle(handle)

    def _token_information(self, token: Any, klass: int) -> Any:
        w = self._w
        size = w.DWORD()
        w.advapi.GetTokenInformation(token, klass, None, 0, w.ctypes.byref(size))
        buffer = w.ctypes.create_string_buffer(size.value)
        if not w.advapi.GetTokenInformation(token, klass, buffer, size, w.ctypes.byref(size)):
            raise w.error()
        return buffer

    def token_user(self) -> str:
        w = self._w
        with self._token() as token:
            buffer = self._token_information(token, 1)  # TokenUser
            return self._sid_string(w.ctypes.cast(buffer, w.ctypes.POINTER(w.c_void_p))[0])

    def token_elevated(self) -> bool:
        w = self._w
        with self._token() as token:
            buffer = self._token_information(token, 20)  # TokenElevation
            return w.ctypes.cast(buffer, w.ctypes.POINTER(w.DWORD))[0] != 0

    def session_kind(self) -> str:
        w = self._w
        session = w.DWORD()
        if not w.kernel.ProcessIdToSessionId(w.kernel.GetCurrentProcessId(),
                                             w.ctypes.byref(session)):
            raise w.error()
        if session.value == 0:
            return "service"
        if session.value == w.kernel.WTSGetActiveConsoleSessionId():
            return "console"
        return "remote"

    # -- SIDs and accounts -------------------------------------------------

    def _sid(self, text: str) -> Any:
        """A SID in memory this object owns, from its string form."""
        w = self._w
        pointer = w.c_void_p()
        if not w.advapi.ConvertStringSidToSidW(text, w.ctypes.byref(pointer)):
            raise w.error()
        try:
            length = w.advapi.GetLengthSid(pointer)
            buffer = w.ctypes.create_string_buffer(length)
            w.ctypes.memmove(buffer, pointer, length)
            return buffer
        finally:
            w.kernel.LocalFree(pointer)

    def _sid_string(self, sid: Any) -> str:
        w = self._w
        text = w.ctypes.c_wchar_p()
        if not w.advapi.ConvertSidToStringSidW(sid, w.ctypes.byref(text)):
            raise w.error()
        try:
            return str(text.value)
        finally:
            w.kernel.LocalFree(text)

    def _lookup(self, sid: str) -> tuple[str, int] | None:
        w = self._w
        name = w.ctypes.create_unicode_buffer(257)
        domain = w.ctypes.create_unicode_buffer(257)
        name_size, domain_size, use = w.DWORD(257), w.DWORD(257), w.DWORD()
        if not w.advapi.LookupAccountSidW(None, self._sid(sid), name, w.ctypes.byref(name_size),
                                          domain, w.ctypes.byref(domain_size),
                                          w.ctypes.byref(use)):
            code = w.ctypes.get_last_error()
            if code == _ERROR_NONE_MAPPED:
                return None
            raise w.error(code)
        return name.value, use.value

    def account_domain(self) -> str:
        """This machine's own account domain, as a SID string."""
        if self._domain is None:
            w = self._w
            attributes = w.LSA_OBJECT_ATTRIBUTES()
            attributes.Length = w.ctypes.sizeof(attributes)
            policy = w.c_void_p()
            status = w.advapi.LsaOpenPolicy(None, w.ctypes.byref(attributes), 0x0001,
                                            w.ctypes.byref(policy))  # VIEW_LOCAL_INFORMATION
            if status:
                raise w.error(w.advapi.LsaNtStatusToWinError(status))
            try:
                info = w.c_void_p()
                status = w.advapi.LsaQueryInformationPolicy(policy, 5, w.ctypes.byref(info))
                if status:  # 5 is PolicyAccountDomainInformation
                    raise w.error(w.advapi.LsaNtStatusToWinError(status))
                try:
                    domain = w.ctypes.cast(info, w.ctypes.POINTER(w.POLICY_ACCOUNT_DOMAIN_INFO))[0]
                    self._domain = self._sid_string(domain.DomainSid)
                finally:
                    w.advapi.LsaFreeMemory(info)
            finally:
                w.advapi.LsaClose(policy)
        return self._domain

    def _local(self, sid: str) -> bool:
        domain, _, rid = sid.rpartition("-")
        return rid.isdigit() and domain == self.account_domain()

    def account_kind(self, sid: str) -> str:
        if not self._local(sid):
            return OTHER
        found = self._lookup(sid)
        return NONE if found is None else _SID_TYPES.get(found[1], OTHER)

    def user_disabled(self, sid: str) -> bool:
        w = self._w
        if not self._local(sid):
            raise Unobservable(f"{sid} is not in this machine's account domain")
        found = self._lookup(sid)
        if found is None:
            raise Unobservable(f"{sid} names no account")
        buffer = w.c_void_p()
        status = w.net.NetUserGetInfo(None, found[0], 23, w.ctypes.byref(buffer))
        if status:
            raise w.error(status)
        try:
            info = w.ctypes.cast(buffer, w.ctypes.POINTER(w.USER_INFO_23))[0]
            if not info.user_sid or self._sid_string(info.user_sid) != sid:
                raise Unobservable(f"the local account named for {sid} has another SID")
            return bool(info.flags & 0x0002)  # UF_ACCOUNTDISABLE
        finally:
            w.net.NetApiBufferFree(buffer)

    def _sid_of_name(self, qualified: str) -> str | None:
        w = self._w
        size, domain_size, use = w.DWORD(0), w.DWORD(0), w.DWORD()
        w.advapi.LookupAccountNameW(None, qualified, None, w.ctypes.byref(size), None,
                                    w.ctypes.byref(domain_size), w.ctypes.byref(use))
        code = w.ctypes.get_last_error()
        if code == _ERROR_NONE_MAPPED:
            return None
        if code != 122:  # ERROR_INSUFFICIENT_BUFFER
            raise w.error(code)
        sid = w.ctypes.create_string_buffer(size.value)
        domain = w.ctypes.create_unicode_buffer(domain_size.value)
        if not w.advapi.LookupAccountNameW(None, qualified, sid, w.ctypes.byref(size), domain,
                                           w.ctypes.byref(domain_size), w.ctypes.byref(use)):
            raise w.error()
        return self._sid_string(sid)

    # -- Authz -------------------------------------------------------------

    def _context(self, subject: Subject) -> Any:
        if subject in self._contexts:
            return self._contexts[subject]
        w = self._w
        if self._rm is None:
            rm = w.c_void_p()
            if not w.authz.AuthzInitializeResourceManager(1, None, None, None, "",
                                                          w.ctypes.byref(rm)):
                raise w.error()
            self._rm = rm
        context = w.c_void_p()
        flags = 0 if subject.with_groups else 0x2  # AUTHZ_SKIP_TOKEN_GROUPS
        if not w.authz.AuthzInitializeContextFromSid(flags, self._sid(subject.sid), self._rm,
                                                     None, w.LUID(0, 0), None,
                                                     w.ctypes.byref(context)):
            raise w.error()
        if subject.extra:
            sids = [self._sid(text) for text in subject.extra]
            added = (w.SID_AND_ATTRIBUTES * len(sids))(
                *[w.SID_AND_ATTRIBUTES(w.ctypes.cast(sid, w.c_void_p), 0x7) for sid in sids])
            widened = w.c_void_p()
            ok = w.authz.AuthzAddSidsToContext(context, added, len(sids), None, 0,
                                               w.ctypes.byref(widened))
            w.authz.AuthzFreeContext(context)
            if not ok:
                raise w.error()
            context = widened
        self._contexts[subject] = context
        return context

    def groups(self, subject: Subject) -> frozenset[str]:
        w = self._w
        context = self._context(subject)
        size = w.DWORD()
        w.authz.AuthzGetInformationFromContext(context, 2, 0, w.ctypes.byref(size), None)
        buffer = w.ctypes.create_string_buffer(size.value)
        if not w.authz.AuthzGetInformationFromContext(context, 2, size, w.ctypes.byref(size),
                                                      buffer):
            raise w.error()
        count = w.ctypes.cast(buffer, w.ctypes.POINTER(w.DWORD))[0]
        offset = w.ctypes.sizeof(w.c_void_p)  # the array follows the count, aligned
        entries = (w.SID_AND_ATTRIBUTES * count).from_buffer(buffer, offset)
        return frozenset(self._sid_string(entry.Sid) for entry in entries)

    def _access(self, subject: Subject, descriptor: Any) -> int:
        w = self._w
        granted, error = w.DWORD(), w.DWORD()
        request = w.AUTHZ_ACCESS_REQUEST(0x02000000, None, None, 0, None)  # MAXIMUM_ALLOWED
        reply = w.AUTHZ_ACCESS_REPLY(1, w.ctypes.pointer(granted), None,
                                     w.ctypes.pointer(error))
        if not w.authz.AuthzAccessCheck(0, self._context(subject), w.ctypes.byref(request),
                                        None, descriptor, None, 0, w.ctypes.byref(reply), None):
            raise w.error()
        return int(granted.value)

    # -- LSA ---------------------------------------------------------------

    def account_rights(self, sid: str) -> frozenset[str]:
        w = self._w
        if self._policy is None:
            attributes = w.LSA_OBJECT_ATTRIBUTES()
            attributes.Length = w.ctypes.sizeof(attributes)
            policy = w.c_void_p()
            status = w.advapi.LsaOpenPolicy(None, w.ctypes.byref(attributes), 0x0800,
                                            w.ctypes.byref(policy))  # POLICY_LOOKUP_NAMES
            if status:
                raise w.error(w.advapi.LsaNtStatusToWinError(status))
            self._policy = policy
        rights = w.ctypes.POINTER(w.LSA_UNICODE_STRING)()
        count = w.ULONG()
        status = w.advapi.LsaEnumerateAccountRights(self._policy, self._sid(sid),
                                                    w.ctypes.byref(rights),
                                                    w.ctypes.byref(count))
        if status & 0xFFFFFFFF == _STATUS_OBJECT_NAME_NOT_FOUND:
            return frozenset()
        if status:
            raise w.error(w.advapi.LsaNtStatusToWinError(status))
        try:
            return frozenset(w.ctypes.wstring_at(rights[i].Buffer, rights[i].Length // 2)
                             for i in range(count.value))
        finally:
            w.advapi.LsaFreeMemory(rights)

    # -- processes, profiles, services --------------------------------------

    def processes(self) -> Processes:
        w = self._w
        if not self.token_elevated():
            raise Unobservable("without an elevated token the process list leaves other "
                               "accounts' processes unattributed")
        level, info, count = w.DWORD(1), w.c_void_p(), w.DWORD()
        if not w.wts.WTSEnumerateProcessesExW(None, w.ctypes.byref(level), 0xFFFFFFFE,
                                              w.ctypes.byref(info), w.ctypes.byref(count)):
            raise w.error()
        try:
            rows = w.ctypes.cast(info, w.ctypes.POINTER(w.WTS_PROCESS_INFO_EXW))
            owners, unattributed = [], []
            for i in range(count.value):
                row = rows[i]
                if row.pUserSid:
                    owners.append(self._sid_string(row.pUserSid))
                elif row.ProcessId != 0:  # the idle process has no owner
                    name = w.ctypes.wstring_at(row.pProcessName) if row.pProcessName else ""
                    unattributed.append(f"{row.ProcessId} {name}")
        finally:
            w.wts.WTSFreeMemoryExW(1, info, count)  # WTSTypeProcessInfoLevel1
        return Processes(tuple(owners), tuple(unattributed))

    def _text(self, value: Any) -> str:
        return (self._w.ctypes.wstring_at(value.Buffer, value.Length // 2)
                if value.Buffer and value.Length else "")

    def logon_session_users(self) -> frozenset[str]:
        w = self._w
        if not self.token_elevated():
            raise Unobservable("without an elevated token only the caller's own logon "
                               "sessions can be read")
        count, luids = w.ULONG(), w.c_void_p()
        status = w.secur.LsaEnumerateLogonSessions(w.ctypes.byref(count), w.ctypes.byref(luids))
        if status:
            raise w.error(w.advapi.LsaNtStatusToWinError(status))
        users: set[str] = set()
        try:
            listed = w.ctypes.cast(luids, w.ctypes.POINTER(w.LUID))
            for i in range(count.value):
                data = w.c_void_p()
                status = w.secur.LsaGetLogonSessionData(w.ctypes.byref(listed[i]),
                                                        w.ctypes.byref(data))
                if status & 0xFFFFFFFF == _STATUS_NO_SUCH_LOGON_SESSION:
                    continue  # ended since it was listed: no token holds it
                if status:
                    raise w.error(w.advapi.LsaNtStatusToWinError(status))
                try:
                    session = w.ctypes.cast(data, w.ctypes.POINTER(w.SECURITY_LOGON_SESSION_DATA))[0]
                    if session.Sid:
                        users.add(self._sid_string(session.Sid))
                        continue
                    name = self._text(session.UserName)
                    if not name:
                        continue  # no SID and no name: no logon for an account
                    qualified = "\\".join(filter(None, (self._text(session.LogonDomain), name)))
                    found = self._sid_of_name(qualified)
                    if found is None:
                        raise Unobservable(f"a logon session of type {session.LogonType} "
                                           f"records no SID and names no account")
                    users.add(found)
                finally:
                    w.secur.LsaFreeReturnBuffer(data)
        finally:
            w.secur.LsaFreeReturnBuffer(luids)
        return frozenset(users)

    def profile_present(self, sid: str) -> bool:
        import winreg  # noqa: PLC0415 - Windows only

        for name in (sid, f"{sid}.bak"):
            try:
                winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{_PROFILE_LIST}\\{name}").Close()
            except FileNotFoundError:
                continue
            return True
        return False

    def service_present(self, name: str) -> bool:
        w = self._w
        manager = w.advapi.OpenSCManagerW(None, None, 0x0001)  # SC_MANAGER_CONNECT
        if not manager:
            raise w.error()
        try:
            service = w.advapi.OpenServiceW(manager, name, 0x0004)  # SERVICE_QUERY_STATUS
            if service:
                w.advapi.CloseServiceHandle(service)
                return True
            code = w.ctypes.get_last_error()
            if code == _SERVICE_DOES_NOT_EXIST:
                return False
            raise w.error(code)
        finally:
            w.advapi.CloseServiceHandle(manager)

    # -- objects -------------------------------------------------------------

    def system_directory(self) -> str:
        w = self._w
        buffer = w.ctypes.create_unicode_buffer(32768)
        length = w.kernel.GetSystemDirectoryW(buffer, len(buffer))
        if not length or length >= len(buffer):
            raise w.error()
        return buffer.value

    def module(self, path: str, *, subjects: Sequence[Subject]) -> Examined:
        return self._open(path, digest=False, content=True, subjects=subjects)

    def api_set_implemented(self, name: str) -> bool:
        w = self._w
        if w.apiquery is None:
            raise OSError("this host's loader does not say which API sets it implements")
        # The query takes the contract's name, which an import table spells
        # with ".dll": some builds answer False for that spelling.
        contract = name[:-4] if name.lower().endswith(".dll") else name
        try:
            encoded = contract.encode("ascii")
        except UnicodeEncodeError as exc:
            raise OSError(f"{name!r} is not an API-set name") from exc
        return bool(w.apiquery.IsApiSetImplemented(encoded))

    def examine(self, path: str, *, digest: bool, subjects: Sequence[Subject]) -> Examined:
        return self._open(path, digest=digest, content=False, subjects=subjects)

    def _open(self, path: str, *, digest: bool, content: bool,
              subjects: Sequence[Subject]) -> Examined:
        w = self._w
        reads = digest or content
        access = 0x0080 | 0x00020000 | (0x0001 if reads else 0)
        share = 0x1 if reads else 0x7
        flags = 0x02000000 | 0x00200000  # BACKUP_SEMANTICS, OPEN_REPARSE_POINT
        handle = w.kernel.CreateFileW(path, access, share, None, 3, flags, None)
        if handle == w.INVALID_HANDLE_VALUE:
            code = w.ctypes.get_last_error()
            if code in _ABSENT_PATH:
                return Examined(exists=False)
            raise w.error(code)
        try:
            info = w.BY_HANDLE_FILE_INFORMATION()
            if not w.kernel.GetFileInformationByHandle(handle, w.ctypes.byref(info)):
                raise w.error()
            if info.dwFileAttributes & 0x400:
                kind = REPARSE_POINT
            elif info.dwFileAttributes & 0x10:
                kind = DIRECTORY
            else:
                kind = FILE
            data = self._content(handle) if content and kind == FILE else None
            sha256 = self._hash(handle) if digest and kind == FILE else None
            descriptor = w.c_void_p()
            code = w.advapi.GetSecurityInfo(handle, 1, 0x1 | 0x2 | 0x4, None, None, None, None,
                                            w.ctypes.byref(descriptor))
            if code:
                raise w.error(code)
            masks: dict[str, int | None] = {}
            try:
                for subject in subjects:
                    try:
                        masks[subject.sid] = self._access(subject, descriptor)
                    except OSError:
                        masks[subject.sid] = None
            finally:
                w.kernel.LocalFree(descriptor)
            return Examined(exists=True, kind=kind, sha256=sha256, access=masks, content=data)
        finally:
            w.kernel.CloseHandle(handle)

    def _content(self, handle: Any) -> bytes:
        w = self._w
        parts: list[bytes] = []
        chunk = w.ctypes.create_string_buffer(1 << 20)
        read = w.DWORD()
        while True:
            if not w.kernel.ReadFile(handle, chunk, len(chunk), w.ctypes.byref(read), None):
                raise w.error()
            if not read.value:
                return b"".join(parts)
            parts.append(w.ctypes.string_at(chunk, read.value))

    def _hash(self, handle: Any) -> str:
        w = self._w
        digest = hashlib.sha256()
        chunk = w.ctypes.create_string_buffer(1 << 20)
        read = w.DWORD()
        while True:
            if not w.kernel.ReadFile(handle, chunk, len(chunk), w.ctypes.byref(read), None):
                raise w.error()
            if not read.value:
                return digest.hexdigest()
            digest.update(w.ctypes.string_at(chunk, read.value))


_API: Any = None


def _windows_api() -> Any:
    """The Windows functions and structures this module calls, built once."""
    global _API
    if _API is not None:
        return _API
    import ctypes  # noqa: PLC0415 - Windows only
    from ctypes import wintypes  # noqa: PLC0415
    from types import SimpleNamespace  # noqa: PLC0415

    c_void_p, DWORD, ULONG, HANDLE = ctypes.c_void_p, wintypes.DWORD, wintypes.ULONG, wintypes.HANDLE
    BOOL, LPCWSTR, LONG = wintypes.BOOL, wintypes.LPCWSTR, wintypes.LONG
    P = ctypes.POINTER

    class LUID(ctypes.Structure):
        _fields_ = [("LowPart", DWORD), ("HighPart", LONG)]

    class SID_AND_ATTRIBUTES(ctypes.Structure):  # noqa: N801
        _fields_ = [("Sid", c_void_p), ("Attributes", DWORD)]

    class AUTHZ_ACCESS_REQUEST(ctypes.Structure):  # noqa: N801
        _fields_ = [("DesiredAccess", DWORD), ("PrincipalSelfSid", c_void_p),
                    ("ObjectTypeList", c_void_p), ("ObjectTypeListLength", DWORD),
                    ("OptionalArguments", c_void_p)]

    class AUTHZ_ACCESS_REPLY(ctypes.Structure):  # noqa: N801
        _fields_ = [("ResultListLength", DWORD), ("GrantedAccessMask", P(DWORD)),
                    ("SaclEvaluationResults", c_void_p), ("Error", P(DWORD))]

    class LSA_UNICODE_STRING(ctypes.Structure):  # noqa: N801
        _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT),
                    ("Buffer", c_void_p)]

    class LSA_OBJECT_ATTRIBUTES(ctypes.Structure):  # noqa: N801
        _fields_ = [("Length", ULONG), ("RootDirectory", HANDLE), ("ObjectName", c_void_p),
                    ("Attributes", ULONG), ("SecurityDescriptor", c_void_p),
                    ("SecurityQualityOfService", c_void_p)]

    class USER_INFO_1(ctypes.Structure):  # noqa: N801
        _fields_ = [("name", c_void_p), ("password", c_void_p), ("password_age", DWORD),
                    ("priv", DWORD), ("home_dir", c_void_p), ("comment", c_void_p),
                    ("flags", DWORD), ("script_path", c_void_p)]

    class POLICY_ACCOUNT_DOMAIN_INFO(ctypes.Structure):  # noqa: N801
        _fields_ = [("DomainName", LSA_UNICODE_STRING), ("DomainSid", c_void_p)]

    class USER_INFO_23(ctypes.Structure):  # noqa: N801
        _fields_ = [("name", c_void_p), ("full_name", c_void_p), ("comment", c_void_p),
                    ("flags", DWORD), ("user_sid", c_void_p)]

    class SECURITY_LOGON_SESSION_DATA(ctypes.Structure):  # noqa: N801
        # The leading fields only, up to the account's SID.
        _fields_ = [("Size", ULONG), ("LogonId", LUID), ("UserName", LSA_UNICODE_STRING),
                    ("LogonDomain", LSA_UNICODE_STRING),
                    ("AuthenticationPackage", LSA_UNICODE_STRING), ("LogonType", ULONG),
                    ("Session", ULONG), ("Sid", c_void_p)]

    class WTS_PROCESS_INFO_EXW(ctypes.Structure):  # noqa: N801
        _fields_ = [("SessionId", DWORD), ("ProcessId", DWORD), ("pProcessName", c_void_p),
                    ("pUserSid", c_void_p), ("NumberOfThreads", DWORD), ("HandleCount", DWORD),
                    ("PagefileUsage", DWORD), ("PeakPagefileUsage", DWORD),
                    ("WorkingSetSize", DWORD), ("PeakWorkingSetSize", DWORD),
                    ("UserTime", ctypes.c_longlong), ("KernelTime", ctypes.c_longlong)]

    # FILETIME is two DWORDs, aligned to four: a 64-bit integer here would
    # pad the structure after its first field.
    class BY_HANDLE_FILE_INFORMATION(ctypes.Structure):  # noqa: N801
        _fields_ = [("dwFileAttributes", DWORD), ("ftCreationTime", wintypes.FILETIME),
                    ("ftLastAccessTime", wintypes.FILETIME),
                    ("ftLastWriteTime", wintypes.FILETIME),
                    ("dwVolumeSerialNumber", DWORD), ("nFileSizeHigh", DWORD),
                    ("nFileSizeLow", DWORD), ("nNumberOfLinks", DWORD),
                    ("nFileIndexHigh", DWORD), ("nFileIndexLow", DWORD)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    authz = ctypes.WinDLL("authz", use_last_error=True)
    wts = ctypes.WinDLL("wtsapi32", use_last_error=True)
    net = ctypes.WinDLL("netapi32", use_last_error=True)
    secur = ctypes.WinDLL("secur32", use_last_error=True)

    def declare(function: Any, restype: Any, *argtypes: Any) -> None:
        function.restype, function.argtypes = restype, argtypes

    declare(kernel.GetCurrentProcess, HANDLE)
    declare(kernel.GetCurrentProcessId, DWORD)
    declare(kernel.CloseHandle, BOOL, HANDLE)
    declare(kernel.LocalFree, c_void_p, c_void_p)
    declare(kernel.ProcessIdToSessionId, BOOL, DWORD, P(DWORD))
    declare(kernel.WTSGetActiveConsoleSessionId, DWORD)
    declare(kernel.CreateFileW, HANDLE, LPCWSTR, DWORD, DWORD, c_void_p, DWORD, DWORD, HANDLE)
    declare(kernel.GetFileInformationByHandle, BOOL, HANDLE, P(BY_HANDLE_FILE_INFORMATION))
    declare(kernel.ReadFile, BOOL, HANDLE, c_void_p, DWORD, P(DWORD), c_void_p)
    declare(kernel.GetSystemDirectoryW, ctypes.c_uint, wintypes.LPWSTR, ctypes.c_uint)
    try:
        is_wow64: Any = kernel.IsWow64Process2
        declare(is_wow64, BOOL, HANDLE, P(ctypes.c_ushort), P(ctypes.c_ushort))
    except AttributeError:  # no such query on this build: the host refuses to read
        is_wow64 = None
    declare(advapi.OpenProcessToken, BOOL, HANDLE, DWORD, P(HANDLE))
    declare(advapi.GetTokenInformation, BOOL, HANDLE, ctypes.c_int, c_void_p, DWORD, P(DWORD))
    declare(advapi.ConvertStringSidToSidW, BOOL, LPCWSTR, P(c_void_p))
    declare(advapi.ConvertSidToStringSidW, BOOL, c_void_p, P(ctypes.c_wchar_p))
    declare(advapi.GetLengthSid, DWORD, c_void_p)
    declare(advapi.LookupAccountSidW, BOOL, LPCWSTR, c_void_p, wintypes.LPWSTR, P(DWORD),
            wintypes.LPWSTR, P(DWORD), P(DWORD))
    declare(advapi.LsaOpenPolicy, LONG, c_void_p, P(LSA_OBJECT_ATTRIBUTES), DWORD, P(c_void_p))
    declare(advapi.LsaQueryInformationPolicy, LONG, c_void_p, ctypes.c_int, P(c_void_p))
    declare(advapi.LookupAccountNameW, BOOL, LPCWSTR, LPCWSTR, c_void_p, P(DWORD),
            wintypes.LPWSTR, P(DWORD), P(DWORD))
    declare(advapi.LsaEnumerateAccountRights, LONG, c_void_p, c_void_p,
            P(P(LSA_UNICODE_STRING)), P(ULONG))
    declare(advapi.LsaFreeMemory, LONG, c_void_p)
    declare(advapi.LsaClose, LONG, c_void_p)
    declare(advapi.LsaNtStatusToWinError, ULONG, LONG)
    declare(advapi.GetSecurityInfo, DWORD, HANDLE, ctypes.c_int, DWORD, c_void_p, c_void_p,
            c_void_p, c_void_p, P(c_void_p))
    declare(advapi.OpenSCManagerW, c_void_p, LPCWSTR, LPCWSTR, DWORD)
    declare(advapi.OpenServiceW, c_void_p, c_void_p, LPCWSTR, DWORD)
    declare(advapi.CloseServiceHandle, BOOL, c_void_p)
    declare(authz.AuthzInitializeResourceManager, BOOL, DWORD, c_void_p, c_void_p, c_void_p,
            LPCWSTR, P(c_void_p))
    declare(authz.AuthzFreeResourceManager, BOOL, c_void_p)
    declare(authz.AuthzInitializeContextFromSid, BOOL, DWORD, c_void_p, c_void_p, c_void_p,
            LUID, c_void_p, P(c_void_p))
    declare(authz.AuthzAddSidsToContext, BOOL, c_void_p, P(SID_AND_ATTRIBUTES), DWORD,
            c_void_p, DWORD, P(c_void_p))
    declare(authz.AuthzGetInformationFromContext, BOOL, c_void_p, ctypes.c_int, DWORD,
            P(DWORD), c_void_p)
    declare(authz.AuthzAccessCheck, BOOL, DWORD, c_void_p, P(AUTHZ_ACCESS_REQUEST), c_void_p,
            c_void_p, c_void_p, DWORD, P(AUTHZ_ACCESS_REPLY), c_void_p)
    declare(authz.AuthzFreeContext, BOOL, c_void_p)
    declare(wts.WTSEnumerateProcessesExW, BOOL, HANDLE, P(DWORD), DWORD, P(c_void_p), P(DWORD))
    declare(wts.WTSFreeMemoryExW, BOOL, ctypes.c_int, c_void_p, ULONG)
    declare(net.NetUserGetInfo, DWORD, LPCWSTR, LPCWSTR, DWORD, P(c_void_p))
    declare(net.NetApiBufferFree, DWORD, c_void_p)
    declare(secur.LsaEnumerateLogonSessions, LONG, P(ULONG), P(c_void_p))
    declare(secur.LsaGetLogonSessionData, LONG, P(LUID), P(c_void_p))
    declare(secur.LsaFreeReturnBuffer, LONG, c_void_p)
    try:
        apiquery: Any = ctypes.WinDLL("api-ms-win-core-apiquery-l2-1-0", use_last_error=True)
        declare(apiquery.IsApiSetImplemented, BOOL, ctypes.c_char_p)
    except (OSError, AttributeError):  # no query on this build: API sets read as unobserved
        apiquery = None

    def error(code: int | None = None) -> OSError:
        return ctypes.WinError(ctypes.get_last_error() if code is None else code)

    _API = SimpleNamespace(
        ctypes=ctypes, c_void_p=c_void_p, DWORD=DWORD, ULONG=ULONG, HANDLE=HANDLE, LUID=LUID,
        SID_AND_ATTRIBUTES=SID_AND_ATTRIBUTES, AUTHZ_ACCESS_REQUEST=AUTHZ_ACCESS_REQUEST,
        AUTHZ_ACCESS_REPLY=AUTHZ_ACCESS_REPLY, LSA_UNICODE_STRING=LSA_UNICODE_STRING,
        LSA_OBJECT_ATTRIBUTES=LSA_OBJECT_ATTRIBUTES, USER_INFO_1=USER_INFO_1,
        WTS_PROCESS_INFO_EXW=WTS_PROCESS_INFO_EXW,
        SECURITY_LOGON_SESSION_DATA=SECURITY_LOGON_SESSION_DATA,
        POLICY_ACCOUNT_DOMAIN_INFO=POLICY_ACCOUNT_DOMAIN_INFO, USER_INFO_23=USER_INFO_23,
        BY_HANDLE_FILE_INFORMATION=BY_HANDLE_FILE_INFORMATION,
        INVALID_HANDLE_VALUE=c_void_p(-1).value, kernel=kernel, advapi=advapi, authz=authz,
        wts=wts, net=net, secur=secur, apiquery=apiquery, IsWow64Process2=is_wow64,
        error=error)
    return _API
