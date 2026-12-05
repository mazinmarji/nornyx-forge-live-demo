"""The executor contract: what a governed run's host must hold before it starts.

WHAT THIS IS. A declarative contract for one Windows executor, and the
checker that admits a contract document or refuses it with every reason it
finds. It names the principals and what each must be, the objects the run
depends on, the images a run starts and who starts each, the run's
environment names, the inner-sandbox backend and the desktop policy the
launch uses. It starts nothing and reads nothing from the
host: `executor_preflight` compares a contract with what an observer read.

THE SCHEMA IS PUBLIC; THE INSTANCE IS NOT. Paths, account names, SIDs and a
zone's layout are instance data. They are supplied at run time in a contract
document and are never part of this repository. The tests use synthetic
instances.

STATE HAS THREE CLASSES, and every object names one:
  provisioned  persistent machine state made by a provisioning act: accounts,
               zones, executables. It must exist, match, and be writable by
               no principal but the administrative one.
  sealed       persistent seeds the run copies from: each a file with a digest,
               neither readable nor writable by any principal but the
               administrative one.
  run          what one run makes and its cycle removes: the provider's home,
               the workspace, TEMP, profiles, the output hold. It must be
               absent before a run.
Persistent state is strict: any difference refuses. The run's state is
judged by its absence.

RULES A CONTRACT MUST MEET, beyond its shape:
  - exactly one administrative principal and at least one runner;
  - sandbox principals and a sandbox group with Codex's elevated sandbox, and
    none with any other backend;
  - a runner holds the batch logon right, the one its logon uses;
  - every logon right a principal must hold has its denial named as absent:
    Windows gives a denial precedence, so a held right with its denial also
    held is no right at all;
  - with the elevated sandbox, each sandbox account holds the four rights
    that deny network, remote-interactive, batch and service logon and is a
    member of the sandbox group, whose grants are what reach it; and the
    contract names at least one service that must be absent (Codex's own
    provisioning service, which would otherwise elevate a run whose seed it
    rejects);
  - no principal but the administrative one is a member of Administrators;
  - every persistent object carries an access rule for every principal that
    is not administrative, forbidding write, delete, and changing permissions
    or the owner; on a sealed object it forbids read as well. A principal
    with no rule is not "no access": an absent rule never passes;
  - every persistent file carries its SHA-256, and a run object carries
    neither digest nor rules, since it must not exist;
  - no proxy variable is among the run's environment names: a proxy in the
    environment is one way Codex rejects a sealed seed;
  - every image a run starts is a provisioned file, opened by a runner or a
    sandbox account whose access rule on it requires read and execute; and
    with the elevated sandbox, at least one image is opened by a sandbox
    account, since the confined command is a process of its own;
  - an image that is its own process's executable names the standard search,
    since its own directory is already its process's application directory.

THE IMAGES ARE THE ROOTS OF THE LOADING CLOSURE. Each names a provisioned
file, the account that opens it, and, for a module a process loads by name at
run time (an extension module, say), the image whose process loads it, since
that process's directory is where the loader searches. The preflight follows
every image's import tables from there (`executor_preflight.loading_closure`):
every module they reach outside the system directory must be one of the
contract's persistent files, the payload manifest. A module a process loads
by name is not in any table, so it is in the closure only if it is named here.
Each image also names how the loader searches for what it imports (`Search`):
a dependency resolves only in a directory that search is sure to look in.

A PERSISTENT OBJECT IS ALSO HELD BY THE DIRECTORIES ABOVE IT. Windows deletes
or renames an object through its own DELETE right or through its parent's
FILE_DELETE_CHILD, and renaming any directory above an object replaces what
its path names. So every directory above a persistent object, up to its
drive's root, is a protected ancestor: no principal but the administrative
one may delete it, delete its children, or change its permissions or owner.
`protected_ancestors` lists them; the preflight requires each one observed.

The contract's digest is the SHA-256 of its canonical JSON. A preflight
report binds it, so a report is about one contract and no other.

WHAT AN ADMITTED CONTRACT DOES NOT ESTABLISH. That the host matches it, that
a run is authorized, or any confinement property.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any

from nornyx_forge.governed_run_acceptance import Backend

SCHEMA = "nornyx.forge.executor_contract.v2"


class StateClass(str, Enum):
    PROVISIONED = "provisioned"
    SEALED = "sealed"
    RUN = "run"


PERSISTENT = frozenset({StateClass.PROVISIONED, StateClass.SEALED})


class Role(str, Enum):
    ADMINISTRATIVE = "administrative"
    RUNNER = "runner"
    SANDBOX = "sandbox"
    SANDBOX_GROUP = "sandbox_group"


#: Principals that log on and run processes. A group does neither.
ACCOUNT_ROLES = frozenset({Role.RUNNER, Role.SANDBOX})


class Kind(str, Enum):
    FILE = "file"
    DIRECTORY = "directory"


class DesktopPolicy(str, Enum):
    """The desktop the runner's first process gets. Which of these works is
    measured, not argued: the launch may use only a policy that passed."""

    NULL = "null"
    PRIVATE_STATION = "private_station"
    PER_RUN_DESKTOP_IN_INTERACTIVE_STATION = "per_run_desktop_in_interactive_station"


class Session(str, Enum):
    CONSOLE = "console"
    SERVICE = "service"


class Search(str, Enum):
    """Where the loader looks for the modules an image's tables name.

    APPLICATION is the standard search: the directory of the process's
    executable, then the system directory. A module loaded by its full path
    is no exception: its own directory is not searched for what it imports.
    IMAGE_DIRECTORY is a load that searches the image's own directory first
    and then those two, for the image and every module it brings in
    (LoadLibraryEx with LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR and the default
    directories), as an interpreter loads its extension modules."""

    APPLICATION = "application"
    IMAGE_DIRECTORY = "image_directory"


#: The access vocabulary, as Windows file access masks. A REQUIRED name needs
#: every bit of its first mask granted; a FORBIDDEN name refuses if any bit of
#: its second mask is granted. They differ on purpose: holding read needs the
#: data, the extended attributes and the attributes; being kept from reading
#: needs only the data and the extended attributes withheld, since reading an
#: object's attributes is not reading its content. Delete is forbidden through
#: DELETE and through FILE_DELETE_CHILD on the parent's side alike.
ACCESS_MASKS: Mapping[str, tuple[int, int]] = {
    "read": (0x0001 | 0x0008 | 0x0080, 0x0001 | 0x0008),
    "write": (0x0002 | 0x0004 | 0x0010 | 0x0100, 0x0002 | 0x0004 | 0x0010 | 0x0100),
    "execute": (0x0020, 0x0020),
    "delete": (0x10000, 0x10000 | 0x0040),
    "change_permissions": (0x40000, 0x40000),
    "take_ownership": (0x80000, 0x80000),
}

#: What every persistent object forbids every principal that is not
#: administrative; a sealed object forbids reading as well.
PERSISTENT_FORBIDS = frozenset({"write", "delete", "change_permissions", "take_ownership"})
SEALED_FORBIDS = PERSISTENT_FORBIDS | {"read"}
#: What every protected ancestor forbids every principal that is not
#: administrative, as one any-bit mask: DELETE, FILE_DELETE_CHILD, WRITE_DAC
#: and WRITE_OWNER.
ANCESTOR_FORBIDDEN_MASK = 0x10000 | 0x0040 | 0x40000 | 0x80000

LOGON_RIGHTS = frozenset({
    "SeBatchLogonRight",
    "SeInteractiveLogonRight",
    "SeNetworkLogonRight",
    "SeRemoteInteractiveLogonRight",
    "SeServiceLogonRight",
    "SeDenyBatchLogonRight",
    "SeDenyInteractiveLogonRight",
    "SeDenyNetworkLogonRight",
    "SeDenyRemoteInteractiveLogonRight",
    "SeDenyServiceLogonRight",
})
#: The logon right each account role logs on with: a runner as a batch job,
#: a sandbox account interactively (its contract denies it every other logon
#: type). Each role must hold its right, and so name its denial as absent
#: (DENIAL_OF); the observer reads each role as a logon of that type.
LOGON_RIGHT_OF: Mapping[Role, str] = {
    Role.RUNNER: "SeBatchLogonRight",
    Role.SANDBOX: "SeInteractiveLogonRight",
}
#: Each allow right and the denial that overrides it.
DENIAL_OF: Mapping[str, str] = {
    "SeBatchLogonRight": "SeDenyBatchLogonRight",
    "SeInteractiveLogonRight": "SeDenyInteractiveLogonRight",
    "SeNetworkLogonRight": "SeDenyNetworkLogonRight",
    "SeRemoteInteractiveLogonRight": "SeDenyRemoteInteractiveLogonRight",
    "SeServiceLogonRight": "SeDenyServiceLogonRight",
}
SANDBOX_DENIALS = frozenset({
    "SeDenyNetworkLogonRight",
    "SeDenyRemoteInteractiveLogonRight",
    "SeDenyBatchLogonRight",
    "SeDenyServiceLogonRight",
})

ADMINISTRATORS_SID = "S-1-5-32-544"
PROXY_NAMES = frozenset({"http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy"})

_SID = re.compile(r"S-1-[0-9]+(-[0-9]+)+")
_ID = re.compile(r"[a-z][a-z0-9_]{0,63}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_()]{0,127}")
_DRIVE_PATH = re.compile(r"[A-Za-z]:\\")


class ContractRefused(ValueError):
    """The document is not an admissible executor contract. `problems` holds
    every reason found, in document order."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = tuple(problems)
        super().__init__("; ".join(self.problems))


@dataclass(frozen=True)
class AccessRule:
    principal: str
    required: frozenset[str]
    forbidden: frozenset[str]


@dataclass(frozen=True)
class Principal:
    id: str
    role: Role
    sid: str
    enabled: bool
    member_of: frozenset[str]
    not_member_of: frozenset[str]
    rights_held: frozenset[str]
    rights_absent: frozenset[str]


@dataclass(frozen=True)
class ExecutorObject:
    id: str
    state: StateClass
    kind: Kind
    path: str
    sha256: str | None
    access: tuple[AccessRule, ...]


@dataclass(frozen=True)
class Image:
    """An image a run starts or loads, and the account that opens it."""

    object: str
    opened_by: str
    #: The image whose process loads this one by name; None for an image that
    #: is its own process's executable.
    in_process_of: str | None
    #: How the loader searches for what this image's closure imports.
    search: Search = Search.APPLICATION


@dataclass(frozen=True)
class LaunchContext:
    session: Session
    elevated: bool


@dataclass(frozen=True)
class ExecutorContract:
    backend: Backend
    desktop_policy: DesktopPolicy
    launch_context: LaunchContext
    principals: tuple[Principal, ...]
    objects: tuple[ExecutorObject, ...]
    environment_names: tuple[str, ...]
    services_absent: tuple[str, ...]
    images: tuple[Image, ...]
    sha256: str

    def principal(self, principal_id: str) -> Principal:
        return next(p for p in self.principals if p.id == principal_id)

    def object(self, object_id: str) -> ExecutorObject:
        return next(o for o in self.objects if o.id == object_id)

    @property
    def administrative(self) -> Principal:
        return next(p for p in self.principals if p.role is Role.ADMINISTRATIVE)

    @property
    def others(self) -> tuple[Principal, ...]:
        """Every principal that is not the administrative one."""
        return tuple(p for p in self.principals if p.role is not Role.ADMINISTRATIVE)

    @property
    def protected_ancestors(self) -> tuple[str, ...]:
        """Every directory above a persistent object, up to its drive's root,
        once each, compared without letter case, in the spelling first met."""
        seen: dict[str, str] = {}
        for o in self.objects:
            if o.state in PERSISTENT:
                for path in ancestors(o.path):
                    seen.setdefault(path.lower(), path)
        return tuple(sorted(seen.values(), key=str.lower))


def ancestors(path: str) -> tuple[str, ...]:
    """The directories above an admitted path, its parent first, ending at its
    drive's root. A drive's root has none."""
    parts = path[3:].split("\\") if len(path) > 3 else []
    out = [path[:3] + "\\".join(parts[:n]) for n in range(len(parts) - 1, 0, -1)]
    return tuple(out) + ((path[:3],) if parts else ())


def canonical_json(document: Any) -> bytes:
    """The one byte form a digest is taken over."""
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def contract_sha256(document: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(document)).hexdigest()


class _Reader:
    """Reads one document, collecting every problem rather than the first."""

    def __init__(self) -> None:
        self.problems: list[str] = []

    def fail(self, where: str, what: str) -> None:
        self.problems.append(f"{where}: {what}")

    def mapping(self, value: Any, where: str, keys: frozenset[str]) -> Mapping[str, Any]:
        if not isinstance(value, Mapping):
            self.fail(where, "must be an object")
            return {}
        for key in value:
            if key not in keys:
                self.fail(where, f"unknown key {key!r}")
        for key in sorted(keys - set(value)):
            self.fail(where, f"missing key {key!r}")
        return value

    def text(self, value: Any, where: str, pattern: re.Pattern[str] | None = None) -> str:
        if not isinstance(value, str) or not value:
            self.fail(where, "must be a non-empty string")
            return ""
        if pattern is not None and pattern.fullmatch(value) is None:
            self.fail(where, f"{value!r} is not of the required form")
        return value

    def flag(self, value: Any, where: str) -> bool:
        if not isinstance(value, bool):
            self.fail(where, "must be true or false")
            return False
        return value

    def choice(self, value: Any, where: str, enum: type[Enum]) -> Any:
        try:
            return enum(value)
        except ValueError:
            allowed = ", ".join(repr(m.value) for m in enum)  # type: ignore[attr-defined]
            self.fail(where, f"{value!r} is not one of {allowed}")
            return None

    def names(self, value: Any, where: str, allowed: frozenset[str] | None = None,
              pattern: re.Pattern[str] | None = None) -> frozenset[str]:
        if not isinstance(value, list):
            self.fail(where, "must be a list")
            return frozenset()
        seen: set[str] = set()
        for index, item in enumerate(value):
            name = self.text(item, f"{where}[{index}]", pattern)
            if allowed is not None and name and name not in allowed:
                self.fail(f"{where}[{index}]", f"{name!r} is not a known name")
            if name in seen:
                self.fail(f"{where}[{index}]", f"{name!r} is listed twice")
            seen.add(name)
        return frozenset(seen)

    def path(self, value: Any, where: str) -> str:
        path = self.text(value, where)
        if not path:
            return path
        if not _DRIVE_PATH.match(path):
            self.fail(where, "must be an absolute path that starts with a drive letter")
        if "/" in path or "\0" in path or path.startswith("\\\\"):
            self.fail(where, "must use single backslashes and no device or NUL form")
        parts = path[3:].split("\\") if len(path) > 3 else []
        if any(part in ("", ".", "..") for part in parts):
            self.fail(where, "must not hold an empty, '.' or '..' component")
        if any(part != part.rstrip(" .") for part in parts):
            self.fail(where, "must not hold a component ending in a dot or a space")
        return path


_TOP = frozenset({"schema", "backend", "desktop_policy", "launch_context", "principals",
                  "objects", "environment", "services_absent", "images"})
_PRINCIPAL = frozenset({"id", "role", "sid", "enabled", "member_of", "not_member_of",
                        "rights_held", "rights_absent"})
_OBJECT = frozenset({"id", "class", "kind", "path", "sha256", "access"})
_RULE = frozenset({"principal", "required", "forbidden"})
_IMAGE = frozenset({"object", "opened_by", "in_process_of", "search"})


def load_contract(document: Any) -> ExecutorContract:
    """Admit a contract document, or raise ContractRefused with every reason."""
    r = _Reader()
    top = r.mapping(document, "contract", _TOP)
    if "schema" in top and top["schema"] != SCHEMA:
        r.fail("schema", f"must be {SCHEMA!r}")
    backend = r.choice(top.get("backend"), "backend", Backend)
    desktop = r.choice(top.get("desktop_policy"), "desktop_policy", DesktopPolicy)
    launch_raw = r.mapping(top.get("launch_context"), "launch_context",
                           frozenset({"session", "elevated"}))
    session = r.choice(launch_raw.get("session"), "launch_context.session", Session)
    elevated = r.flag(launch_raw.get("elevated"), "launch_context.elevated")

    principals = _principals(r, top.get("principals"))
    ids = {p.id for p in principals}
    objects = _objects(r, top.get("objects"), ids)

    env = r.mapping(top.get("environment"), "environment", frozenset({"names"}))
    env_names = r.names(env.get("names", []), "environment.names", pattern=_ENV_NAME)
    folded: dict[str, str] = {}
    for name in sorted(env_names):
        if name.lower() in folded:
            r.fail("environment.names", f"{name!r} and {folded[name.lower()]!r} are one name")
        folded[name.lower()] = name
        if name.lower() in PROXY_NAMES:
            r.fail("environment.names", f"{name!r} is a proxy variable, which a run never carries")
    services = r.names(top.get("services_absent", []), "services_absent")
    folded_services: dict[str, str] = {}
    for name in sorted(services):
        if name.lower() in folded_services:
            r.fail("services_absent",
                   f"{name!r} and {folded_services[name.lower()]!r} are one service")
        folded_services[name.lower()] = name

    _rules(r, principals, objects, backend, services)
    images = _images(r, top.get("images"), principals, objects, backend)
    if r.problems:
        raise ContractRefused(r.problems)
    return ExecutorContract(
        backend=backend,
        desktop_policy=desktop,
        launch_context=LaunchContext(session=session, elevated=elevated),
        principals=principals,
        objects=objects,
        environment_names=tuple(sorted(env_names)),
        services_absent=tuple(sorted(services)),
        images=images,
        sha256=contract_sha256(document),
    )


def _principals(r: _Reader, value: Any) -> tuple[Principal, ...]:
    if not isinstance(value, list) or not value:
        r.fail("principals", "must be a non-empty list")
        return ()
    out: list[Principal] = []
    ids: set[str] = set()
    sids: set[str] = set()
    for index, raw in enumerate(value):
        where = f"principals[{index}]"
        p = r.mapping(raw, where, _PRINCIPAL)
        pid = r.text(p.get("id"), f"{where}.id", _ID)
        sid = r.text(p.get("sid"), f"{where}.sid", _SID)
        if pid in ids:
            r.fail(f"{where}.id", f"{pid!r} is listed twice")
        if sid in sids:
            r.fail(f"{where}.sid", "names a SID another principal names")
        ids.add(pid)
        sids.add(sid)
        out.append(Principal(
            id=pid,
            role=r.choice(p.get("role"), f"{where}.role", Role),
            sid=sid,
            enabled=r.flag(p.get("enabled"), f"{where}.enabled"),
            member_of=r.names(p.get("member_of", []), f"{where}.member_of", pattern=_SID),
            not_member_of=r.names(p.get("not_member_of", []), f"{where}.not_member_of",
                                  pattern=_SID),
            rights_held=r.names(p.get("rights_held", []), f"{where}.rights_held", LOGON_RIGHTS),
            rights_absent=r.names(p.get("rights_absent", []), f"{where}.rights_absent",
                                  LOGON_RIGHTS),
        ))
    return tuple(out)


def _objects(r: _Reader, value: Any, principal_ids: set[str]) -> tuple[ExecutorObject, ...]:
    if not isinstance(value, list) or not value:
        r.fail("objects", "must be a non-empty list")
        return ()
    out: list[ExecutorObject] = []
    ids: set[str] = set()
    paths: dict[str, str] = {}
    for index, raw in enumerate(value):
        where = f"objects[{index}]"
        o = r.mapping(raw, where, _OBJECT)
        oid = r.text(o.get("id"), f"{where}.id", _ID)
        if oid in ids:
            r.fail(f"{where}.id", f"{oid!r} is listed twice")
        ids.add(oid)
        path = r.path(o.get("path"), f"{where}.path")
        if path and path.lower() in paths:
            r.fail(f"{where}.path", f"names the path {paths[path.lower()]!r} names")
        paths.setdefault(path.lower(), oid)
        digest = o.get("sha256")
        if digest is not None:
            digest = r.text(digest, f"{where}.sha256", _SHA256)
        rules: list[AccessRule] = []
        raw_rules = o.get("access", [])
        if not isinstance(raw_rules, list):
            r.fail(f"{where}.access", "must be a list")
            raw_rules = []
        named: set[str] = set()
        for rule_index, raw_rule in enumerate(raw_rules):
            rwhere = f"{where}.access[{rule_index}]"
            rule = r.mapping(raw_rule, rwhere, _RULE)
            principal = r.text(rule.get("principal"), f"{rwhere}.principal", _ID)
            if principal and principal not in principal_ids:
                r.fail(f"{rwhere}.principal", f"{principal!r} is not a principal of this contract")
            if principal in named:
                r.fail(f"{rwhere}.principal", f"{principal!r} has a second rule here")
            named.add(principal)
            required = r.names(rule.get("required", []), f"{rwhere}.required",
                               frozenset(ACCESS_MASKS))
            forbidden = r.names(rule.get("forbidden", []), f"{rwhere}.forbidden",
                                frozenset(ACCESS_MASKS))
            for both in sorted(required & forbidden):
                r.fail(rwhere, f"{both!r} is both required and forbidden")
            rules.append(AccessRule(principal=principal, required=required, forbidden=forbidden))
        out.append(ExecutorObject(
            id=oid,
            state=r.choice(o.get("class"), f"{where}.class", StateClass),
            kind=r.choice(o.get("kind"), f"{where}.kind", Kind),
            path=path,
            sha256=digest,
            access=tuple(rules),
        ))
    return tuple(out)


def _rules(r: _Reader, principals: tuple[Principal, ...], objects: tuple[ExecutorObject, ...],
           backend: Backend | None, services: frozenset[str]) -> None:
    roles = [p.role for p in principals]
    if roles.count(Role.ADMINISTRATIVE) != 1:
        r.fail("principals", "must hold exactly one administrative principal")
    if Role.RUNNER not in roles:
        r.fail("principals", "must hold at least one runner")
    elevated = backend is Backend.CODEX_ELEVATED
    for role in (Role.SANDBOX, Role.SANDBOX_GROUP):
        if elevated and role not in roles:
            r.fail("principals", f"Codex's elevated sandbox needs a {role.value} principal")
        if not elevated and backend is not None and role in roles:
            r.fail("principals", f"a {role.value} principal belongs only to Codex's elevated "
                                 "sandbox")
    if elevated and not services:
        r.fail("services_absent", "Codex's elevated sandbox needs its provisioning service "
                                  "named as absent")
    for p in principals:
        where = f"principal {p.id!r}"
        for both in sorted(p.member_of & p.not_member_of):
            r.fail(where, f"{both} is both a required and a forbidden group")
        for both in sorted(p.rights_held & p.rights_absent):
            r.fail(where, f"{both} is both held and absent")
        for right in sorted(p.rights_held & set(DENIAL_OF)):
            if DENIAL_OF[right] not in p.rights_absent:
                r.fail(where, f"holds {right}, so must name {DENIAL_OF[right]} as absent: "
                              "a denial overrides the right")
        if p.role is Role.ADMINISTRATIVE:
            continue
        if ADMINISTRATORS_SID not in p.not_member_of:
            r.fail(where, f"must name Administrators ({ADMINISTRATORS_SID}) as a forbidden group")
        logon = LOGON_RIGHT_OF.get(p.role)
        if logon is not None and logon not in p.rights_held:
            noun = "runner" if p.role is Role.RUNNER else "sandbox account"
            r.fail(where, f"a {noun} must hold {logon}: it is the logon it runs with")
        if p.role is Role.SANDBOX and not SANDBOX_DENIALS <= p.rights_held:
            missing = ", ".join(sorted(SANDBOX_DENIALS - p.rights_held))
            r.fail(where, f"a sandbox account must hold {missing}")
    groups = {p.sid for p in principals if p.role is Role.SANDBOX_GROUP}
    for p in principals:
        if p.role is Role.SANDBOX and groups and not groups <= p.member_of:
            r.fail(f"principal {p.id!r}", "a sandbox account must be a member of the "
                                          "sandbox group")
    others = [p.id for p in principals if p.role is not Role.ADMINISTRATIVE]
    for o in objects:
        where = f"object {o.id!r}"
        if o.state is StateClass.RUN:
            if o.sha256 is not None or o.access:
                r.fail(where, "a run object must exist only during a run, so it carries no "
                              "digest and no access rule")
            continue
        if o.state is None:
            continue
        if o.kind is Kind.FILE and o.sha256 is None:
            r.fail(where, "a persistent file must carry its sha256")
        if o.kind is Kind.DIRECTORY and o.sha256 is not None:
            r.fail(where, "a directory has no sha256")
        must_forbid = SEALED_FORBIDS if o.state is StateClass.SEALED else PERSISTENT_FORBIDS
        if o.state is StateClass.SEALED and o.kind is not Kind.FILE:
            r.fail(where, "a sealed seed is a file")
        by_principal = {rule.principal: rule for rule in o.access}
        for pid in others:
            rule = by_principal.get(pid)
            if rule is None:
                r.fail(where, f"has no access rule for {pid!r}; an absent rule never passes")
                continue
            missing = must_forbid - rule.forbidden
            if missing:
                r.fail(where, f"must forbid {', '.join(sorted(missing))} to {pid!r}")


def _images(r: _Reader, value: Any, principals: tuple[Principal, ...],
            objects: tuple[ExecutorObject, ...], backend: Backend | None) -> tuple[Image, ...]:
    if not isinstance(value, list) or not value:
        r.fail("images", "must be a non-empty list: a run starts at least one image")
        return ()
    roles = {p.id: p.role for p in principals}
    by_id = {o.id: o for o in objects}
    out: list[Image] = []
    pairs: set[tuple[str, str]] = set()
    for index, raw in enumerate(value):
        where = f"images[{index}]"
        i = r.mapping(raw, where, _IMAGE)
        oid = r.text(i.get("object"), f"{where}.object", _ID)
        opener = r.text(i.get("opened_by"), f"{where}.opened_by", _ID)
        host = i.get("in_process_of")
        if host is not None:
            host = r.text(host, f"{where}.in_process_of", _ID)
        search = r.choice(i.get("search"), f"{where}.search", Search)
        if host is None and search is Search.IMAGE_DIRECTORY:
            r.fail(f"{where}.search", "an executable's own directory is its process's "
                                      "application directory: it names 'application'")
        o = by_id.get(oid)
        if oid and o is None:
            r.fail(f"{where}.object", f"{oid!r} is not an object of this contract")
        elif o is not None and (o.state is not StateClass.PROVISIONED or o.kind is not Kind.FILE):
            r.fail(f"{where}.object", f"{oid!r} is not a provisioned file")
        if opener and roles.get(opener) not in ACCOUNT_ROLES:
            r.fail(f"{where}.opened_by", f"{opener!r} is not a runner or sandbox account "
                                         "of this contract")
        elif o is not None:
            rule = next((x for x in o.access if x.principal == opener), None)
            if rule is None or not {"read", "execute"} <= rule.required:
                r.fail(where, f"{oid!r} must require read and execute for {opener!r}, "
                              "who opens it")
        if (oid, opener) in pairs:
            r.fail(where, f"{oid!r} opened by {opener!r} is listed twice")
        pairs.add((oid, opener))
        out.append(Image(object=oid, opened_by=opener, in_process_of=host,
                         search=search or Search.APPLICATION))
    own = {(i.object, i.opened_by) for i in out if i.in_process_of is None}
    for index, image in enumerate(out):
        if image.in_process_of is None:
            continue
        if (image.in_process_of, image.opened_by) not in own:
            r.fail(f"images[{index}].in_process_of",
                   f"{image.in_process_of!r} is not an image {image.opened_by!r} opens as "
                   "its own process's executable")
    if backend is Backend.CODEX_ELEVATED and not any(
            roles.get(i.opened_by) is Role.SANDBOX for i in out):
        r.fail("images", "Codex's elevated sandbox starts its command as a sandbox account, "
                         "so a sandbox account must open at least one image")
    return tuple(out)
