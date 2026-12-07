"""A synthetic executor contract and a host that matches it.

Every SID, path and digest here is invented. No instance data of a real
executor is in this repository.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
from collections.abc import Callable, Mapping
from typing import Any

from pe_builder import build_image

from nornyx_forge.executor_contract import (
    PERSISTENT_FORBIDS,
    SEALED_FORBIDS,
    ExecutorContract,
    load_contract,
)
from nornyx_forge.executor_launch import BATCH_LOGON_SID, TokenFacts
from nornyx_forge.executor_preflight import (
    LaunchFacts,
    ModuleFacts,
    ObjectFacts,
    Observation,
    PrincipalFacts,
    loading_closure,
)
from nornyx_forge.pe_imports import AMD64

DOMAIN = "S-1-5-21-1000-2000-3000"
ADMIN = f"{DOMAIN}-500"
RUNNER = f"{DOMAIN}-1001"
SANDBOX_OFFLINE = f"{DOMAIN}-1002"
SANDBOX_ONLINE = f"{DOMAIN}-1003"
SANDBOX_GROUP = f"{DOMAIN}-1004"
USERS = "S-1-5-32-545"
ADMINISTRATORS = "S-1-5-32-544"
SERVICE = "CodexSandboxProvisioning"

SYSTEM = "C:\\Windows\\System32"

#: The files the passing host's loading closures reach, by lower-cased path:
#: each image's import and delay-import names. The provider imports a helper
#: beside it, a system module, an API set and, by delay, another system module.
FILES: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "c:\\zf\\codex\\codex.exe": (("helper.dll", "KERNEL32.dll",
                                  "api-ms-win-core-synch-l1-2-0.dll"), ("ole32.dll",)),
    "c:\\zf\\codex\\helper.dll": (("kernel32.dll",), ()),
    "c:\\zf\\tools\\probe.exe": (("KERNEL32.dll",), ()),
    "c:\\windows\\system32\\kernel32.dll": (("ntdll.dll",), ()),
    "c:\\windows\\system32\\ole32.dll": (("USER32.dll",), ()),
}
#: The API sets the passing host implements, by lower-cased name.
API_SETS = frozenset({"api-ms-win-core-synch-l1-2-0.dll"})
#: Their bytes: synthetic images whose tables name exactly those modules.
IMAGES = {path: build_image(static, delayed) for path, (static, delayed) in FILES.items()}


def passing_token(user_sid: str = RUNNER, logon_sid: str = "S-1-5-5-0-777",
                  **overrides: Any) -> TokenFacts:
    """A token every check of `judge_token` passes: a batch logon at Medium
    integrity, of the default elevation type, with no linked token, in
    session 0, holding Users, the batch group and its logon SID, each
    enabled."""
    attributes = ((BATCH_LOGON_SID, 0x7), ("S-1-5-32-545", 0x7), (logon_sid, 0xC0000007))
    facts = TokenFacts(user_sid=user_sid, logon_sid=logon_sid,
                       groups=frozenset(s for s, _ in attributes), elevated=False,
                       integrity_rid=0x2000, group_attributes=tuple(sorted(attributes)),
                       elevation_type=1, linked_token=False, session_id=0)
    return dataclasses.replace(facts, **overrides)


def sha256_of(path: str) -> str:
    return hashlib.sha256(IMAGES[path.lower()]).hexdigest()


GATE_SHA = "1" * 64
PROVIDER_SHA = sha256_of("c:\\zf\\codex\\codex.exe")
SEED_SHA = "3" * 64
HELPER_SHA = sha256_of("c:\\zf\\codex\\helper.dll")
PROBE_SHA = sha256_of("c:\\zf\\tools\\probe.exe")

DENIALS = ["SeDenyBatchLogonRight", "SeDenyNetworkLogonRight",
           "SeDenyRemoteInteractiveLogonRight", "SeDenyServiceLogonRight"]
#: A sandbox account logs on interactively, and every other way is denied.
SANDBOX_HELD = [*DENIALS, "SeInteractiveLogonRight"]

#: Effective masks the passing host grants.
READ_EXECUTE = 0x1200A9
CONTROL_ONLY = 0x20000 | 0x0080  # READ_CONTROL and FILE_READ_ATTRIBUTES: not content


def _principal(pid: str, role: str, sid: str, *, member_of=(), held=(), absent=()) -> dict:
    return {
        "id": pid, "role": role, "sid": sid, "enabled": True,
        "member_of": list(member_of),
        "not_member_of": [] if role == "administrative" else [ADMINISTRATORS],
        "rights_held": list(held), "rights_absent": list(absent),
    }


NON_ADMIN = ("runner", "sandbox_offline", "sandbox_online", "sandbox_group")


def _rules(required: dict[str, list[str]] | None = None, *, sealed: bool = False) -> list[dict]:
    required = required or {}
    forbids = sorted(SEALED_FORBIDS if sealed else PERSISTENT_FORBIDS)
    return [{"principal": pid, "required": required.get(pid, []), "forbidden": forbids}
            for pid in NON_ADMIN]


def contract_document() -> dict[str, Any]:
    """An elevated-sandbox contract every rule admits."""
    rx = ["execute", "read"]
    return copy.deepcopy({
        "schema": "nornyx.forge.executor_contract.v2",
        "backend": "codex_elevated_sandbox",
        "desktop_policy": "per_run_desktop_in_interactive_station",
        "launch_context": {"session": "service", "elevated": True},
        "principals": [
            _principal("admin", "administrative", ADMIN),
            _principal("runner", "runner", RUNNER, member_of=[USERS],
                       held=["SeBatchLogonRight"],
                       absent=["SeDenyBatchLogonRight", "SeInteractiveLogonRight"]),
            _principal("sandbox_offline", "sandbox", SANDBOX_OFFLINE,
                       member_of=[USERS, SANDBOX_GROUP], held=SANDBOX_HELD,
                       absent=["SeDenyInteractiveLogonRight"]),
            _principal("sandbox_online", "sandbox", SANDBOX_ONLINE,
                       member_of=[USERS, SANDBOX_GROUP], held=SANDBOX_HELD,
                       absent=["SeDenyInteractiveLogonRight"]),
            _principal("sandbox_group", "sandbox_group", SANDBOX_GROUP),
        ],
        "objects": [
            {"id": "forge_zone", "class": "provisioned", "kind": "directory",
             "path": "C:\\zf", "sha256": None, "access": _rules()},
            {"id": "gate", "class": "provisioned", "kind": "file",
             "path": "C:\\zf\\gate\\run-act.ps1", "sha256": GATE_SHA, "access": _rules()},
            {"id": "tools", "class": "provisioned", "kind": "directory",
             "path": "C:\\zf\\tools", "sha256": None,
             "access": _rules({"runner": rx, "sandbox_offline": rx, "sandbox_online": rx,
                               "sandbox_group": rx})},
            {"id": "provider", "class": "provisioned", "kind": "file",
             "path": "C:\\zf\\codex\\codex.exe", "sha256": PROVIDER_SHA,
             "access": _rules({"runner": rx})},
            {"id": "provider_helper", "class": "provisioned", "kind": "file",
             "path": "C:\\zf\\codex\\helper.dll", "sha256": HELPER_SHA,
             "access": _rules({"runner": rx})},
            {"id": "probe", "class": "provisioned", "kind": "file",
             "path": "C:\\zf\\tools\\probe.exe", "sha256": PROBE_SHA,
             "access": _rules({"sandbox_offline": rx, "sandbox_online": rx})},
            {"id": "seed_config", "class": "sealed", "kind": "file",
             "path": "C:\\zf\\seeds\\config.toml", "sha256": SEED_SHA,
             "access": _rules(sealed=True)},
            {"id": "run_home", "class": "run", "kind": "directory",
             "path": "C:\\zr\\codex\\run", "sha256": None, "access": []},
        ],
        "environment": {"names": ["PATH", "ProgramData", "SystemRoot", "TEMP", "TMP",
                                  "USERPROFILE"]},
        "services_absent": [SERVICE],
        "images": [
            {"object": "provider", "opened_by": "runner", "in_process_of": None,
             "search": "application"},
            {"object": "probe", "opened_by": "sandbox_offline", "in_process_of": None,
             "search": "application"},
            {"object": "probe", "opened_by": "sandbox_online", "in_process_of": None,
             "search": "application"},
        ],
    })


def gate_only_document() -> dict[str, Any]:
    """The same executor with no inner sandbox."""
    doc = contract_document()
    doc["backend"] = "gate_principal_only"
    doc["principals"] = [p for p in doc["principals"] if p["role"] not in
                         ("sandbox", "sandbox_group")]
    doc["services_absent"] = []
    doc["images"] = [i for i in doc["images"] if i["opened_by"] == "runner"]
    for obj in doc["objects"]:
        obj["access"] = [r for r in obj["access"] if r["principal"] == "runner"]
    return doc


def contract():
    return load_contract(contract_document())


#: The directories above the persistent objects, as the contract spells them.
ANCESTORS = ("C:\\", "C:\\zf", "C:\\zf\\codex", "C:\\zf\\gate", "C:\\zf\\seeds",
             "C:\\zf\\tools")

SIDS = {"admin": ADMIN, "runner": RUNNER, "sandbox_offline": SANDBOX_OFFLINE,
        "sandbox_online": SANDBOX_ONLINE, "sandbox_group": SANDBOX_GROUP}

#: The accounts that open an image.
OPENERS = (RUNNER, SANDBOX_OFFLINE, SANDBOX_ONLINE)


def module_facts(path: str, files: Mapping[str, Any] = FILES) -> ModuleFacts:
    """What the passing host holds at `path`."""
    entry = files.get(path.lower())
    if entry is None:
        return ModuleFacts(exists=False)
    static, delayed = entry
    # A known path keeps its image's digest; any other is built from its tables.
    data = IMAGES.get(path.lower()) or build_image(static, delayed)
    return ModuleFacts(exists=True, kind="file", sha256=hashlib.sha256(data).hexdigest(),
                       image=True,
                       machine=AMD64, static=tuple(static), delayed=tuple(delayed),
                       access={sid: READ_EXECUTE for sid in OPENERS})


def api_set_facts(name: str) -> bool | None:
    """Whether the passing host implements the API set `name`."""
    return name.lower() in API_SETS


def observe_closure(c: ExecutorContract, look: Callable[[str], ModuleFacts] = module_facts,
                    api_set: Callable[[str], bool | None] = api_set_facts
                    ) -> tuple[dict[str, ModuleFacts], dict[str, bool | None]]:
    """What an observer records: every path the closure looks at, and every
    API set it asks about."""
    seen: dict[str, ModuleFacts] = {}
    sets: dict[str, bool | None] = {}

    def recording(path: str) -> ModuleFacts:
        return seen.setdefault(path.lower(), look(path))

    def asking(name: str) -> bool | None:
        return sets.setdefault(name.lower(), api_set(name))

    loading_closure(c, SYSTEM, recording, asking)
    return seen, sets


def observe_modules(c: ExecutorContract,
                    look: Callable[[str], ModuleFacts] = module_facts) -> dict[str, ModuleFacts]:
    """The module facts an observer records: every path the closure looks at."""
    return observe_closure(c, look)[0]


def passing_observation() -> Observation:
    """The facts of a host that matches `contract_document()` exactly."""
    every = {sid: CONTROL_ONLY for sid in SIDS.values()}
    readable = dict(every, **{RUNNER: READ_EXECUTE, SANDBOX_OFFLINE: READ_EXECUTE,
                              SANDBOX_ONLINE: READ_EXECUTE, SANDBOX_GROUP: READ_EXECUTE})
    return Observation(
        launch=LaunchFacts(user_sid=ADMIN, session="service", elevated=True),
        principals={
            # The administrative principal runs the preflight itself, so its
            # processes are not leftovers; a group runs nothing.
            ADMIN: PrincipalFacts(exists=True, enabled=True,
                                  groups=frozenset({ADMINISTRATORS, USERS}),
                                  rights=frozenset({"SeInteractiveLogonRight"}),
                                  processes=7, profile_present=True),
            RUNNER: PrincipalFacts(exists=True, enabled=True, groups=frozenset({USERS}),
                                   rights=frozenset({"SeBatchLogonRight"}),
                                   processes=0, profile_present=False),
            SANDBOX_OFFLINE: PrincipalFacts(exists=True, enabled=True,
                                            groups=frozenset({USERS, SANDBOX_GROUP}),
                                            rights=frozenset(SANDBOX_HELD),
                                            processes=0, profile_present=False),
            SANDBOX_ONLINE: PrincipalFacts(exists=True, enabled=True,
                                           groups=frozenset({USERS, SANDBOX_GROUP}),
                                           rights=frozenset(SANDBOX_HELD),
                                           processes=0, profile_present=False),
            SANDBOX_GROUP: PrincipalFacts(exists=True, enabled=True, groups=frozenset(),
                                          rights=frozenset(), processes=None,
                                          profile_present=None),
        },
        objects={
            "forge_zone": ObjectFacts(exists=True, kind="directory", access=dict(every)),
            "gate": ObjectFacts(exists=True, kind="file", sha256=GATE_SHA, access=dict(every)),
            "tools": ObjectFacts(exists=True, kind="directory", access=dict(readable)),
            "provider": ObjectFacts(exists=True, kind="file", sha256=PROVIDER_SHA,
                                    access=dict(every, **{RUNNER: READ_EXECUTE})),
            "provider_helper": ObjectFacts(exists=True, kind="file", sha256=HELPER_SHA,
                                           access=dict(every, **{RUNNER: READ_EXECUTE})),
            "probe": ObjectFacts(exists=True, kind="file", sha256=PROBE_SHA,
                                 access=dict(every, **{SANDBOX_OFFLINE: READ_EXECUTE,
                                                       SANDBOX_ONLINE: READ_EXECUTE})),
            "seed_config": ObjectFacts(exists=True, kind="file", sha256=SEED_SHA,
                                       access=dict(every)),
            "run_home": ObjectFacts(exists=False),
        },
        services={SERVICE: False},
        # Traversing and listing are not deleting: every principal may read
        # and execute the directories above the objects, and no more.
        ancestors={path: {sid: READ_EXECUTE for sid in SIDS.values() if sid != ADMIN}
                   for path in ANCESTORS},
        system_directory=SYSTEM,
        files=observe_modules(contract()),
        api_sets=observe_closure(contract())[1],
    )
