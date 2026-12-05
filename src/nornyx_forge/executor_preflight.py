"""The read-only preflight: does this host hold what the executor contract says?

WHAT THIS IS. A pure comparison. An observer reads the host's facts for one
admitted contract (`executor_contract`) and passes them in as an
`Observation`; `evaluate` compares them with the contract and returns a
report. Every difference is a finding with its own code, and any finding
refuses the run before a logon exists. Nothing here reads the host, starts a
process or writes a file.

AN ABSENT FACT NEVER PASSES. Every fact an observer could not read is None,
and None is a FACT_NOT_OBSERVED finding, never a match: a preflight that
could not look has not seen a clean host.

WHAT IS COMPARED:
  identity        the preflight runs as the contract's administrative
                  principal, in the session kind and elevation it names;
  principals      each exists and is enabled or disabled as named, is in
                  every group it must be in and none it must not, and holds
                  every logon right it must hold and none it must not;
  leftovers       no process runs under a runner or sandbox account and no
                  profile of one is present;
  objects         each persistent object exists, is the kind named, has the
                  digest named, and grants each principal every right its
                  rule requires and none its rule forbids, by effective access;
  ancestors       no directory above a persistent object grants a principal
                  that is not administrative the right to delete it, delete
                  its children, or change its permissions or owner, by
                  effective access. An object's own mask says nothing about
                  deleting it through its parent, so each directory above it
                  is observed on its own;
  run state       no run object exists;
  services        no service the contract names as absent is present.

THE REPORT IS DIGEST-BOUND. It names the contract's SHA-256 and holds the
observation and its SHA-256, and `report_sha256` is taken over the report's
canonical JSON. A gate binds a run to one report by that digest;
`verify_report` reads a report back only if its bytes have that digest, its
contract is the one expected, and its verdict is a pass.

WHAT A PASS DOES NOT ESTABLISH. That the observer read the right host or
read it truthfully, that the facts still hold when the run starts, that the
run is authorized, or any confinement property.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from nornyx_forge.executor_contract import (
    ACCESS_MASKS,
    ACCOUNT_ROLES,
    ANCESTOR_FORBIDDEN_MASK,
    PERSISTENT,
    ExecutorContract,
    Kind,
    StateClass,
    canonical_json,
)

REPORT_SCHEMA = "nornyx.forge.executor_preflight_report.v1"


class Code(str, Enum):
    FACT_NOT_OBSERVED = "FACT_NOT_OBSERVED"
    IDENTITY = "IDENTITY"
    LAUNCH_CONTEXT = "LAUNCH_CONTEXT"
    PRINCIPAL_ABSENT = "PRINCIPAL_ABSENT"
    PRINCIPAL_STATE = "PRINCIPAL_STATE"
    MEMBERSHIP_MISSING = "MEMBERSHIP_MISSING"
    MEMBERSHIP_FORBIDDEN = "MEMBERSHIP_FORBIDDEN"
    RIGHT_MISSING = "RIGHT_MISSING"
    RIGHT_FORBIDDEN = "RIGHT_FORBIDDEN"
    LEFTOVER_PROCESS = "LEFTOVER_PROCESS"
    LEFTOVER_PROFILE = "LEFTOVER_PROFILE"
    OBJECT_ABSENT = "OBJECT_ABSENT"
    OBJECT_KIND = "OBJECT_KIND"
    DIGEST = "DIGEST"
    ACCESS_MISSING = "ACCESS_MISSING"
    ACCESS_EXCESS = "ACCESS_EXCESS"
    ANCESTOR_ACCESS = "ANCESTOR_ACCESS"
    RUN_STATE_PRESENT = "RUN_STATE_PRESENT"
    SERVICE_PRESENT = "SERVICE_PRESENT"


@dataclass(frozen=True)
class LaunchFacts:
    user_sid: str | None = None
    session: str | None = None
    elevated: bool | None = None


@dataclass(frozen=True)
class PrincipalFacts:
    exists: bool | None = None
    enabled: bool | None = None
    groups: frozenset[str] | None = None
    #: Logon rights held through the SID itself or any group it is in.
    rights: frozenset[str] | None = None
    processes: int | None = None
    profile_present: bool | None = None


@dataclass(frozen=True)
class ObjectFacts:
    exists: bool | None = None
    kind: str | None = None
    sha256: str | None = None
    #: The effective access mask granted to each principal SID.
    access: Mapping[str, int | None] = field(default_factory=dict)


@dataclass(frozen=True)
class Observation:
    launch: LaunchFacts = LaunchFacts()
    #: Keyed by principal SID.
    principals: Mapping[str, PrincipalFacts] = field(default_factory=dict)
    #: Keyed by the contract's object id.
    objects: Mapping[str, ObjectFacts] = field(default_factory=dict)
    #: Keyed by service name: whether it is present.
    services: Mapping[str, bool | None] = field(default_factory=dict)
    #: Keyed by each of the contract's protected ancestors, as it spells them:
    #: the effective access mask granted to each principal SID.
    ancestors: Mapping[str, Mapping[str, int | None]] = field(default_factory=dict)

    def as_document(self) -> dict[str, Any]:
        def names(value: frozenset[str] | None) -> list[str] | None:
            return None if value is None else sorted(value)

        return {
            "launch": {"user_sid": self.launch.user_sid, "session": self.launch.session,
                       "elevated": self.launch.elevated},
            "principals": {
                sid: {"exists": f.exists, "enabled": f.enabled, "groups": names(f.groups),
                      "rights": names(f.rights), "processes": f.processes,
                      "profile_present": f.profile_present}
                for sid, f in sorted(self.principals.items())
            },
            "objects": {
                oid: {"exists": f.exists, "kind": f.kind, "sha256": f.sha256,
                      "access": {sid: mask for sid, mask in sorted(f.access.items())}}
                for oid, f in sorted(self.objects.items())
            },
            "services": dict(sorted(self.services.items())),
            "ancestors": {
                path: {sid: mask for sid, mask in sorted(masks.items())}
                for path, masks in sorted(self.ancestors.items())
            },
        }


@dataclass(frozen=True)
class Finding:
    code: Code
    subject: str
    detail: str


class _Findings:
    def __init__(self) -> None:
        self.items: list[Finding] = []

    def add(self, code: Code, subject: str, detail: str) -> None:
        self.items.append(Finding(code, subject, detail))

    def observed(self, value: Any, subject: str, fact: str) -> bool:
        if value is None:
            self.add(Code.FACT_NOT_OBSERVED, subject, f"{fact} was not observed")
            return False
        return True


def evaluate(contract: ExecutorContract, observation: Observation) -> dict[str, Any]:
    """The preflight report for one contract and one observation."""
    f = _Findings()
    _identity(contract, observation.launch, f)
    for principal in contract.principals:
        facts = observation.principals.get(principal.sid, PrincipalFacts())
        _principal(principal, facts, f)
    for obj in contract.objects:
        facts = observation.objects.get(obj.id, ObjectFacts())
        _object(contract, obj, facts, f)
    for path in contract.protected_ancestors:
        _ancestor(contract, path, observation.ancestors.get(path, {}), f)
    for name in contract.services_absent:
        present = observation.services.get(name)
        if f.observed(present, f"service {name}", "whether it is present") and present:
            f.add(Code.SERVICE_PRESENT, f"service {name}", "is present and must be absent")
    findings = sorted(f.items, key=lambda x: (x.subject, x.code.value, x.detail))
    document = observation.as_document()
    return {
        "schema": REPORT_SCHEMA,
        "contract_sha256": contract.sha256,
        "verdict": "refused" if findings else "pass",
        "findings": [{"code": x.code.value, "subject": x.subject, "detail": x.detail}
                     for x in findings],
        "observation": document,
        "observation_sha256": hashlib.sha256(canonical_json(document)).hexdigest(),
    }


def _identity(contract: ExecutorContract, launch: LaunchFacts, f: _Findings) -> None:
    subject = "launch context"
    if f.observed(launch.user_sid, subject, "the preflight's own user"):
        if launch.user_sid != contract.administrative.sid:
            f.add(Code.IDENTITY, subject, "the preflight does not run as the administrative "
                                          "principal")
    if f.observed(launch.session, subject, "the session kind"):
        if launch.session != contract.launch_context.session.value:
            f.add(Code.LAUNCH_CONTEXT, subject,
                  f"the session is {launch.session!r}, not "
                  f"{contract.launch_context.session.value!r}")
    if f.observed(launch.elevated, subject, "the token's elevation"):
        if launch.elevated is not contract.launch_context.elevated:
            f.add(Code.LAUNCH_CONTEXT, subject,
                  f"the token's elevation is {launch.elevated}, not "
                  f"{contract.launch_context.elevated}")


def _principal(p: Any, facts: PrincipalFacts, f: _Findings) -> None:
    subject = f"principal {p.id}"
    if not f.observed(facts.exists, subject, "whether it exists"):
        return
    if not facts.exists:
        f.add(Code.PRINCIPAL_ABSENT, subject, "does not exist")
        return
    if f.observed(facts.enabled, subject, "whether it is enabled"):
        if facts.enabled is not p.enabled:
            f.add(Code.PRINCIPAL_STATE, subject,
                  f"is {'enabled' if facts.enabled else 'disabled'}, and must be "
                  f"{'enabled' if p.enabled else 'disabled'}")
    if f.observed(facts.groups, subject, "its group memberships"):
        for group in sorted(p.member_of - facts.groups):
            f.add(Code.MEMBERSHIP_MISSING, subject, f"is not a member of {group}")
        for group in sorted(p.not_member_of & facts.groups):
            f.add(Code.MEMBERSHIP_FORBIDDEN, subject, f"is a member of {group}")
    if f.observed(facts.rights, subject, "its logon rights"):
        for right in sorted(p.rights_held - facts.rights):
            f.add(Code.RIGHT_MISSING, subject, f"does not hold {right}")
        for right in sorted(p.rights_absent & facts.rights):
            f.add(Code.RIGHT_FORBIDDEN, subject, f"holds {right}")
    if p.role not in ACCOUNT_ROLES:
        return
    if f.observed(facts.processes, subject, "the processes running under it"):
        if facts.processes:
            f.add(Code.LEFTOVER_PROCESS, subject, f"{facts.processes} process(es) run under it")
    if f.observed(facts.profile_present, subject, "whether its profile is present"):
        if facts.profile_present:
            f.add(Code.LEFTOVER_PROFILE, subject, "its profile is present")


def _object(contract: ExecutorContract, o: Any, facts: ObjectFacts, f: _Findings) -> None:
    subject = f"object {o.id}"
    if not f.observed(facts.exists, subject, "whether it exists"):
        return
    if o.state is StateClass.RUN:
        if facts.exists:
            f.add(Code.RUN_STATE_PRESENT, subject, "run state exists before the run")
        return
    if o.state not in PERSISTENT:
        return
    if not facts.exists:
        f.add(Code.OBJECT_ABSENT, subject, "does not exist")
        return
    if f.observed(facts.kind, subject, "its kind") and facts.kind != o.kind.value:
        f.add(Code.OBJECT_KIND, subject, f"is a {facts.kind}, not a {o.kind.value}")
    if o.kind is Kind.FILE and o.sha256 is not None:
        if f.observed(facts.sha256, subject, "its sha256") and facts.sha256 != o.sha256:
            f.add(Code.DIGEST, subject, "its sha256 differs from the contract's")
    for rule in o.access:
        sid = contract.principal(rule.principal).sid
        mask = facts.access.get(sid)
        if not f.observed(mask, subject, f"the effective access of {rule.principal}"):
            continue
        for name in sorted(rule.required):
            need = ACCESS_MASKS[name][0]
            if mask & need != need:
                f.add(Code.ACCESS_MISSING, subject, f"{rule.principal} lacks {name}")
        for name in sorted(rule.forbidden):
            if mask & ACCESS_MASKS[name][1]:
                f.add(Code.ACCESS_EXCESS, subject, f"{rule.principal} has {name}")


def _ancestor(contract: ExecutorContract, path: str, masks: Mapping[str, int | None],
              f: _Findings) -> None:
    subject = f"ancestor {path}"
    for principal in contract.others:
        mask = masks.get(principal.sid)
        if not f.observed(mask, subject, f"the effective access of {principal.id}"):
            continue
        if mask & ANCESTOR_FORBIDDEN_MASK:
            f.add(Code.ANCESTOR_ACCESS, subject,
                  f"{principal.id} may delete, rename or re-permission what is under it")


def report_bytes(report: Mapping[str, Any]) -> bytes:
    return canonical_json(report)


def report_sha256(report: Mapping[str, Any]) -> str:
    return hashlib.sha256(report_bytes(report)).hexdigest()


class ReportRefused(ValueError):
    """A report that cannot bind a run."""


def verify_report(data: bytes, *, expected_sha256: str, contract_sha256: str) -> dict[str, Any]:
    """Read a report back, only if it is exactly the bound one and a pass."""
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ReportRefused("the report's bytes do not have the bound digest")
    try:
        report = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ReportRefused(f"the report is not JSON: {exc}") from exc
    if not isinstance(report, dict) or report.get("schema") != REPORT_SCHEMA:
        raise ReportRefused("the report is not a preflight report")
    if canonical_json(report) != data:
        raise ReportRefused("the report is not in canonical form")
    if report.get("contract_sha256") != contract_sha256:
        raise ReportRefused("the report is about another contract")
    observation = report.get("observation")
    if hashlib.sha256(canonical_json(observation)).hexdigest() != report.get(
            "observation_sha256"):
        raise ReportRefused("the report's observation does not have its digest")
    if report.get("verdict") != "pass" or report.get("findings") != []:
        raise ReportRefused("the preflight refused this host")
    return report
