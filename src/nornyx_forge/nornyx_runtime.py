from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable

from . import __version__
from .approval_trust import (
    ACTION_TRUST_DOMAIN,
    ApprovalTrustStore,
    AuthorityDecision,
    TrustStoreUnavailable,
    authenticate_action_grant,
    canonical_grant_payload,
)
from .governed_subject import (
    GovernanceIntegrityState,
    RuntimeSubject,
    TrustConfiguration,
)
from .util import write_json

RUNTIME_CONTRACT = ".nornyx/contracts/runtime_network.nyx"
_REVISION_RE = re.compile(r"^(?:git:[0-9a-f]{40}|git:[0-9a-f]{64}|sha256:[0-9a-f]{64})$")


def runtime_as_of(explicit: str | None = None) -> str:
    """Return the instant temporal validity is judged against.

    The trusted source is the real clock. There is deliberately no environment
    override: one existed, and it revived an expired approval and backdated the
    ledger record of its consumption. An environment variable is ambient
    authority — anything in the process can set it, nothing declares that it
    did, and the resulting evidence looks identical to an honest run.

    ``explicit`` is the injection point for deterministic tests. It is a real
    argument a caller must pass on purpose, so a governed path that does not
    pass one cannot be steered from outside.
    """

    if explicit is None:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not explicit.strip():
        raise ValueError("an explicit evaluation instant must not be blank")
    try:
        parsed = datetime.fromisoformat(explicit.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(
            f"evaluation instant must be an ISO-8601 timestamp, got {explicit!r}"
        ) from exc
    if parsed.tzinfo is None:
        raise ValueError(f"evaluation instant must be timezone-aware, got {explicit!r}")
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_UNSAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

#: Event type the boundary records when a released effect RETURNS.
#:
#: `record_observation("tool_invoked", ...)` at the success terminal. The real
#: `EvidenceRecorder.validate()` surfaces it in `counts_by_type`; nothing in
#: the production report is called `observations` or `events`.
EFFECT_RAN_EVENT = "tool_invoked"


def _reports_a_release(path: Path) -> bool:
    """Does this report record that a consequential effect was RELEASED?

    THIS READ TWO KEYS THE PRODUCTION RECORDER NEVER EMITS. Its docstring said
    a completed effect leaves "a `tool_invoked` observation", and it looked for
    `body["observations"]` and `body["events"]`. Extracting the installed
    `nornyx.agentic.validate_runtime_events` return shape mechanically gives:

        contract_digest, counts_by_type, diagnostics, event_count,
        events_schema, events_schema_version, limitations, mission_count,
        network_id, network_lock_digest, safety, schema, status,
        subject_revision

    FOURTEEN, not nineteen. The list above once carried five more --
    `external_connectors_used`, `models_called`, `network_used`,
    `producers_executed`, `tools_executed` -- because the extraction walked
    every dict literal in the function and credited the keys of the NESTED
    `safety` sub-dict as top-level. `tools_executed` is not a top-level key at
    all; it lives under `safety` and is a BOOL, not a list.

    No `observations`. No `events`. Those two keys exist in exactly one place
    in this repository: `_Recorder`, the test double -- which is the only
    recorder any test installs. So the regression that pins this behaviour,
    `test_a_retry_never_destroys_the_record_that_the_effect_ran`, passed its
    "returns" case against a shape production does not produce, while on the
    real path a retry TRUNCATED the record that the effect ran and left one
    artifact saying the act was withheld.

    The completed-effect trace in a real report is `counts_by_type`, keyed by
    event type. `effect_release` is written by `_emit_evidence` itself and is
    the raised-effect trace.

    An unreadable or non-conforming file is treated as recording a release: the
    question is "may I truncate this?", and the safe answer when the content
    cannot be established is no.
    """
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return True
    if not isinstance(body, dict):
        return True
    if body.get("effect_release"):
        return True
    counts = body.get("counts_by_type")
    if isinstance(counts, dict) and counts.get(EFFECT_RAN_EVENT):
        return True
    # A `tools_executed` clause used to sit here and was DEAD on every real
    # report, for the reason above. Removed rather than repaired: `safety`'s
    # `tools_executed` is a boolean about the run as a whole, not a record that
    # THIS attempt released an effect, and reading it would be the same
    # substitution one level down.
    return False


def evidence_storage_key(value: str) -> str:
    """A filesystem-safe, collision-resistant key for a caller-supplied id.

    Sanitising alone is not enough. Replacing separators maps ``a/b`` and ``a_b``
    onto the same name, so closing a traversal would open an overwrite: one
    mission could silently replace another mission's decision evidence,
    including the record of a refused high-risk effect.

    So the key is a readable slug plus a digest of the *original* identifier.
    The slug is for humans reading a directory listing; the digest is what makes
    it unique. The real identifier is kept inside the payload — a filename is
    storage identity, never governance identity.
    """
    slug = _UNSAFE_NAME_RE.sub("_", value).strip("._")[:64] or "unnamed"
    fingerprint = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    return f"{slug}--{fingerprint}"


def _safe_evidence_name(value: str) -> str:
    """Deprecated alias; kept so existing call sites cannot regress silently."""
    return evidence_storage_key(value)


class UnknownRiskLevel(ValueError):
    """A risk label outside the declared vocabulary."""


#: The complete risk vocabulary. Closed, deliberately: a label this does not
#: recognise is not "probably low", it is a label nobody has classified.
RISK_LEVELS = frozenset({"low", "medium", "high", "critical"})

#: Distinct from HUMAN_APPROVAL_REQUIRED. "I do not know what this act is" and
#: "I know it is consequential and nobody approved it" call for different fixes.
RISK_LEVEL_UNKNOWN = "RISK_LEVEL_UNKNOWN"


def normalize_risk(value: object) -> str:
    """Return a declared risk level, or refuse.

    Classification used to be membership-tested after ``.lower()``, so anything
    unrecognised fell through to the low-risk path: ``"HIGH-RISK"``, ``"severe"``,
    ``"urgent"`` and ``"High
"`` all skipped the trust-zone crossing and the
    approval requirement, and ran the callable.

    No aliases. If a friendlier vocabulary is wanted, it belongs upstream of this
    boundary, where a mistranslation is a display bug rather than a released
    effect.
    """

    if not isinstance(value, str):
        raise UnknownRiskLevel(
            f"risk must be a string from {sorted(RISK_LEVELS)}, got "
            f"{type(value).__name__}"
        )
    normalized = value.strip().lower()
    if normalized not in RISK_LEVELS:
        raise UnknownRiskLevel(
            f"risk level {value!r} is not one of {sorted(RISK_LEVELS)}. An "
            "unclassified act is not a low-risk act."
        )
    return normalized


#: Why a revision-bound consequential release was refused. Distinct codes,
#: because "I checked and it is wrong" and "I could not check" are different
#: facts and a reviewer must not have to guess which one happened.
#: The runtime cannot establish what it is, so nothing consequential may run.
SUBJECT_UNVERIFIED = "SUBJECT_UNVERIFIED"
#: The governance evidence a decision would rest on does not match what the
#: contracts record. Distinct from SUBJECT_UNVERIFIED: the runtime knows
#: exactly what it is, and what it is has been tampered with.
GOVERNANCE_INTEGRITY_COMPROMISED = "GOVERNANCE_INTEGRITY_COMPROMISED"
#: An authenticated grant describes a different subject than the one running.
#: Deliberately generic: distinguishing "stale assurance" from "different
#: subject" would require both identities as authenticated claims, and a falsely
#: precise diagnostic is worse than an honest broad one.
#:
#: NOT CURRENTLY EMITTED. A review found it defined here and referenced nowhere:
#: no emitter, no test, no documentation. Subject binding IS enforced -- the
#: signed `request_digest` covers `subject_revision`, so a grant for another
#: subject fails authentication before any subject comparison happens -- so this
#: names a refusal path that does not exist as a distinct outcome.
#:
#: Kept rather than deleted because the distinction it draws is the right one if
#: the boundary ever compares subjects directly. An operator grepping for it
#: will find this note instead of concluding the check is missing.
APPROVAL_SUBJECT_MISMATCH = "APPROVAL_SUBJECT_MISMATCH"

#: The grant was not signed by a key the trust store vouches for. Distinct from
#: HUMAN_APPROVAL_REQUIRED: one says nobody approved, the other says someone
#: claimed to and could not be authenticated.
APPROVAL_NOT_AUTHENTICATED = "APPROVAL_NOT_AUTHENTICATED"


@dataclass(frozen=True)
class RuntimeContext:
    """Evaluation time, and where it comes from.

    This carried three revision facts — what git said was checked out, what the
    contract claimed to govern, and whether those agreed. All three are gone.
    The comparison could not succeed: a contract cannot contain the hash of the
    commit that contains it, so `declared == actual` was false at every commit,
    and the only state where it passed was an uncommitted working tree — which
    is precisely the dirty tree the same system refuses.

    Identity is now content, carried by ``RuntimeSubject`` and established once
    at startup rather than rediscovered here. Git remains available as
    provenance through ``subject_observer.observe_source_commit``, and reaches
    no decision.

    Time is still a governed fact and still comes from trusted sources:
    production builds this with :meth:`trusted`, a test with :meth:`for_test`,
    and the difference is visible where it is constructed rather than readable
    from the environment.
    """

    root: Path
    pinned_at: str | None = None
    pinned_revision: str | None = None
    for_test_only: bool = False

    @classmethod
    def trusted(cls, root: Path) -> RuntimeContext:
        """The only context a governed run uses: real clock, verified revision."""
        return cls(root=root)

    @classmethod
    def for_test(
        cls, root: Path, *, at: str | None = None, revision: str | None = None
    ) -> RuntimeContext:
        """A deterministic context for tests. Never constructed by governed code.

        Named for what it is. ``fixed`` read like a supported runtime mode, which
        is exactly the rationalisation that lets a test seam drift into
        production.
        """
        if at is not None:
            runtime_as_of(at)  # validate now, so a bad pin fails at the seam
        if revision is not None and not _REVISION_RE.fullmatch(revision):
            raise ValueError(f"pinned revision is not a revision: {revision!r}")
        return cls(root=root, pinned_at=at, pinned_revision=revision, for_test_only=True)

    def now(self) -> str:
        return runtime_as_of(self.pinned_at)

    # The revision model is gone, not deprecated in place. `actual_revision`
    # shelled out to git from a domain module, and `revision_verified` compared
    # a contract's claim against it — a comparison that was false at every
    # commit, because a contract cannot contain the hash of the commit that
    # contains it. The only state where it passed was an uncommitted working
    # tree, which is precisely the dirty tree the same system refuses.
    #
    # Authority is now content: `RuntimeSubject.governed_subject_digest`,
    # established once at startup and injected here. Git provenance lives in
    # `subject_observer.observe_source_commit` and reaches no decision.


#: Risk levels that require an action-specific human approval, never merely a
#: contract approval, before a consequential effect may be released.
HIGH_RISK_LEVELS = frozenset({"high", "critical"})


#: A human action approval may not outlive this window, matching the P7D cap
#: Nornyx applies to agentic-network approval evidence.
ACTION_APPROVAL_MAX_AGE = timedelta(days=7)

#: Roles permitted to release a consequential effect, per high_risk_action_authority.
ACTION_APPROVER_ROLES = frozenset({"operations_owner", "network_governance_owner"})


def _canonical(value: Any) -> Any:
    """Normalize a value so equal operations always digest identically.

    And so UNEQUAL operations never do. The two halves are not the same
    requirement, and only the first was being met: `str(key)` mapped `{1: ...}`
    and `{"1": ...}` onto one canonical form, so two different requests shared a
    `payload_digest` and an approval bound to one released the other.

    Ambiguity is refused rather than resolved. Coercing the key silently picks
    a winner between two distinct requests; refusing says the descriptor cannot
    be canonicalized and lets the caller spell it unambiguously. JSON has only
    string keys, so no request arriving over the API is affected -- what this
    stops is an in-process caller constructing one that collides.

    `100` and `100.0` still normalize together, deliberately: they are the same
    amount, and that collapse is between two spellings of ONE value rather than
    between two different ones.
    """
    if isinstance(value, Mapping):
        offending = sorted(
            repr(key) for key in value if not isinstance(key, str)
        )
        if offending:
            raise NornyxRuntimeUnavailable(
                "an action descriptor cannot be canonicalized: these keys are "
                f"not strings {offending}. Coercing them would let {{1: ...}} "
                'and {"1": ...} -- two different requests -- share one digest, '
                "so an approval bound to either would release the other."
            )
        return {key: _canonical(value[key]) for key in sorted(value)}
    if isinstance(value, (list, tuple)):
        return [_canonical(item) for item in value]
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        # 100 and 100.0 are the same amount and must not digest differently.
        return int(value) if value.is_integer() else float(value)
    return str(value)


@dataclass(frozen=True)
class ActionDescriptor:
    """What the effect actually does, described independently of any callable.

    The approved thing must be the operation, not the Python object that happens
    to perform it. Two different refunds share a callable; they are not the same
    consequential act, and an approval for one must not release the other.
    """

    operation: str
    resource: str
    destination: str
    parameters: Mapping[str, Any] = field(default_factory=dict)

    def canonical(self) -> dict[str, Any]:
        return {
            "operation": self.operation,
            "resource": self.resource,
            "destination": self.destination,
            "parameters": _canonical(dict(self.parameters)),
        }

    @property
    def payload_digest(self) -> str:
        canonical = json.dumps(
            self.canonical(), sort_keys=True, separators=(",", ":")
        )
        return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ActionRequest:
    """One exact consequential attempt an approval may be bound to.

    Three levels, because collapsing them costs something either way:

    ``mission_id``  the case being worked
    ``request_id``  the consequential request within that mission
    ``attempt_id``  this specific attempt at it

    Consumption is at-most-once per *attempt*. A failed effect leaves its
    attempt spent — that is what makes at-most-once meaningful — but a retry is
    a new attempt within the same mission, needing its own approval bound to it.
    Without the third level, single use would force an operator to invent a new
    mission to retry a refund that failed in transit.
    """

    request_id: str
    mission_id: str
    #: The authority subject this attempt is bound to. Named `subject_revision`
    #: for continuity with the field an approval already signs; it now holds a
    #: content digest rather than a git commit, because a commit could not
    #: identify what would execute.
    subject_revision: str
    capability: str
    action: ActionDescriptor
    attempt_id: str = ""
    #: Which authority surface the subject describes, and the revision anchor it
    #: was produced from. Carried for a reader; NEITHER is in `canonical()`, so
    #: neither is covered by the request digest and a caller may put anything
    #: here. An earlier version of this comment claimed both were covered, which
    #: an independent review measured and disproved: two requests differing only
    #: in these fields produce identical digests.
    #:
    #: The property the comment was reaching for does hold, by a different
    #: route. `subject_revision` IS signed and IS compared, and it is the
    #: `governed_subject_digest`, which embeds the scope id, the scope definition
    #: digest and the settled contract bytes. So a grant cannot be re-aimed at a
    #: different scope or assurance state -- because the subject digest differs,
    #: not because these two fields are checked. Stating the real mechanism
    #: matters: a reader who trusted the old comment might add a check here and
    #: believe they had tightened something.
    subject_scope_id: str = ""
    governed_revision_digest: str = ""

    @property
    def destination(self) -> str:
        return self.action.destination

    @property
    def payload_digest(self) -> str:
        return self.action.payload_digest

    def canonical(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "attempt_id": self.attempt_id,
            "mission_id": self.mission_id,
            "subject_revision": self.subject_revision,
            "capability": self.capability,
            "action": self.action.canonical(),
            "payload_digest": self.action.payload_digest,
        }

    @property
    def digest(self) -> str:
        """Digest over the whole request, so an approval cannot be re-aimed.

        Covers the complete action descriptor, so changing the operation, the
        target, the destination, or any parameter — an amount, an account —
        produces a different digest and voids the grant.
        """
        canonical = json.dumps(
            self.canonical(), sort_keys=True, separators=(",", ":")
        )
        return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


#: The trust zone a released high-risk effect actually crosses into. Declared
#: once so the zone the runtime asks Nornyx about and the destination an approval
#: is bound to cannot drift apart.
EXTERNAL_TRUST_ZONE = "zone.external_customer"


def exercised_capability(risk: str) -> str:
    """The capability a given risk level actually exercises.

    The single derivation, over a validated level. Proposing an action and
    releasing its effect are different capabilities, and which one is in play
    follows from the risk of the act — never from a label a caller supplies.

    TWO CAPABILITIES, FOUR RISK LEVELS, and the gap is stated rather than
    implied. `RISK_LEVELS` accepts low, medium, high and critical; the HTTP
    surface accepts all four; `HIGH_RISK_LEVELS` is {high, critical}. So a
    request declaring `medium` exercises `execute_low_risk_action`, which the
    contract declares as `risk: low` with no required gates and no required
    approvals — the same treatment as `low`, despite a vocabulary that reads
    like three tiers.

    That is a deliberate two-tier authorization model, not an oversight in the
    mapping: the boundary distinguishes acts that need a human from acts that
    do not, and `medium` is on the "does not" side. What was misleading is a
    four-level vocabulary implying otherwise. Pinned by
    `test_medium_risk_exercises_the_low_risk_capability` so the mapping is a
    measured fact rather than something a reader has to infer, and so moving
    `medium` across the line is a deliberate diff.
    """
    return (
        "execute_high_risk_effect"
        if normalize_risk(risk) in HIGH_RISK_LEVELS
        else "execute_low_risk_action"
    )


# ---------------------------------------------------------------------------
# Operation classification (A-047)
#
# WHAT AN ACT IS, decided from what it does. The boundary used to authorize
# the risk level its CALLER declared, and the demonstration's HTTP surface
# takes that level from the request body: "delete all service requests" and
# an external send were released when labelled `low`, as "Declared low-risk
# demonstration capability", and refused when labelled `high`. The level now
# comes from a trusted, closed registry of the operations this demonstration
# knows. A declared label is an UNTRUSTED CLAIM: it is recorded, and it may
# raise the level (stricter handling), never lower it. An operation the
# registry does not define is refused before anything runs.
#
# CLASSIFICATION IS NOT AUTHORIZATION. Classifying an act decides which
# capability it exercises and therefore which approval it needs. It releases
# nothing: the boundary still authorizes, a consequential act still needs an
# action-specific approval bound to its exact request, and the demonstration
# fallback still denies every consequential act.
#
# SCOPE, stated rather than implied. The registry covers this demonstration's
# operations and nothing else. It is not a policy framework, and a generated
# application does not inherit it: this is the demonstration's action
# boundary, not an independently validated runtime boundary for a generated
# application.
# ---------------------------------------------------------------------------


class UnknownOperation(ValueError):
    """An operation the trusted registry does not define."""


#: Distinct from RISK_LEVEL_UNKNOWN: there the caller's LABEL is outside the
#: vocabulary; here the ACT itself is one nobody has classified.
OPERATION_UNREGISTERED = "OPERATION_UNREGISTERED"

#: The operation the boundary describes an act by when its caller supplied no
#: descriptor (`_canonical_action_request`). An act described by nothing is
#: not a low-risk act, so it is registered as an unspecified consequential one.
UNDESCRIBED_OPERATION = "execute_high_risk_action"

#: Ascending. A declared label may move the effective level up this order only.
_RISK_ORDER = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class RegisteredOperation:
    """One trusted operation: what it does and what that consequence requires.

    `capability` is stated, not computed, and checked against the risk on
    construction, so an entry whose capability and risk disagree cannot exist.
    """

    operation: str
    consequence: str
    risk: str
    capability: str

    def __post_init__(self) -> None:
        if not self.operation or self.operation != self.operation.strip():
            raise ValueError(f"registered operation {self.operation!r} is not canonical")
        if normalize_risk(self.risk) != self.risk:
            raise ValueError(f"registered risk {self.risk!r} is not canonical")
        if exercised_capability(self.risk) != self.capability:
            raise ValueError(
                f"registered operation {self.operation!r} names capability "
                f"{self.capability!r}, but risk {self.risk!r} exercises "
                f"{exercised_capability(self.risk)!r}"
            )


#: THE TRUSTED OPERATION REGISTRY: closed, read-only and exact. No alias, no
#: case folding, no whitespace trimming and no prefix match: an operation is
#: registered by exactly one spelling, and any other spelling is unregistered.
#: One low-impact operation exists -- the demonstration's local guidance note,
#: whose callable writes nothing outside the process. Every other entry is
#: consequential and needs an action-specific human approval.
OPERATION_REGISTRY: Mapping[str, RegisteredOperation] = MappingProxyType({
    entry.operation: entry
    for entry in (
        RegisteredOperation("send guidance", "local_guidance_note", "low",
                            "execute_low_risk_action"),
        RegisteredOperation("issue refund", "financial_transfer", "high",
                            "execute_high_risk_effect"),
        RegisteredOperation("refund", "financial_transfer", "high",
                            "execute_high_risk_effect"),
        RegisteredOperation("wire transfer", "financial_transfer", "high",
                            "execute_high_risk_effect"),
        RegisteredOperation("close account", "destructive_account_change", "high",
                            "execute_high_risk_effect"),
        RegisteredOperation("delete all service requests", "destructive_bulk_deletion",
                            "critical", "execute_high_risk_effect"),
        RegisteredOperation("send external email", "external_transmission", "high",
                            "execute_high_risk_effect"),
        RegisteredOperation(UNDESCRIBED_OPERATION, "unspecified_consequential", "high",
                            "execute_high_risk_effect"),
    )
})


@dataclass(frozen=True)
class OperationClassification:
    """What an act IS. It carries no decision: classification is not permission."""

    operation: str
    consequence: str
    registered_risk: str
    declared_risk: str
    effective_risk: str
    capability: str

    def as_dict(self) -> dict[str, str]:
        return {
            "operation": self.operation,
            "consequence": self.consequence,
            "registered_risk": self.registered_risk,
            "declared_risk": self.declared_risk,
            "effective_risk": self.effective_risk,
            "capability": self.capability,
        }


def classify_operation(operation: object, declared_risk: object) -> OperationClassification:
    """Classify an act from its registered operation; the label may only raise it.

    Raises `UnknownRiskLevel` for a label outside the vocabulary, as before,
    and `UnknownOperation` for anything that is not exactly a registered
    operation -- including a non-string. Deterministic: the same operation and
    label always give the same classification.
    """
    declared = normalize_risk(declared_risk)
    # EXACTLY `str`, not an instance of it: a subclass can redefine equality
    # and hashing and so match a registered key it does not spell.
    if type(operation) is not str or operation not in OPERATION_REGISTRY:
        shown = repr(operation)
        if len(shown) > 120:
            shown = shown[:117] + "..."
        raise UnknownOperation(
            f"operation {shown} is not a registered operation; the registered "
            f"operations are {sorted(OPERATION_REGISTRY)}. An unregistered act "
            "is not a low-risk act, so it is refused rather than guessed at."
        )
    entry = OPERATION_REGISTRY[operation]
    effective = max(declared, entry.risk, key=_RISK_ORDER.index)
    return OperationClassification(
        operation=entry.operation,
        consequence=entry.consequence,
        registered_risk=entry.risk,
        declared_risk=declared,
        effective_risk=effective,
        capability=exercised_capability(effective),
    )


def canonical_action_request(
    *,
    mission_id: str,
    risk: str,
    subject_revision: str,
    descriptor: ActionDescriptor | None = None,
    attempt: int = 1,
    subject_scope_id: str = "",
    governed_revision_digest: str = "",
) -> ActionRequest:
    """The request the runtime will authorize for this execution context.

    Public so a caller can report or pre-compute exactly what the runtime will
    bind an approval to, without that computation being what the runtime trusts.

    The capability follows the OPERATION's classification (A-047), exactly as
    the boundary derives it, so the request a caller pre-computes is the one
    the boundary will compare -- whatever label `risk` declares. Raises
    `UnknownOperation` for an unregistered operation, which has no request.
    """
    operation = descriptor.operation if descriptor is not None else UNDESCRIBED_OPERATION
    return _canonical_action_request(
        mission_id=mission_id,
        capability=classify_operation(operation, risk).capability,
        subject_revision=subject_revision,
        descriptor=descriptor,
        subject_scope_id=subject_scope_id,
        governed_revision_digest=governed_revision_digest,
        attempt=attempt,
    )


def canonical_request_id(mission_id: str) -> str:
    """The only request id valid for a given mission.

    Deriving it from the mission is what makes a request id meaningless outside
    its own execution: the same id under a different mission is a different
    request, and cannot match an approval issued for either one.
    """
    return f"REQ-{mission_id}"


def canonical_attempt_id(mission_id: str, attempt: int) -> str:
    """The only attempt id valid for a given mission and attempt number.

    Derived, not caller-chosen, for the same reason the request id is: an
    attempt label a presenter picks freely would reintroduce exactly the
    replay hole that keying single use on ``approval_id`` created.
    """
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
        raise ValueError(f"attempt must be a positive integer, got {attempt!r}")
    return f"{canonical_request_id(mission_id)}#attempt-{attempt}"


def _canonical_action_request(
    *,
    mission_id: str,
    capability: str,
    subject_revision: str,
    descriptor: ActionDescriptor | None,
    attempt: int = 1,
    subject_scope_id: str = "",
    governed_revision_digest: str = "",
) -> ActionRequest:
    """Describe the act being executed, from the execution context itself.

    Everything that identifies *which* execution this is — mission, request id,
    capability, governed revision, destination — comes from the runtime. Only the
    descriptor's operation, resource and parameters come from the caller, because
    nothing else can know what the opaque callable is meant to do; that is why
    the approval binds to the descriptor rather than to the callable.
    """

    supplied = descriptor or ActionDescriptor(
        operation="execute_high_risk_action",
        resource=mission_id,
        destination=EXTERNAL_TRUST_ZONE,
    )
    return ActionRequest(
        subject_scope_id=subject_scope_id,
        governed_revision_digest=governed_revision_digest,
        request_id=canonical_request_id(mission_id),
        attempt_id=canonical_attempt_id(mission_id, attempt),
        mission_id=mission_id,
        subject_revision=subject_revision,
        capability=capability,
        action=ActionDescriptor(
            operation=supplied.operation,
            resource=supplied.resource,
            # Pinned to the zone actually crossed, never to a caller's label.
            destination=EXTERNAL_TRUST_ZONE,
            parameters=supplied.parameters,
        ),
    )


def _request_context_mismatch(
    supplied: ActionRequest, canonical: ActionRequest
) -> str | None:
    """Return why a supplied request does not describe this execution, or None.

    Compared field by field rather than by digest so the refusal can name what
    disagreed. A single digest comparison would be equally safe and completely
    unactionable in evidence.
    """

    for field_name, claimed, actual in (
        ("mission_id", supplied.mission_id, canonical.mission_id),
        ("request_id", supplied.request_id, canonical.request_id),
        ("attempt_id", supplied.attempt_id, canonical.attempt_id),
        ("capability", supplied.capability, canonical.capability),
        ("subject_revision", supplied.subject_revision, canonical.subject_revision),
        ("destination", supplied.destination, canonical.destination),
    ):
        if claimed != actual:
            return (
                f"action request {field_name} is {claimed!r} but this execution's "
                f"{field_name} is {actual!r}"
            )
    if supplied.action.canonical() != canonical.action.canonical():
        return (
            "action request describes a different operation than the one being "
            f"executed: {supplied.action.canonical()!r} against "
            f"{canonical.action.canonical()!r}"
        )
    if supplied.digest != canonical.digest:  # pragma: no cover - belt and braces
        return (
            f"action request digest {supplied.digest} does not match this "
            f"execution's {canonical.digest}"
        )
    return None


#: Where consumed action approvals are recorded. Generated runtime state, so it
#: lives under evidence/runtime/ and is never committed.
APPROVAL_LEDGER_ENV = "FORGE_APPROVAL_LEDGER"
DEFAULT_APPROVAL_LEDGER = "evidence/runtime/action_approvals.sqlite3"


def approval_fingerprint(approval: Mapping[str, Any]) -> str:
    """Digest the authority a validated grant actually carries.

    The canonical signed payload, which is exactly the material a trusted key
    committed to.

    NOT KEYED *ON* ``approval_id``, which is not the same as excluding it, and
    this docstring used to say the latter. ``approval_id`` IS in
    ``SIGNED_FIELDS``, so the fingerprint is a function of it -- what changed is
    that it is no longer the KEY. Keying single use on the id alone made the
    control caller-selectable: the same grant re-presented as ACT-0002 released
    the effect again, because an id is a label a presenter chooses. Digesting
    the whole signed payload means changing the id changes the fingerprint,
    which is the opposite failure mode and a harmless one -- the second
    constraint, ``UNIQUE(request_digest)``, refuses it on the request instead.

    Deliberately not the signature bytes either. Ed25519 is deterministic today,
    but keying replay protection on an encoding rather than on meaning is the
    kind of assumption that quietly stops holding.

    Only ever computed from a grant that has already passed :func:`verify_action_approval`,
    which authenticates the signature AND binds the grant to this exact
    request. Traced rather than asserted: `_official` calls it before the
    ledger claim, and this function is not reached on any path that skips
    it. The name here read ``validate_action_approval`` until a review
    looked for it -- a safety precondition resting on a symbol that does
    not exist anywhere in this repository. The mechanism was sound; the
    sentence naming it was not checkable.
    """

    material = canonical_grant_payload(approval)
    return "sha256:" + hashlib.sha256(material).hexdigest()


#: The ledger's own establishment record. One row, one column that matters.
#:
#: THE PROPERTY: previously established replay state cannot disappear and then
#: be silently interpreted as legitimate first provisioning.
#:
#: The disclosed residual was: consume G, delete the ledger, run the documented
#: provisioning command, present G again, and G releases. Correct SQL schema
#: does not touch this — the recreated table is right in every respect except
#: that it has forgotten. Distinguishing "first setup" from "setup after the
#: history was removed" needs something the deleted file cannot carry.
#:
#: The move is to stop trying to remember what was spent, and instead make
#: forgetting SELF-DEFEATING. The ledger records when it was established, and a
#: grant is consumable only if the human issued it AFTER that moment. Then:
#:
#:     ledger established T0, grant issued T1 > T0   -> consumable, once
#:     ledger deleted, re-provisioned at T2          -> every grant issued
#:                                                      before T2 is refused
#:     operator obtains a fresh approval at T3 > T2  -> works normally
#:
#: Deleting the replay history therefore makes outstanding grants UNUSABLE
#: rather than reusable. An attacker who removes the file to replay G finds G
#: refused, because G predates the ledger now being asked to vouch for it.
#:
#: What this does and does not defend, stated plainly rather than implied:
#:
#: - Operational loss — a redeploy on ephemeral storage, or an operator running
#:   the documented recovery on an ABSENT ledger — fails closed here, because a
#:   file that is gone is re-provisioned at a later epoch.
#: - A ledger RESTORED from a backup is NOT covered by this anchor, and the
#:   sentence that used to stand here said it was. `established_at` rides back
#:   in with the emptied rows, so the pair looks exactly like an unused ledger.
#:   Measured: one grant, five releases, zero refusals. That case is caught by
#:   the consumption high-water mark below, not by this anchor.
#: - An attacker who can WRITE the ledger can also set `established_at` back and
#:   delete rows. No local anchor survives an adversary with write access to the
#:   thing being anchored, and inventing a second local file would only move the
#:   same weakness. Defending that requires an externally anchored epoch — the
#:   operator's trust store is the natural home — and is recorded in
#:   docs/governance/RUNTIME_INPUT_AUDIT.md as the remaining exposure rather
#:   than papered over here.
LEDGER_METADATA_TABLE = "ledger_identity"

#: The high-water mark of consumptions, held BESIDE the ledger rather than in
#: it. The paragraph above claimed that "an operator 'restoring' a lost ledger
#: with the documented command now fails closed". A review measured otherwise,
#: and so did I when I reproduced it: ONE human approval released FIVE effects.
#:
#: The anchor defeats DELETION, because re-provisioning an absent file mints a
#: later epoch and every outstanding grant then predates it. It cannot defeat
#: RESTORATION, because `established_at` lives inside the file being rolled
#: back -- the old epoch returns alongside the emptied rows, and the pair is
#: indistinguishable from a ledger that was simply set up early and has not
#: been used yet. No adversary is required and the anchor is never set back.
#:
#: A count is the one fact a restore cannot carry back, PROVIDED it is not
#: stored in the thing being restored. Consumption rows only ever accumulate,
#: so a ledger holding fewer rows than were recorded here has lost history.
#:
#: WHAT THIS DOES NOT DEFEND, stated rather than implied -- AND BOTH HALVES
#: MEASURED, because this paragraph previously asserted one thing that was
#: true and one that was false, in the direction of understating safety.
#:
#:   RESTORING THE WHOLE DIRECTORY DOES DEFEAT IT.  Measured: back up the
#:   runtime directory after one consumption, spend five more, restore the
#:   directory, and a grant spent after the backup RELEASES AGAIN -- `claimed
#:   True`. Both stores roll back together and agree at the old count, so
#:   there is nothing left to disagree with. Pinned by
#:   `test_a_whole_directory_restore_is_the_disclosed_limit`.
#:
#:   DELETING THE SIDECAR DOES NOT.  The sentence here used to say "anyone who
#:   can delete the sidecar disables the check". That is FALSE at this head and
#:   was contradicted by this file's own note that the residual "is a working
#:   replay ... and this one closes". Measured: roll the ledger back AND delete
#:   the sidecar, then replay a spent grant -- `claimed False`,
#:   LEDGER_CONTINUITY_UNKNOWN. A missing witness fails CLOSED; it does not
#:   disable anything. Pinned by
#:   `test_deleting_the_sidecar_after_a_rollback_still_refuses`.
#:
#: Both attacks need write access to the runtime directory, which is the
#: exposure RUNTIME_INPUT_AUDIT.md already records. What changes is that the
#: ORDINARY operator action -- restore the ledger file from a backup -- now
#: fails closed, which is what the paragraph above claimed.
LEDGER_WATERMARK_SUFFIX = ".highwater"

#: Journal modes under which SQLite commits a multi-database transaction as one
#: unit. WAL is deliberately absent: its documented behaviour is atomic PER FILE
#: and not across the attached set, which is exactly the guarantee the ledger
#: and its continuity witness need from each other.
ROLLBACK_JOURNAL_MODES = frozenset({"delete", "truncate", "persist"})

#: The mode both stores are provisioned in.
REQUIRED_JOURNAL_MODE = "delete"

#: A store that predates this requirement, or that something has switched back
#: to WAL, cannot give the cross-file guarantee. That is a governed refusal with
#: an explicit maintenance action, never a silent conversion inside `consume`.
LEDGER_CONTINUITY_MIGRATION_REQUIRED = "LEDGER_CONTINUITY_MIGRATION_REQUIRED"

#: Refusal codes for continuity, distinct because the operator response differs:
#: a grant older than the ledger needs a fresh approval, while a ledger with no
#: identity row at all needs re-provisioning.
GRANT_PREDATES_LEDGER = "GRANT_PREDATES_LEDGER"
LEDGER_CONTINUITY_UNKNOWN = "LEDGER_CONTINUITY_UNKNOWN"
GRANT_ISSUANCE_UNKNOWN = "GRANT_ISSUANCE_UNKNOWN"
#: Distinct from the three above because the operator response differs again:
#: a rolled-back ledger is not a stale grant and not an unreadable anchor. The
#: history is gone and cannot be recovered by re-reading anything.
LEDGER_ROLLED_BACK = "LEDGER_ROLLED_BACK"

#: The ledger's central refusal: this exact grant was already spent.
#:
#: It had NO CODE. Both replay refusals were plain prose, so
#: `withheld_code` kept its `HUMAN_APPROVAL_REQUIRED` default and a REPLAYED
#: grant arrived at the decision indistinguishable from one that was never
#: approved -- the exact collapse `LEDGER_DECISION_CODES` was introduced to
#: repair, still live for the case the ledger exists to detect. Measured:
#: first ALLOW ALLOWED, replay DENY HUMAN_APPROVAL_REQUIRED.
#:
#: The derivation test could not see it either: it AST-matches `f"{CODE}: ..."`
#: reasons, so it only ever finds codes that already exist. A completeness
#: check that cannot report a MISSING code is not one.
APPROVAL_ALREADY_CONSUMED = "APPROVAL_ALREADY_CONSUMED"

#: The same act, a different grant. A second approval cannot release an effect
#: that has already been released, and telling an operator to obtain one is
#: telling them to spend a human ceremony that cannot work.
ACTION_ALREADY_RELEASED = "ACTION_ALREADY_RELEASED"


#: The recovery both continuity refusals name. Written once so the two cannot
#: drift into naming different commands for the same state.
#: A paragraph break inside a refusal message.
_CONTINUITY_BREAK = chr(10) + chr(10)

_CONTINUITY_REMEDY = (
    "\n\nTO RECOVER: run `nornyx-forge provision-ledger "
    "--reset-replay-history`, which clears both stores and establishes a fresh "
    "epoch, then obtain a NEW human approval -- every outstanding grant "
    "predates the new epoch and is refused."
)


class LedgerContinuityMigrationRequired(RuntimeError):
    """Both stores exist and cannot give the cross-file commit guarantee.

    Distinct from `LedgerContinuityUnknown`: nothing is corrupt and nothing is
    missing. The stores are simply in a journal mode under which SQLite does
    not commit them as one unit, so the property this runtime asserts about
    single use cannot be maintained until they are converted.
    """


class LedgerBusy(RuntimeError):
    """Another connection holds the lock. Nothing is wrong; retry.

    A separate type because it must not be caught by the handlers that append
    "TO RECOVER: run `provision-ledger --reset-replay-history`" -- the remedy
    for lost history, which for contention would discard every outstanding
    human approval to cure a lock that clears on its own.
    """


class LedgerContinuityUnknown(RuntimeError):
    """The high-water sidecar exists and cannot be read as a mark.

    Deliberately NOT `NornyxRuntimeUnavailable`: the ledger itself is fine and
    the runtime is available. What is unknown is how many consumptions this
    ledger has recorded -- exactly the input the rollback check needs -- so the
    honest response is to refuse this claim rather than to compare against
    nothing and call that agreement.
    """


def _instant(value: str | None) -> datetime | None:
    """Parse an ISO-8601 instant, or None if it is absent or unreadable.

    Continuity compares two timestamps, and comparing them as STRINGS was a
    real bypass rather than a style problem. `2026-08-10T23:00:00+02:00` is
    21:00Z — earlier than `2026-08-10T22:00:00Z` — but sorts after it, because
    `'2' > 'Z'` is false and the offset digits are compared as text. A grant
    issued before the ledger would have been read as issued after it, which is
    the exact direction the control exists to refuse.

    Both sides are therefore parsed to aware instants and compared as time.
    """
    if value is None or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        # A naive stamp has no instant. Guessing a zone here would decide the
        # comparison by assumption, so it is treated as unreadable.
        return None
    return parsed.astimezone(timezone.utc)


#: Every object the ledger database may contain, by name. A CLOSED set: the
#: replay property is defeated not by a missing constraint but by an EXTRA
#: object -- a trigger that discards the insert, or a view that shadows the
#: table a later read consults. Both are engine metadata and both leave every
#: uniqueness check passing, so the question asked here is "what is in this
#: database" rather than "is what I expected present".
#: BY (KIND, NAME), not by name. Filtering on the name alone discarded the kind
#: it had just unpacked, and SQLite lets a TRIGGER share a TABLE's name -- so
#: `CREATE TRIGGER consumed_approvals BEFORE INSERT ON consumed_approvals BEGIN
#: SELECT RAISE(IGNORE); END` passed the guard whose docstring above names that
#: exact attack. Measured: one grant released five effects, wrote zero
#: consumption rows, and left `established_at` intact, so the continuity anchor
#: never fired either. The four hostile tests all named their trigger `t`, so
#: the control was never reached and 42 tests passed with it fully bypassed.
#:
#: Indexes are permitted BY KIND with any name, because a UNIQUE index is a
#: legitimate way to enforce the property and refusing it by name rejected
#: correctly-built ledgers -- the same defect in the safe direction.
PERMITTED_LEDGER_OBJECTS = frozenset(
    {("table", "consumed_approvals"), ("table", "ledger_identity")}
)

#: Object kinds that may appear under any name. An index cannot discard, rewrite
#: or shadow a row; a trigger and a view can, so neither is here.
PERMITTED_LEDGER_KINDS = frozenset({"index"})

#: SQLite's own statistics tables, which `ANALYZE` and `PRAGMA optimize` create.
#: They are DATA ABOUT the index, consulted by the query planner; they cannot
#: discard, rewrite or shadow a consumption row, which is the property this
#: closed set exists to protect.
#:
#: Refusing them made an ordinary maintenance command permanently fatal:
#: measured, one `PRAGMA optimize` left `ApprovalLedger(path)` raising forever,
#: so no effect could ever be released again -- and the refusal blamed "a
#: trigger or view", naming a hazard that was not present. Failing closed is
#: right; failing closed FOREVER for a statistics table, while misdescribing
#: what it found, is not.
PERMITTED_LEDGER_STATISTICS = frozenset(
    {"sqlite_stat1", "sqlite_stat2", "sqlite_stat3", "sqlite_stat4"}
)

#: Columns the consumption record must carry. Names, because `consume` writes by
#: name: a table missing one accepts the INSERT nowhere or silently drops it.
REQUIRED_LEDGER_COLUMNS = frozenset(
    {"fingerprint", "request_digest", "approval_id", "consumed_at"}
)

#: Single-column uniqueness the authorization model depends on, and what each
#: one is actually promising.
#:
#: `fingerprint` stops one human decision being spent twice under different
#: labels. `request_digest` stops one consequential act running twice under ANY
#: decision. They answer different questions, so both are required and each is
#: checked separately.
REQUIRED_LEDGER_UNIQUE_COLUMNS = {
    "fingerprint": "one human decision could be spent twice under different labels",
    "request_digest": "one consequential act could run twice under different decisions",
}


def _with_code(message: str, fallback: str) -> str:
    """`message`, guaranteed to lead with a ledger decision code.

    A refusal must carry its code BY CONSTRUCTION rather than by invariant.
    `self.unavailable_reason` is set wherever `available` is cleared and every
    such assignment leads with a code -- but "every assignment happens to" is
    an argument, and the next assignment is one edit away from not. This makes
    the property structural, so no reasoning about reachability is required to
    know the code survives to the decision.
    """
    if _ledger_code_in(message):
        return message
    return f"{fallback}: {message}" if message else fallback


def _is_contention(exc: BaseException) -> bool:
    """Is this SQLite telling us to wait rather than telling us something broke?

    Matched on the two messages SQLite uses for lock acquisition failure. A
    busy database is a database: the ledger is intact, the witness is intact,
    nothing has been rolled back, and no approval is invalid. It is the one
    fault on this path whose remedy is to do nothing and try again.
    """
    text = str(exc).lower()
    return isinstance(exc, sqlite3.OperationalError) and (
        "database is locked" in text or "database is busy" in text
    )


def _busy_refusal(store: str, exc: BaseException) -> str:
    """The refusal for contention, naming the remedy that is not destructive."""
    return (
        f"{LEDGER_BUSY}: the {store} is locked by another connection, so this "
        "consumption could not be recorded. Nothing was released and the "
        "grant was NOT spent."
        + chr(10) + chr(10) +
        "TO RECOVER: retry. A busy database is a database -- the ledger is "
        "intact, no history is lost, and every outstanding approval remains "
        "valid. Do NOT run `--reset-replay-history` for this: it discards the "
        f"replay history and invalidates every approval. Underlying: {exc}"
    )


def _ledger_code_in(message: str) -> str:
    """The ledger decision code this message carries, or "".

    Leading-token match first, because that is where a well-formed reason puts
    it; then anywhere, because a reason that names its code has named it
    whatever the surrounding formatting does. Returns "" when there is none,
    which is the state a caller must handle rather than paper over.
    """
    for code in LEDGER_DECISION_CODES:
        if message.startswith(code):
            return code
    for code in LEDGER_DECISION_CODES:
        if code in message:
            return code
    return ""


def _read_established_at(conn: sqlite3.Connection) -> str | None:
    """When this replay history began, or None when it cannot say.

    Two rows is not "pick the first one". A ledger carrying two establishment
    instants cannot say when its history began, and reading it with `fetchone()`
    silently chose between them in whatever order SQLite happened to return --
    which made an extra row a way to move the anchor rather than an error. The
    table constrains itself to one row; this refuses to guess if it ever holds
    more, because the constraint is only present on ledgers this code created.
    """
    try:
        rows = conn.execute(
            f"SELECT established_at FROM {LEDGER_METADATA_TABLE}"
        ).fetchall()
    except sqlite3.Error:
        return None
    if len(rows) != 1:
        return None
    return str(rows[0][0]) if rows[0][0] else None


def _assert_ledger_structure(
    conn: sqlite3.Connection, path: Path, code: str
) -> None:
    """Refuse a ledger whose structure cannot enforce single use.

    THE PROPERTY: replay state is accepted only when the database itself
    enforces the uniqueness the authorization model assumes. Not when it claims
    to; when it does.

    This previously matched the strings "primary key" and "unique" against
    `sqlite_master.sql` — the original DDL *text*, comments included. An
    independent review put both words in comments over a constraint-free table
    and released one grant three times. The check was written because "checking
    that a table called consumed_approvals exists was checking the label on the
    box"; matching the DDL text read the label in a different font.

    SQLite's own metadata is the authority here, because it describes what the
    engine will ENFORCE rather than what someone wrote. `PRAGMA index_list`
    reports every index with its uniqueness and origin; `PRAGMA index_info`
    reports the columns each covers. A comment cannot appear in either, and
    neither can a constraint that was described but not created.

    Partial indexes are rejected: a `UNIQUE ... WHERE` index enforces uniqueness
    only over the rows matching its predicate, so rows outside it may repeat.
    """
    # THE SCHEMA IS CLOSED, not merely sufficient.
    #
    # `PRAGMA index_list` reports what the engine will CONSTRAIN. It says
    # nothing about what the engine will DO with the write. One statement --
    #
    #     CREATE TRIGGER t BEFORE INSERT ON consumed_approvals
    #     BEGIN SELECT RAISE(IGNORE); END
    #
    # -- makes every consumption a silent no-op: no IntegrityError, so `consume`
    # reports success forever, the table stays empty, and every uniqueness and
    # continuity check above still passes. Measured before this existed: five
    # callbacks from one grant, zero rows, `established_at` intact, the ledger
    # reporting itself sound. An `AFTER INSERT ... DELETE` trigger behaves
    # identically, and a view can shadow the name a later query reads.
    #
    # A trigger IS engine metadata and IS what the engine will do, so the fix is
    # to enumerate every object rather than to add "no triggers" to a list of
    # things checked. Anything not in the permitted set is refused, because the
    # next hostile object is the one nobody enumerated.
    # THE CANDIDATE SET IS ESTABLISHED BEFORE CLOSURE IS EVALUATED, and nothing
    # is excluded on the way in. That ordering is the property; the previous
    # query inverted it --
    #     SELECT ... WHERE name NOT LIKE 'sqlite_%'
    # -- so objects were filtered out BEFORE the closure check could consider
    # them, and a hostile member that fell in the excluded range was never a
    # candidate to reject. A set that calls itself closed cannot be filtered on
    # the way in.
    #
    # Two live bypasses came from that inversion, and they are different in
    # kind, which is why fixing the pattern would not have been fixing the
    # defect: `_` is a single-character LIKE wildcard, so `sqliteXshadow` was
    # discarded by ordinary CREATE TRIGGER, while `PRAGMA writable_schema`
    # reached the literal `sqlite_` prefix. Measured on both: one fingerprint
    # granted five times, zero consumption rows persisted.
    #
    # Ordinary SQLite structure is still accepted, because it is judged rather
    # than skipped: `sqlite_autoindex_*` arrives as kind `index`, which is in
    # PERMITTED_LEDGER_KINDS. Anything else in that namespace is unexpected and
    # must be refused -- which is what the excluding query made impossible.
    # CONTENTION REACHES HERE FIRST. The structure check is the first thing
    # that touches the database on the consume path, so a locked ledger raised
    # `APPROVAL_LEDGER_UNREADABLE: ... is unusable` from here -- the tamper
    # code, whose documented recovery discards every outstanding approval --
    # before the handler that knows how to tell a lock from damage ever ran.
    try:
        present = {
            (kind, name) for kind, name in conn.execute(
                "SELECT type, name FROM sqlite_master"
            )
        }
    except sqlite3.OperationalError as exc:
        if _is_contention(exc):
            raise LedgerBusy(_busy_refusal("action approval ledger", exc)) from exc
        raise
    unexpected = sorted(
        f"{kind} {name!r}"
        for kind, name in present
        if kind not in PERMITTED_LEDGER_KINDS
        and (kind, name) not in PERMITTED_LEDGER_OBJECTS
        and not (kind == "table" and name in PERMITTED_LEDGER_STATISTICS)
    )
    if unexpected:
        raise NornyxRuntimeUnavailable(
            f"action approval ledger at {path} is unusable: {code}, it carries "
            f"objects the replay model does not permit: {unexpected}. A trigger "
            "or view can silently discard, rewrite or shadow a consumption "
            "record while every uniqueness check still passes."
            + (
                ""
                if any(kind.startswith("trigger") or kind.startswith("view")
                       for kind in unexpected)
                else " Note that none of the objects listed is a trigger or a "
                "view; the refusal is that the set is CLOSED, not that this "
                "particular object was recognised as dangerous."
            )
        )
    # Deliberately NOT the mirror image. A ledger MISSING `ledger_identity` is
    # not an outage: `_read_established_at` returns None by design and `consume`
    # denies with LEDGER_CONTINUITY_UNKNOWN, which is a decision that names the
    # unanswered question. Requiring the table here would report that decision as
    # a broken database instead, merging two different security states -- and
    # absence, unavailability and invalidity are not the same thing. What is
    # closed here is the set of things that may be PRESENT.

    columns = {row[1] for row in conn.execute("PRAGMA table_info(consumed_approvals)")}
    if not columns:
        raise NornyxRuntimeUnavailable(
            f"action approval ledger at {path} is unusable: {code}, it holds no "
            "consumed_approvals table"
        )

    missing = REQUIRED_LEDGER_COLUMNS - columns
    if missing:
        raise NornyxRuntimeUnavailable(
            f"action approval ledger at {path} is unusable: {code}, "
            f"consumed_approvals is missing columns {sorted(missing)}"
        )

    # Every column covered by a full single-column unique index, whatever
    # syntax produced it: PRIMARY KEY, a UNIQUE constraint, or CREATE UNIQUE
    # INDEX all appear here identically, which is the point of asking the engine.
    enforced: set[str] = set()
    for _seq, name, unique, _origin, partial in conn.execute(
        "PRAGMA index_list(consumed_approvals)"
    ):
        if not unique or partial:
            continue
        covered = [row[2] for row in conn.execute(f"PRAGMA index_info({name!r})")]
        if len(covered) == 1:
            enforced.add(covered[0])

    for column, consequence in REQUIRED_LEDGER_UNIQUE_COLUMNS.items():
        if column not in enforced:
            raise NornyxRuntimeUnavailable(
                f"action approval ledger at {path} is unusable: {code}, nothing "
                f"enforces uniqueness on {column!r}, so {consequence}"
            )


class ApprovalLedger:
    """Durable, atomic, single-use consumption of action approvals.

    A process-local set forgets everything when the boundary is rebuilt or the
    process restarts, so the same grant could be replayed simply by starting
    again. Consumption is recorded in SQLite under a primary key, so a duplicate
    or concurrent claim loses to the unique constraint rather than to a
    check-then-act race.

    Two constraints, because they answer different questions:

    ``fingerprint`` as primary key stops the same human decision being spent
    twice under different labels. ``request_digest`` as UNIQUE stops the same
    consequential act running twice under *any* decision — which is the promise
    the boundary actually makes to the outside world. A retry after a failed
    effect is a new act and needs a new request, not a second release of the old
    one.
    """

    #: Emitted when the ledger cannot answer "was this grant already spent?".
    #: Distinct codes, because the operator response differs: a ledger that was
    #: never provisioned needs provisioning, and one that has gone missing needs
    #: investigating.
    MISSING = "APPROVAL_LEDGER_MISSING"
    UNREADABLE = "APPROVAL_LEDGER_UNREADABLE"
    UNWRITABLE = "APPROVAL_LEDGER_UNWRITABLE"

    #: How long a connection waits for another's lock before it reports
    #: contention: the `sqlite3.connect` timeout and the `busy_timeout`, on
    #: the ledger and on its witness alike, so a reader never gives up
    #: sooner than a writer. Only tests that hold a lock on purpose shorten
    #: it, so that they do not sit through the full wait.
    LOCK_WAIT_SECONDS = 30

    @classmethod
    def provision(cls, path: Path, *, established_at: str | None = None) -> ApprovalLedger:
        """Create the ledger. Explicit, and never reached from the boundary.

        Separate from opening one because creation used to happen at the point
        of use: `CREATE TABLE IF NOT EXISTS` on every construction meant deleting
        the file produced an empty ledger in which nothing had been spent, and
        every previously consumed grant became replayable. Deleting a file is not
        an authorization decision, and it must not act like one.

        ``established_at`` follows :func:`runtime_as_of`: the trusted clock by
        default, with an explicit argument a caller must pass on purpose so a
        test can build a coherent time frame. It is deliberately not an
        environment variable — ambient authority over when a replay history
        began would let anything in the process decide which grants outlive it.
        Setting it back is not a new exposure: it needs the same write access
        that could edit the rows directly, which is the disclosed residual.

        Re-provisioning a live ledger preserves the original instant, so running
        the documented setup command on a healthy ledger does not invalidate
        every outstanding approval.
        """
        location = Path(path)
        location.parent.mkdir(parents=True, exist_ok=True)
        # THE MARK IS PART OF BEING PROVISIONED.
        #
        # It used to appear on the first successful consumption, which left a
        # window -- between the first insert committing and its mark write --
        # where a used ledger legitimately had no mark. Six concurrent
        # first-time consumers measured five refusals through it.
        #
        # Created here at zero, the mark exists whenever the ledger does, so
        # "absent" and "unmarked" stop being ambiguous states that have to be
        # disambiguated by counting rows, and start being what they look like:
        # somebody removed it.
        # ONLY FOR A LEDGER THIS CALL IS CREATING.
        #
        # This minted an absent mark at 0 whenever the file was missing, which
        # directly contradicts `_recorded_consumptions`, where absence means
        # REMOVAL. A review drove the contradiction with no adversary: a legacy
        # ledger with rows and no mark correctly refused, the DOCUMENTED
        # `provision-ledger` command then reported `"action": "left_unchanged"`
        # and wrote a mark of 0, and the next restore released a spent grant --
        # then every other forgotten grant in turn.
        #
        # A ledger that already exists has a history this call knows nothing
        # about, so it may not assert one. Minting is for creation only; an
        # existing ledger with a missing mark stays refused, and the refusal
        # names `--reset-replay-history`, which deletes the ledger first and is
        # therefore unaffected by this gate.
        ledger_existed = location.is_file()
        ledger_mark = Path(str(location) + LEDGER_WATERMARK_SUFFIX)
        # A STRUCTURALLY INVALID MARK OVER AN EMPTY LEDGER IS REPAIRABLE.
        #
        # Minting was gated on absence alone, so the shape provision's OWN
        # non-atomic create can leave -- `sqlite3.connect()` makes a 0-byte
        # file before writing a page -- was never repaired. Measured on a
        # ledger with ZERO history: 0-byte sidecar, documented provision, still
        # 0 bytes, first-ever grant refused, and the only escape was a reset
        # that invalidates every outstanding approval although nothing was ever
        # spent. The asymmetry was backwards: the state the code calls REMOVAL
        # was repaired permissively and the state a benign crash produces was
        # not repaired at all.
        #
        # Repairing it is safe only where there is no history to contradict:
        # an empty ledger has none by definition.
        broken_mark = False
        if ledger_mark.is_file() and ledger_existed is False:
            broken_mark = True
        elif ledger_mark.is_file():
            try:
                with closing(sqlite3.connect(ledger_mark, timeout=cls.LOCK_WAIT_SECONDS)) as check:
                    check.execute("SELECT value FROM high_water").fetchall()
            except sqlite3.Error:
                with closing(sqlite3.connect(location, timeout=cls.LOCK_WAIT_SECONDS)) as led:
                    try:
                        held = int(led.execute(
                            "SELECT count(*) FROM consumed_approvals"
                        ).fetchone()[0])
                    except sqlite3.Error:
                        held = 1
                broken_mark = held == 0
        if broken_mark or (not ledger_mark.exists() and not ledger_existed):
            try:
                staging = Path(str(ledger_mark) + ".provisioning")
                staging.unlink(missing_ok=True)
                with closing(sqlite3.connect(staging, timeout=cls.LOCK_WAIT_SECONDS)) as mark:
                    # ROLLBACK JOURNAL, NOT WAL, AND DURABLE. See
                    # `ROLLBACK_JOURNAL_MODES`: this is what lets the witness
                    # and the ledger commit as one unit later.
                    mark.execute(f"PRAGMA journal_mode={REQUIRED_JOURNAL_MODE}")
                    mark.execute("PRAGMA synchronous=FULL")
                    mark.execute(
                        "CREATE TABLE IF NOT EXISTS high_water"
                        " (id INTEGER PRIMARY KEY CHECK (id = 1),"
                        " value INTEGER NOT NULL)"
                    )
                    mark.execute(
                        "INSERT OR IGNORE INTO high_water (id, value)"
                        " VALUES (1, 0)"
                    )
                    mark.commit()
                # ATOMIC. Built under a temp name and moved into place, so no
                # half-built shape is ever observable -- which is what made the
                # 0-byte state reachable in the first place.
                os.replace(staging, ledger_mark)
            except (sqlite3.Error, OSError) as exc:
                raise NornyxRuntimeUnavailable(
                    f"{cls.UNWRITABLE}: the replay high-water mark beside "
                    f"{location} could not be created, so this ledger cannot "
                    f"record how much history it holds: {exc}"
                ) from exc
        connection = sqlite3.connect(location, timeout=cls.LOCK_WAIT_SECONDS, isolation_level=None)
        try:
            # WAL WAS HERE, AND WAL IS THE REASON A7-P1-2 EXISTED.
            #
            # The consumption row and the continuity witness live in two files
            # and must become durable together. SQLite gives that guarantee for
            # a transaction spanning ATTACHed databases ONLY when none of them
            # is in WAL -- in WAL the commit is atomic per file and not across
            # the set. Measured on the WAL design: 8 of 45 kill points during a
            # consumption left the row committed and the witness stale, and a
            # ledger-only restore then released the spent grant.
            #
            # `synchronous=FULL` because the guarantee is about surviving a
            # crash, and NORMAL permits the commit to be acknowledged before it
            # is durable.
            # ONLY FOR A LEDGER THIS CALL IS CREATING.
            #
            # Unconditional, this SILENTLY MIGRATED an existing store. Measured:
            # a ledger in WAL refused every release with
            # LEDGER_CONTINUITY_MIGRATION_REQUIRED; plain `provision-ledger`
            # then exited 0 reporting `"action": "left_unchanged"`; and the
            # identical grant released afterwards. The authorization outcome
            # flipped from refuse to release across a command whose own
            # docstring says "an existing ledger is left exactly as it is,
            # contents included" -- bypassing `--migrate-continuity`'s
            # verify-before, which REFUSES stores that disagree, and its
            # verify-after.
            #
            # `consume` already refuses to convert a mode inside an
            # authorization decision, on the ground that it would be a schema
            # migration nobody asked for. Provisioning an EXISTING ledger is
            # the same act by another caller.
            if ledger_existed:
                current = str(
                    connection.execute("PRAGMA journal_mode").fetchone()[0]
                ).lower()
                if current not in ROLLBACK_JOURNAL_MODES:
                    raise NornyxRuntimeUnavailable(
                        f"{LEDGER_CONTINUITY_MIGRATION_REQUIRED}: this ledger "
                        f"already exists and is in {current!r}, which cannot "
                        "commit as one unit with its continuity witness. "
                        "Provisioning does NOT convert it, because that would "
                        "change replay-safety semantics for a caller who asked "
                        "only to provision." + _CONTINUITY_BREAK +
                        "TO RECOVER: run "
                        "`nornyx-forge provision-ledger --migrate-continuity`, "
                        "which verifies both stores, converts them, and "
                        "verifies the result."
                    )
            else:
                connection.execute(
                    f"PRAGMA journal_mode={REQUIRED_JOURNAL_MODE}"
                )
            connection.execute("PRAGMA synchronous=FULL")
            with connection:
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS consumed_approvals ("
                    " fingerprint TEXT PRIMARY KEY,"
                    " request_digest TEXT NOT NULL UNIQUE,"
                    " approval_id TEXT NOT NULL,"
                    " consumed_at TEXT NOT NULL)"
                )
                # When this replay history began. A grant issued before it
                # cannot be vouched for by it, so losing the history makes
                # outstanding grants unusable rather than reusable.
                connection.execute(
                    f"CREATE TABLE IF NOT EXISTS {LEDGER_METADATA_TABLE} ("
                    # Exactly one row, enforced by the database rather than by
                    # the care of whoever writes to it. Without the constraint
                    # a second INSERT simply appended, and the reader's
                    # `fetchone()` took whichever row SQLite returned first --
                    # so a ledger could carry two establishment instants and
                    # quietly choose between them. A mutation that made
                    # provisioning re-insert on every call survived the suite
                    # for exactly that reason.
                    " id INTEGER PRIMARY KEY CHECK (id = 1),"
                    " established_at TEXT NOT NULL)"
                )
                if not connection.execute(
                    f"SELECT established_at FROM {LEDGER_METADATA_TABLE}"
                ).fetchone():
                    connection.execute(
                        f"INSERT INTO {LEDGER_METADATA_TABLE} (id, established_at)"
                        " VALUES (1, ?)",
                        (runtime_as_of(established_at),),
                    )
        except (sqlite3.Error, OSError) as exc:
            raise NornyxRuntimeUnavailable(
                f"action approval ledger at {location} could not be provisioned: "
                f"{type(exc).__name__}: {exc}"
            ) from exc
        finally:
            connection.close()
        # Opened through the ordinary constructor, so what comes back has passed
        # exactly the checks any other caller's ledger passes. Building the
        # instance directly would hand back an object that had skipped them, and
        # a field added to `__init__` later would silently not exist here.
        return cls(location)

    def __init__(self, path: Path) -> None:
        """Open an existing ledger. Creates nothing.

        Absent and broken are different facts and get different treatment.

        A ledger that was never provisioned is a deployment that has not been
        set up yet. Recorded, not raised: constructing the boundary must not fail
        merely because replay state is absent, or a repository with no ledger
        could not answer read-only questions either. Consequential acts refuse
        at `consume`, which is the only place replay state is authority.

        A ledger that exists but cannot be read or written is a fault in a
        deployment that believes it *is* set up. That still raises, so it
        surfaces as unavailable rather than as a policy refusal — reporting a
        broken database as DENY would describe an outage as a decision.
        """
        self.path = Path(path)
        self.unavailable_reason = ""
        self.established_at: str | None = None

        if not self.path.is_file():
            self.unavailable_reason = (
                f"{self.MISSING}: no ledger at {self.path}. Replay protection "
                "cannot be asserted over state that does not exist; provision it "
                "explicitly rather than letting a consequential act create it."
            )
            return

        try:
            with self._session() as conn:
                _assert_ledger_structure(conn, self.path, self.UNREADABLE)
                self.established_at = _read_established_at(conn)

                # An INSERT that fails *after* the boundary has decided to
                # release an effect is the worst moment to discover the ledger is
                # read-only, so find out now.
                #
                # `BEGIN IMMEDIATE` was the whole pre-flight and it SUCCEEDS on a
                # read-only SQLite database -- measured, along with
                # `PRAGMA journal_mode=WAL` and `ROLLBACK`, all three fine. Only
                # the INSERT fails. So the check was a no-op for exactly the
                # state it names, `UNWRITABLE` was emitted by nothing anywhere in
                # the repository, and the refusal that did arrive carried no code
                # at all. A write is the only thing that proves writability.
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        "INSERT INTO consumed_approvals"
                        " (fingerprint, request_digest, approval_id, consumed_at)"
                        " VALUES (?, ?, ?, ?)",
                        ("__preflight__", "__preflight__", "", ""),
                    )
                finally:
                    # ALWAYS, so the probe row can never survive into the
                    # history it is checking. A ledger that recorded its own
                    # pre-flight would be a ledger that lies about what it spent.
                    conn.execute("ROLLBACK")
        except LedgerBusy as exc:
            # NOT A RAISE. A lock is transient, and this class already has a
            # vocabulary for "this instance cannot serve": `unavailable_reason`,
            # which `consume` turns into a coded refusal. Raising out of the
            # constructor would make a busy database a 500 rather than a DENY
            # the caller can retry.
            self.unavailable_reason = str(exc)
            return
        except (sqlite3.Error, OSError) as exc:  # noqa: BLE001
            # A ledger we cannot read is a ledger we cannot trust to say whether
            # a grant was already spent, so refuse in the governed way the rest
            # of this boundary uses rather than crashing out as a raw 500.
            #
            # CONTENTION IS ASKED FIRST. Construction is where the consume path
            # first touches the file, so a locked ledger surfaced from here as
            # APPROVAL_LEDGER_UNREADABLE -- the tamper code -- before either of
            # the two handlers that know the difference could run. Three sites
            # conflated a lock with damage; this was the earliest.
            if _is_contention(exc):
                self.unavailable_reason = _busy_refusal(
                    "action approval ledger", exc
                )
                return
            readonly = "readonly" in str(exc).lower() or "attempt to write" in str(exc).lower()
            raise NornyxRuntimeUnavailable(
                f"{self.UNWRITABLE if readonly else self.UNREADABLE}: action "
                f"approval ledger at {self.path} is unusable: "
                f"{type(exc).__name__}: {exc}"
            ) from exc

    @property
    def available(self) -> bool:
        return not self.unavailable_reason

    def _lock_wait_ms(self) -> int:
        """`LOCK_WAIT_SECONDS` as the whole milliseconds `busy_timeout` takes."""
        return int(self.LOCK_WAIT_SECONDS * 1000)

    def _connect(self) -> sqlite3.Connection:
        # `mode=rw`, NOT the default. `sqlite3.connect(path)` CREATES the file,
        # so the point-of-use creation this class removed came back in a second
        # spelling: `consume` on a deleted ledger left a 0-byte file behind, and
        # the next NornyxActionBoundary raised on it -- so a missing ledger
        # stopped meaning "refuse consequential acts" and started meaning "serve
        # nothing at all, including low-risk read-only work". Two written claims
        # said otherwise: "Open an existing ledger. Creates nothing." and
        # A-014's "the boundary opens it and never creates it".
        connection = sqlite3.connect(
            f"file:{self.path.as_posix()}?mode=rw", uri=True,
            timeout=self.LOCK_WAIT_SECONDS, isolation_level=None,
        )
        # THE JOURNAL MODE IS NOT SET HERE ANY MORE, and that is the point.
        #
        # This executed `PRAGMA journal_mode=WAL` on EVERY connection, so a
        # ledger provisioned in a rollback-journal mode was converted back to
        # WAL by the next thing that opened it. WAL commits a multi-database
        # transaction per file rather than across the set, which is the gap
        # A7-P1-2 lives in.
        #
        # A connection now inherits whatever mode the file already has, and
        # `_assert_commit_atomicity_available` refuses when that is not a mode
        # the cross-file guarantee holds under. Setting it here would be a
        # silent migration; refusing names it.
        #
        # `synchronous` IS per-connection and is set, because the guarantee is
        # about surviving a crash and NORMAL acknowledges a commit before it is
        # durable.
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute(f"PRAGMA busy_timeout={self._lock_wait_ms()}")
        return connection

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        """A connection that is actually closed afterwards.

        `with sqlite3.connect(...) as conn` commits the transaction and leaves
        the connection open — a detail that reads exactly like a closing context
        manager and is not one. Every consumption and lookup leaked one, which
        on Windows holds a lock on the ledger file and elsewhere just exhausts
        descriptors slowly enough to look like something else.
        """
        connection = self._connect()
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def consume(
        self,
        fingerprint: str,
        request_digest: str,
        *,
        at: str,
        grant_issued_at: str,
        approval_id: str = "",
    ) -> tuple[bool, str]:
        """Claim the approval, or refuse. The insert is the claim.

        Called before the effect runs, so a grant is spent even if the effect
        then fails. That is deliberate: at-most-once is the safe direction for a
        consequential act, and retrying requires a fresh request.

        ``fingerprint`` must come from :func:`approval_fingerprint` over an
        already-validated grant. ``approval_id`` is recorded for provenance only
        and is never part of what makes the claim unique.

        A ledger that cannot answer refuses. "I do not know whether this grant
        was already spent" and "this grant has not been spent" are different
        answers, and only one of them may release an effect.
        """
        if not self.available:
            return False, _with_code(self.unavailable_reason, self.UNREADABLE)

        # RE-VALIDATED HERE, not only at construction. The structure check ran
        # once in __init__, and the ledger file lives in the directory the
        # governed process writes to on every request -- bind-mounted read-write
        # in docker-compose.yml, and excluded from review by .gitignore. A
        # hostile object installed after establishment was never seen again.
        #
        # This is the last moment before the claim, so it is the moment that
        # matters: everything after this line assumes the insert is the claim.
        # `closing`, not `with sqlite3.connect(...)`: the connection context
        # manager commits or rolls back the TRANSACTION and leaves the handle
        # open. On Windows that open handle makes the file undeletable, and four
        # tests that delete a ledger to prove a spent grant stays spent failed
        # with PermissionError -- the repair breaking the proofs around it.
        # THE ANCHOR IS READ HERE TOO, on the same connection and at the same
        # moment. It was read once in __init__ and cached, so a boundary object
        # that outlived the documented ledger restore kept vouching for a grant
        # the restore existed to invalidate: measured, a surviving object
        # granted a second consumption of one fingerprint while a freshly
        # constructed one refused it, the two differing only in WHEN the object
        # was built. No attacker required -- an operator running the documented
        # recovery while a request is in flight produces it.
        #
        # The structure check was already re-run here for exactly this reason
        # ('a hostile object installed after establishment was never seen
        # again'). The anchor lives in the same file, in the same directory,
        # with the same write exposure, and was not.
        established_now: str | None = self.established_at
        # THE WITNESS IS NOT READ HERE ANY MORE.
        #
        # This read the mark on its own connection, then the row count on
        # another, and the comment justified the ORDER as "the whole
        # correctness argument": rows accumulate and the mark trails them, so a
        # mark read first can never exceed rows read second unless history was
        # rolled back.
        #
        # That argument was sound about ORDERING and silent about what actually
        # broke: the mark could be written LATE or not at all, and a mark that
        # has fallen behind reads as healthy from either order. Both values are
        # now read inside the transaction that writes them, in
        # `_commit_consumption`, where they are required to be EQUAL.
        #
        # The reads below remain because the checks between here and there --
        # the establishment anchor and the grant's issuance instant -- are
        # about THIS GRANT rather than about continuity, and refusing early
        # keeps their diagnostics specific.
        try:
            # `_connect()`, not a bare `sqlite3.connect`: the bare form CREATES
            # the file, and this line is reached precisely when the ledger may
            # be gone. It left a 0-byte residue that every later boundary then
            # raised on.
            with closing(self._connect()) as conn:
                _assert_ledger_structure(conn, self.path, self.UNREADABLE)
                established_now = _read_established_at(conn)
        except NornyxRuntimeUnavailable as exc:
            return (
                False,
                f"{self.UNREADABLE}: the ledger structure changed after it was "
                f"established, so a claim cannot be trusted: {exc}",
            )
        except sqlite3.Error as exc:
            # CONTENTION IS NOT DAMAGE -- THE FOURTH SITE.
            #
            # Three handlers were taught this and this one was not, and it is
            # the one PRODUCTION reaches. The boundary builds its ledger once
            # in `__init__` and calls `consume` later, so a lock taken AFTER
            # construction lands here, at the structural re-read that runs
            # before the claim. Measured on that exact lifetime: a legitimate,
            # never-spent grant against a ledger held under BEGIN EXCLUSIVE
            # gave APPROVAL_LEDGER_UNREADABLE after 43 s -- the TAMPER code,
            # whose documented recovery discards every outstanding approval.
            #
            # The asymmetry was the proof: the same script holding the lock on
            # the WITNESS instead gave LEDGER_BUSY, warning against exactly
            # that remedy. Same object lifetime, same fault class, two codes.
            #
            # My own regression could not see it. It constructs
            # `ApprovalLedger(path)` INSIDE the lock window, so contention is
            # caught at construction and `consume` returns at the
            # `if not self.available` exit without ever reaching this line.
            # Production never constructs a ledger inside the lock.
            if _is_contention(exc):
                return False, _busy_refusal("action approval ledger", exc)
            # "unusable" is the established vocabulary for this refusal, and a
            # test asserts on it. Inventing a second phrase for the same state
            # would leave two ways to say one thing and one of them unchecked.
            return (
                False,
                f"{self.UNREADABLE}: the ledger at {self.path} is unusable — it "
                f"could not be re-read before the claim ({exc}), and an "
                "unanswerable question is not a free one",
            )

        # Continuity. A ledger cannot say whether a grant older than itself was
        # already spent, so it must not pretend the grant is fresh.
        #
        # `grant_issued_at` is a required argument rather than an optional one.
        # It was optional, defaulting to None, and the boundary passed
        # `str(approval.get("generated_at", "")) or None` — so an approval with
        # no issuance stamp produced None and skipped this check entirely. An
        # unanswered question was being read as a satisfied one.
        # `established_now`, not `self.established_at`: the cached value is the
        # one that let a spent grant through.
        established = _instant(established_now)
        if established is None:
            return (
                False,
                f"{LEDGER_CONTINUITY_UNKNOWN}: {self.path} carries no readable "
                f"establishment record ({established_now!r}), so it cannot "
                "say which grants it has seen. Re-provision it deliberately.",
            )
        issued = _instant(grant_issued_at)
        if issued is None:
            return (
                False,
                f"{GRANT_ISSUANCE_UNKNOWN}: the approval does not state a "
                f"readable issuance instant ({grant_issued_at!r}), so it cannot "
                "be placed against this replay history. An approval that will "
                "not say when it was issued is not evidence that it is unspent.",
            )
        if issued < established:
            return (
                False,
                f"{GRANT_PREDATES_LEDGER}: the approval was issued at "
                f"{grant_issued_at}, before this replay history began at "
                # `established_now`, NOT `self.established_at`. The decision two
                # lines up uses the anchor re-read at the claim; this message
                # used the cached one, so a refusal artifact written into
                # runtime evidence named the stale instant and asserted an
                # inequality that is false -- "2026-08-02 is before
                # 2026-08-01" -- while the decision itself was right. The
                # regression test asserted only that the CODE appeared, so the
                # value went unmeasured. A governance record that states a
                # falsehood is worse than one that says less.
                f"{established_now}. Replay state was lost or replaced, so "
                "whether this grant was already spent is unknown. A fresh human "
                "approval is required; the old one cannot regain usability.",
            )

        # ROLLBACK, checked AFTER continuity so the established diagnostic wins
        # wherever it applies. A DELETED ledger is re-provisioned at a later
        # epoch, so continuity already refuses it as GRANT_PREDATES_LEDGER and
        # two tests assert exactly that; firing here first would have renamed a
        # refusal that was already correct. This case is the one continuity
        # CANNOT see: the anchor rode back in with the restore, so it agrees
        # the grant is fresh, and only the count disagrees.
        #
        # `recorded is None` is not zero. A ledger from before this check, or
        # one whose sidecar was removed, has nothing to compare against, and
        # reading that as zero would refuse every ledger that has ever been
        # used. It bootstraps on the next successful consumption instead.
        # THE ROLLBACK CHECK, THE INSERT AND THE WITNESS ADVANCE ARE ONE
        # TRANSACTION NOW. See `_commit_consumption`.
        #
        # They used to be three separate steps across two connections and two
        # files: read the mark, commit the row, then write the mark. A review
        # killed a consumption at each SQL statement in turn and measured 8 of
        # 45 kill points leaving the row durable and the mark stale -- after
        # which a ledger-only restore released the already-spent grant.
        #
        # The comparison also had to be `held < recorded` rather than
        # `held != recorded`, because a monotone mark legitimately trailed the
        # rows between the two writes. That tolerance is what made the check
        # unable to see a mark that had fallen behind, which is the defect.
        # With one transaction there is no legitimate committed disagreement,
        # so the check is equality and the tolerance is gone.
        try:
            return self._commit_consumption(
                fingerprint, request_digest, approval_id or fingerprint, at
            )
        except sqlite3.IntegrityError as exc:
            spent = self.lookup(fingerprint=fingerprint) or self.lookup(
                request_digest=request_digest
            )
            if spent is None:
                # NO ROW MEANS NO REPLAY. This branch reported "this approval
                # was already consumed at an earlier run" for EVERY
                # IntegrityError, including ones raised for reasons that have
                # nothing to do with duplication -- and it said so even when
                # the lookup that was supposed to find the earlier consumption
                # found NOTHING. `when` fell back to the literal string "an
                # earlier run", which reads as a date the ledger does not have.
                #
                # Measured: with `consumed_approvals` rebuilt carrying a CHECK
                # the row violates -- the object set unchanged, so the closure
                # check passes -- a grant that had never been presented before
                # produced `rows before 0, after 0` and the reason "this
                # approval was already consumed at an earlier run".
                #
                # That is a governance record stating a falsehood, and it sends
                # an operator to look for a duplicate that does not exist. What
                # actually happened is that the ledger REFUSED to record the
                # consumption, which is the same class of fault as a ledger
                # that cannot be read: it cannot answer "was this spent?".
                return False, (
                    f"{self.UNREADABLE}: the ledger refused the consumption "
                    f"record for {fingerprint!r} and holds no row for it, so "
                    "whether this grant was ever spent cannot be established. "
                    "This is NOT a replay -- nothing was consumed: "
                    f"{type(exc).__name__}: {exc}"
                )
            when = spent["consumed_at"]
            if spent["fingerprint"] != fingerprint:
                # Same act, different decision: a second grant cannot release an
                # effect that has already happened.
                return False, (
                    f"{ACTION_ALREADY_RELEASED}: this action was already "
                    f"released at {when} under approval "
                    f"{spent['approval_id']!r}; a further approval cannot "
                    "release it again"
                )
            return False, (
                f"{APPROVAL_ALREADY_CONSUMED}: this approval was already "
                f"consumed at {when}"
            )
        except LedgerContinuityMigrationRequired as exc:
            return False, str(exc)
        except LedgerBusy as exc:
            # BEFORE the continuity handler, which appends the destructive
            # remedy. Contention is the one fault here that needs no operator
            # action at all.
            #
            # `_with_code` rather than a bare `str(exc)`: a refusal must carry
            # its code BY CONSTRUCTION, and the structural completeness check
            # refuses a return whose message it cannot trace to one.
            return False, _with_code(str(exc), LEDGER_BUSY)
        except LedgerContinuityUnknown as exc:
            return False, (
                f"{LEDGER_CONTINUITY_UNKNOWN}: the continuity witness beside "
                "this ledger cannot be read, so whether history was rolled "
                f"back cannot be established: {exc}" + chr(10) + chr(10)
                + "TO RECOVER: run `nornyx-forge provision-ledger "
                "--reset-replay-history`, which clears both stores and "
                "establishes a fresh epoch, then obtain a NEW human approval."
            )
        except NornyxRuntimeUnavailable as exc:
            # THE ONE REFUSAL THIS LEDGER RETURNED WITHOUT LEADING WITH A CODE.
            #
            # `_assert_ledger_structure` raises "action approval ledger at
            # <path> is unusable: APPROVAL_LEDGER_UNREADABLE, ..." -- the code
            # is in the middle. The boundary classifies by
            # `release_reason.startswith(code)`, so nothing matched and
            # `withheld_code` kept its `HUMAN_APPROVAL_REQUIRED` default.
            #
            # Measured by occupying the window between the structural re-read
            # and the in-transaction re-check: effect DENY, callbacks 0 -- it
            # fails safe -- and code HUMAN_APPROVAL_REQUIRED, which tells an
            # operator to obtain an approval. They will obtain one, present it,
            # and be refused again, because the ledger is carrying a hostile
            # object no approval can fix.
            #
            # `LEDGER_DECISION_CODES` exists to stop exactly this collapse, and
            # `_ledger_code_in` now reads the code from anywhere in the message
            # rather than only at position 0, so a message that carries its
            # code cannot lose it to formatting.
            return False, f"{_ledger_code_in(str(exc)) or self.UNREADABLE}: {exc}"
        except (sqlite3.Error, OSError) as exc:
            # Cannot record the claim, so cannot promise single use. Withhold.
            #
            # CODED, LIKE EVERY OTHER REFUSAL THIS CLASS RETURNS. This one led
            # with prose, so it carried no code for the boundary to classify
            # and arrived at the decision as HUMAN_APPROVAL_REQUIRED. Measured
            # through the real boundary with a valid grant and the ledger file
            # made read-only:
            #
            #     before  DENY  HUMAN_APPROVAL_REQUIRED
            #             "...single use cannot be guaranteed: OperationalError:
            #              attempt to write a readonly database"
            #
            # An operator told to obtain an approval will obtain one, present
            # it, and be refused again, because the ledger is read-only and no
            # approval can fix that. The sibling handler twenty lines above
            # already makes exactly this distinction; this branch did not.
            # CONTENTION IS NOT DAMAGE, and it reached the operator as the
            # damage code. Asked first, because "database is locked" also
            # contains none of the read-only markers below and so fell through
            # to UNREADABLE.
            if _is_contention(exc):
                return False, _busy_refusal("action approval ledger", exc)
            readonly = (
                "readonly" in str(exc).lower()
                or "attempt to write" in str(exc).lower()
            )
            code = self.UNWRITABLE if readonly else self.UNREADABLE
            return False, (
                f"{code}: action approval ledger is unusable, so single use "
                f"cannot be guaranteed: {type(exc).__name__}: {exc}"
            )

    @property
    def watermark_path(self) -> Path:
        """Beside the ledger, deliberately not inside it."""
        return Path(str(self.path) + LEDGER_WATERMARK_SUFFIX)

    # `_consumption_rows` was defined here to tell a bootstrap from a lost
    # mark by counting rows. `provision` writing the mark removes the
    # ambiguity it existed to resolve, and a helper that decides a security
    # question from a count nobody needs is worth deleting rather than
    # keeping in case.
    def _assert_witness_structure(self, conn: sqlite3.Connection) -> None:
        """The witness is as load-bearing as the ledger, so it is closed too.

        Same argument as `_assert_ledger_structure`: the next hostile object is
        the one nobody enumerated. A trigger on `high_water` was measured
        silently discarding every advance of the mark, and a table rebuilt
        without `CHECK (id = 1)` holding two rows answered whichever row SQLite
        returned first.
        """
        # ENUMERATE EVERYTHING, THEN JUDGE. The filter that used to live in
        # this query -- `WHERE name NOT LIKE 'sqlite_%'` -- is the inversion the
        # sibling ledger check documents as having produced two live bypasses,
        # and I copied it here unrepaired. `_` is a single-character LIKE
        # wildcard, so an ordinary `CREATE TRIGGER sqliteXz` was discarded
        # before it could be judged, and `PRAGMA writable_schema` reached the
        # literal prefix. Both were measured freezing this witness while
        # `consume` returned True.
        #
        # A set that calls itself closed cannot be filtered on the way in.
        objects = {
            (str(kind), str(name)) for kind, name in conn.execute(
                "SELECT type, name FROM witness.sqlite_master"
            )
        }
        hostile = sorted(
            f"{kind} {name!r}" for kind, name in objects
            if kind != "index"
            and not (kind == "table" and name == "high_water")
            # SQLite's own statistics tables, which `ANALYZE` creates. Measured:
            # dropping the filter without carrying this allowance across turns
            # an ordinary ANALYZE into a permanent refusal -- the availability
            # defect `PERMITTED_LEDGER_STATISTICS` exists to prevent on the
            # ledger, reintroduced on the witness by the repair.
            and not (kind == "table" and name in PERMITTED_LEDGER_STATISTICS)
        )
        if hostile:
            raise LedgerContinuityUnknown(
                f"{self.watermark_path} carries objects the continuity model "
                f"does not permit: {hostile}. A trigger or view here can "
                "silently discard an advance of the witness while consumptions "
                "accumulate."
            )
        if not any(kind == "table" and name == "high_water" for kind, name in objects):
            # CLASSIFIED FROM THE ARTIFACT, not from the way SQLite failed.
            #
            # A pre-database plain-text mark reaches this method by two
            # different routes depending on the SQLite build. Where ATTACH
            # rejects the file outright the DatabaseError handler below asks
            # `_looks_like_a_plaintext_mark` and answers MIGRATION_REQUIRED.
            # Where ATTACH accepts it and simply reports no objects --
            # measured on Linux CI for a one-byte b"2", against a Windows
            # workstation that took the other route -- control arrived here
            # instead and answered CONTINUITY_UNKNOWN, telling the operator
            # their store was truncated or replaced and pointing them at
            # `--reset-replay-history`, which DISCARDS approvals, when the
            # non-destructive `--migrate-continuity` was the right remedy.
            #
            # Same artifact, two verdicts, decided by a detail of the
            # environment. The classification is content-based and already
            # existed; it simply was not consulted on this path.
            if self._looks_like_a_plaintext_mark():
                raise LedgerContinuityMigrationRequired(
                    f"{LEDGER_CONTINUITY_MIGRATION_REQUIRED}: the "
                    f"continuity witness at {self.watermark_path} is not a "
                    "database. It is most likely a pre-database plain-text "
                    "mark from an earlier version."
                    + chr(10) + chr(10) +
                    "TO RECOVER: run `nornyx-forge provision-ledger "
                    "--migrate-continuity`, which converts it after "
                    "checking that it agrees with the consumption rows. "
                    "Outstanding approvals are preserved; nothing is "
                    "discarded. This conversion is deliberately NOT "
                    "performed by an authorization, because the mark it "
                    "reads is unauthenticated and whoever can write it "
                    "would otherwise choose the replay high-water mark."
                )
            raise LedgerContinuityUnknown(
                f"{self.watermark_path} carries no high_water table. It is "
                "created when the ledger is provisioned, so a store without "
                "one has been truncated or replaced."
            )
        # THE KEY THE WRITE USES IS ASSERTED. `_commit_consumption` updates
        # `WHERE id = 1`; a row with any other id makes that update match
        # nothing. The reader's `len(marks)` check guarded the READ and left the
        # one invariant the WRITE depends on unasserted.
        keyed = conn.execute("SELECT id FROM witness.high_water").fetchall()
        if len(keyed) == 1:
            # THE CONVERSION IS GUARDED, exactly as the one twenty lines below
            # already is. `int()` here was bare, and a witness whose `id`
            # column is not an integer made it RAISE THROUGH `consume`, whose
            # contract is `tuple[bool, str]` and whose handler set does not
            # catch ValueError or TypeError. Measured on the real boundary
            # with the witness table replaced -- which is what a tamper looks
            # like, since the provisioned column is an INTEGER PRIMARY KEY and
            # refuses a plain UPDATE:
            #
            #     id TEXT 'x'   *** RAISED ValueError
            #     id NULL       *** RAISED TypeError
            #     id blob       *** RAISED ValueError
            #     id TEXT '01'  refused, LEDGER_CONTINUITY_UNKNOWN
            #     id 1          released
            #
            # Three of six tampered witnesses produced NO DECISION RECORD AT
            # ALL. This repository's own grading of the identical line, in the
            # reader that `consume` never calls, says exactly that -- and that
            # repair went into the dead copy while the live checker kept the
            # bare call.
            #
            # A non-integer id is not "id 1" by any reading, so it refuses on
            # the same ground rather than needing a second outcome.
            try:
                identifier = int(keyed[0][0])
            except (TypeError, ValueError):
                identifier = None
            if identifier != 1:
                raise LedgerContinuityUnknown(
                    f"{self.watermark_path} holds its witness under id "
                    f"{keyed[0][0]!r} rather than 1. The consumption path "
                    "updates the row keyed 1, so this witness can never be "
                    "advanced."
                )
        marks = conn.execute("SELECT value FROM witness.high_water").fetchall()
        if len(marks) != 1:
            raise LedgerContinuityUnknown(
                f"{self.watermark_path} holds {len(marks)} witness rows where "
                "exactly one is required; which one is the witness would "
                "depend on ordering."
            )
        try:
            int(marks[0][0])
        except (TypeError, ValueError) as exc:
            raise LedgerContinuityUnknown(
                f"{self.watermark_path} holds a witness value that is not a "
                f"number ({marks[0][0]!r})."
            ) from exc

    def _commit_consumption(
        self, fingerprint: str, request_digest: str, approval_id: str, at: str
    ) -> tuple[bool, str]:
        """Spend the grant and advance the witness in ONE SQLite transaction.

        THE WHOLE POINT OF THIS METHOD. The row and the witness live in two
        files. Committing them separately left a window -- measured at 8 of 45
        kill points during a consumption -- where the row was durable and the
        witness was not, and a ledger-only restore then released the spent
        grant a second time.

        SQLite commits a transaction spanning ATTACHed databases as one unit,
        using a super-journal, PROVIDED none of them is in WAL. So the two
        stores are attached and written in a single transaction, and
        `_assert_commit_atomicity_available` refuses when the modes cannot give
        that guarantee rather than proceeding without it.

        WHAT IS RELIED ON RATHER THAN PROVEN HERE: that SQLite's own multi-file
        commit is crash-atomic under the required configuration. That is
        SQLite's documented guarantee about its internals. This code's job is to
        establish the configuration, verify it, and put both writes in one
        transaction; a Python test cannot demonstrate the internals of another
        program's commit protocol and this repository does not claim it does.

        `BEGIN IMMEDIATE` serialises writers so no consumer observes the pair
        mid-update. That solves the CONCURRENCY half; the attached transaction
        solves the CRASH half. Both are needed and neither substitutes for the
        other.
        """
        if not self.watermark_path.exists():
            raise LedgerContinuityUnknown(
                f"{self.watermark_path} is absent. It is created when the "
                "ledger is provisioned, so a ledger without one has had its "
                "continuity witness removed, and how much history it recorded "
                "cannot be recovered."
            )
        conn = self._connect()
        try:
            # ATTACH cannot run inside a transaction, so it comes first. The
            # existence check above matters here: attaching a missing file
            # would CREATE it, turning "the witness was removed" into "the
            # witness says zero".
            try:
                conn.execute(
                    # `mode=rw` VIA URI, the same control `_connect` applies
                    # to the ledger and for the same reason: a bare ATTACH
                    # CREATES the file. A review deleted the witness inside the
                    # existence-check window and measured the REFUSAL leaving a
                    # 0-byte witness behind -- an authorization decision that
                    # refused, and mutated the store it refused over, changing
                    # the diagnosis from "removed" to "truncated".
                    "ATTACH DATABASE ? AS witness",
                    (f"file:{self.watermark_path.as_posix()}?mode=rw",),
                )
            except sqlite3.Error as exc:
                # AUTHORIZATION DOES NOT MIGRATE. It used to.
                #
                # A previous round wired `_adopt_plaintext_mark` in here,
                # correctly diagnosing that a healthy ledger carrying a legacy
                # plain-text mark refused every release with only a destructive
                # escape. The cure was worse: the plain-text mark is an
                # UNAUTHENTICATED integer in a directory the governed process
                # writes to, so adopting it at authorization time lets whoever
                # can write one byte choose the high-water mark.
                #
                # Measured on this repository's own rollback fixture -- six
                # grants spent, ledger restored to one row -- with the sidecar
                # replaced by the single byte `1`:
                #
                #     plaintext b"6" (the true count)  claimed False  ROLLED_BACK
                #     plaintext b"1"                   claimed True   RELEASED
                #       then five already-spent grants released in turn,
                #       the witness re-anchoring at each step
                #
                # No check fixes this. Requiring the mark to agree with the row
                # count does not: the adversary writes the row count. The value
                # carries no authentication, so it cannot decide anything at
                # authorization time.
                #
                # The upgrade case keeps its non-destructive remedy, which is
                # what the earlier round actually needed:
                # `provision-ledger --migrate-continuity` verifies row/mark
                # agreement before and after, and is an explicit operator act
                # rather than something an authorization silently performs.
                # READ TO CLASSIFY, never to adopt. Telling an operator
                # WHICH fault they have is the whole point of coded refusals;
                # what must not happen is this integer deciding anything.
                if self._looks_like_a_plaintext_mark():
                    raise LedgerContinuityMigrationRequired(
                        f"{LEDGER_CONTINUITY_MIGRATION_REQUIRED}: the "
                        f"continuity witness at {self.watermark_path} is not a "
                        "database. It is most likely a pre-database plain-text "
                        "mark from an earlier version."
                        + chr(10) + chr(10) +
                        "TO RECOVER: run `nornyx-forge provision-ledger "
                        "--migrate-continuity`, which converts it after "
                        "checking that it agrees with the consumption rows. "
                        "Outstanding approvals are preserved; nothing is "
                        "discarded. This conversion is deliberately NOT "
                        "performed by an authorization, because the mark it "
                        "reads is unauthenticated and whoever can write it "
                        "would otherwise choose the replay high-water mark."
                    ) from exc
                # A witness that cannot be attached is a WITNESS fault, and the
                # refusal must say so. Left to the generic handler it surfaced
                # as "action approval ledger is unusable ... file is not a
                # database", naming the wrong store -- the misdirection coded
                # refusals exist to prevent.
                if _is_contention(exc):
                    raise LedgerBusy(_busy_refusal("continuity witness", exc)) from exc
                raise LedgerContinuityUnknown(
                    f"{self.watermark_path} exists and cannot be opened "
                    f"as the continuity witness: {exc}"
                ) from exc
            self._assert_commit_atomicity_available(conn)
            conn.execute("BEGIN IMMEDIATE")
            try:
                _assert_ledger_structure(conn, self.path, self.UNREADABLE)
                self._assert_witness_structure(conn)
                held = int(
                    conn.execute(
                        "SELECT count(*) FROM consumed_approvals"
                    ).fetchone()[0]
                )
                witness = int(
                    conn.execute("SELECT value FROM witness.high_water").fetchone()[0]
                )
                if witness != held:
                    conn.execute("ROLLBACK")
                    return False, self._continuity_mismatch(held, witness)
                conn.execute(
                    "INSERT INTO consumed_approvals"
                    " (fingerprint, request_digest, approval_id, consumed_at)"
                    " VALUES (?, ?, ?, ?)",
                    (fingerprint, request_digest, approval_id, at),
                )
                landed = conn.execute(
                    "SELECT count(*) FROM consumed_approvals"
                    " WHERE fingerprint = ? AND request_digest = ?",
                    (fingerprint, request_digest),
                ).fetchone()
                if not landed or int(landed[0]) != 1:
                    conn.execute("ROLLBACK")
                    return False, (
                        f"{self.UNREADABLE}: the consumption row for this grant "
                        "was not written, so single use cannot be guaranteed. "
                        "The insert reported success and the ledger holds "
                        f"{0 if not landed else landed[0]} matching rows -- "
                        "something is discarding writes."
                    )
                conn.execute(
                    "UPDATE witness.high_water SET value = ? WHERE id = 1",
                    (held + 1,),
                )
                # THE ADVANCE IS VERIFIED, exactly as the insert above is.
                #
                # The ledger insert is read back and refuses when the row did
                # not land. The witness update had no counterpart, and two
                # separate routes exploited that -- a RAISE(IGNORE) trigger the
                # closure check let through, and a witness row whose id is not
                # 1, which makes this UPDATE match nothing at all. Both left a
                # COMMITTED state with witness != rows, and a ledger-only
                # restore then released an already-spent grant.
                #
                # Atomicity of a no-op is still a no-op. The transaction was
                # doing exactly what it promised; what it committed was an
                # update that changed nothing.
                #
                # Reading the VALUE rather than `changes()`: a trigger that
                # discards the write still reports a row as changed, so the
                # count answers the wrong question.
                advanced = conn.execute(
                    "SELECT value FROM witness.high_water"
                ).fetchall()
                if len(advanced) != 1 or int(advanced[0][0]) != held + 1:
                    conn.execute("ROLLBACK")
                    return False, (
                        f"{LEDGER_CONTINUITY_UNKNOWN}: the continuity witness "
                        f"did not record this consumption. It should now hold "
                        f"{held + 1} and holds {[row[0] for row in advanced]}. "
                        "Something is discarding writes to it, so single use "
                        "cannot be guaranteed and nothing was released."
                        + _CONTINUITY_REMEDY
                    )
                conn.execute("COMMIT")
            except BaseException:
                # A failed transaction must leave NEITHER store advanced. The
                # rollback is unconditional and swallows its own errors: if the
                # connection is already unusable there is nothing to undo, and
                # masking the original exception would hide why.
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
        finally:
            conn.close()
        return True, f"approval {approval_id} consumed"

    def _continuity_mismatch(self, held: int, witness: int) -> str:
        """The refusal for a disagreement, naming WHICH store moved.

        Both directions are refusals and they are different diagnoses, so they
        are reported differently. A witness AHEAD of the ledger means the ledger
        lost rows -- a restore or a truncation. A witness BEHIND means the
        witness itself was rolled back, which the ledger cannot repair.
        """
        which = (
            "the LEDGER holds fewer consumptions than the witness records, so "
            "ledger history was rolled back, truncated or restored"
            if witness > held else
            "the WITNESS records fewer consumptions than the ledger holds, so "
            "the witness was rolled back, restored or replaced"
        )
        return (
            f"{LEDGER_ROLLED_BACK}: this ledger holds {held} consumption "
            f"records and its continuity witness records {witness}. They are "
            "written in one transaction and are equal in every committed "
            f"state, so {which}. A grant already spent could be released "
            "again, and restoring a backup cannot restore what it forgot."
            "\n\nTO RECOVER: run `nornyx-forge provision-ledger "
            "--reset-replay-history`, which clears BOTH stores and establishes "
            "a fresh epoch, then obtain a NEW human approval -- every "
            "outstanding grant predates the new epoch and is refused."
        )

    def _assert_commit_atomicity_available(self, conn: sqlite3.Connection) -> None:
        """Both databases must be in a mode where one COMMIT covers both.

        Checked, not assumed. A store provisioned before this requirement is in
        WAL, and a WAL store gives per-file atomicity only -- the exact gap
        A7-P1-2 lives in. Converting it here would be a silent schema migration
        inside an authorization decision, so this REFUSES and names the
        maintenance action instead.
        """
        modes = {}
        for schema in ("main", "witness"):
            row = conn.execute(f"PRAGMA {schema}.journal_mode").fetchone()
            modes[schema] = str(row[0]).lower() if row else "unknown"
        wrong = {
            schema: mode for schema, mode in modes.items()
            if mode not in ROLLBACK_JOURNAL_MODES
        }
        if wrong:
            raise LedgerContinuityMigrationRequired(
                f"{LEDGER_CONTINUITY_MIGRATION_REQUIRED}: the approval ledger "
                "and its continuity witness must commit as one unit, which "
                "SQLite provides only when neither is in WAL. Measured here: "
                + ", ".join(f"{schema}={mode}" for schema, mode in sorted(wrong.items()))
                + ". No effect is released until this is corrected, and it is "
                "NOT corrected automatically -- converting a journal mode "
                "inside an authorization decision is a schema migration "
                "performed by a caller that did not ask for one.\n\n"
                "TO RECOVER: run `nornyx-forge provision-ledger "
                "--migrate-continuity`, which verifies both stores, converts "
                "them, and verifies the result. If this ledger holds no "
                "history worth keeping, `--reset-replay-history` establishes a "
                "fresh epoch instead, and every outstanding grant then predates "
                "it and is refused."
            )

    def plaintext_witness_value(self) -> int | None:
        """The integer a pre-database plain-text witness holds, or None.

        THE ONLY PLACE THIS IS PARSED. `_looks_like_a_plaintext_mark` is
        this question asked for a yes/no, and the maintenance command that
        converts such a witness asks it for the value. A second parse would
        be free to disagree with the first about what counts as a mark, and
        the two answers steer an operator to different commands.

        NEVER AN AUTHORIZATION INPUT. The value is unauthenticated -- it is
        an integer in a directory the governed process writes to -- so it may
        choose between two REFUSALS and may be converted by an explicit
        operator act, and it may never decide a high-water mark inside
        `consume`. Whoever can write one byte would otherwise choose how much
        replay history to forget.
        """
        try:
            value = int(self.watermark_path.read_bytes().decode("utf-8").strip())
        except (OSError, UnicodeDecodeError, ValueError):
            return None
        return value if value >= 0 else None

    def adopt_plaintext_witness(self) -> int | None:
        """Convert a plain-text witness to a database one, or return None.

        The public face of `_adopt_plaintext_mark`, for the maintenance
        command. Provided because the refusal that names
        `provision-ledger --migrate-continuity` was, until this was wired,
        naming a remedy that CRASHED on the artifact it identified: the
        command read the witness as SQLite and got `DatabaseError: file is
        not a database`, converting nothing, so the only command that
        cleared the state was `--reset-replay-history`, which discards
        approvals. A refusal that routes an operator to the destructive
        remedy by making the non-destructive one inoperative is worse than
        one that says nothing.
        """
        return self._adopt_plaintext_mark()

    def _looks_like_a_plaintext_mark(self) -> bool:
        """Is the witness a pre-database mark rather than a corrupt file?

        Purely diagnostic. The value is read to choose between two refusals --
        "this is a legacy mark, run the migration" and "this is not a witness
        at all" -- and is never used as a count. Both answers refuse.
        """
        return self.plaintext_witness_value() is not None

    def _adopt_plaintext_mark(self) -> int | None:
        """Migrate a pre-database mark ONCE, atomically, or return None.

        The previous code READ a plain-text mark and left it in place, with a
        comment saying this let "an existing deployment keep its protection
        across the upgrade". A review measured the opposite: because the writer
        only ever writes SQLite and its `CREATE TABLE` against a plain-text
        file raises `DatabaseError` -- which it swallowed -- the mark FROZE at
        its upgrade-time value while rows kept accumulating. Measured 6 rows
        against a mark of 1, and an already-spent grant released again with
        `LEDGER_ROLLED_BACK` never firing. The read path added to protect the
        upgrade was the thing that disabled the check.

        So the mark is CONVERTED, not merely read. Written to a staging file
        and moved into place with `os.replace`, which is atomic on POSIX and on
        Windows, so a crash mid-migration leaves either the old plain-text mark
        or the new database -- never a half-written file the reader would then
        have to guess about.
        """
        try:
            value = int(self.watermark_path.read_bytes().decode("utf-8").strip())
        except (OSError, UnicodeDecodeError, ValueError):
            return None
        if value < 0:
            return None
        staging = Path(str(self.watermark_path) + ".migrating")
        try:
            staging.unlink(missing_ok=True)
            with closing(sqlite3.connect(staging)) as conn:
                conn.execute(
                    "CREATE TABLE high_water"
                    " (id INTEGER PRIMARY KEY CHECK (id = 1), value INTEGER NOT NULL)"
                )
                conn.execute(
                    "INSERT INTO high_water (id, value) VALUES (1, ?)", (value,)
                )
                conn.commit()
            os.replace(staging, self.watermark_path)
        except (sqlite3.Error, OSError):
            # A migration that cannot be completed is NOT a mark. Returning the
            # value here would restore the exact defect: a correct-looking
            # number this ledger can never advance again.
            return None
        return value

    def _recorded_consumptions(self) -> int | None:
        """The high-water mark, or None if this ledger has never written one.

        None is NOT zero. A ledger predating this check, or one whose sidecar
        was removed, has no mark to compare against; treating that as zero
        would refuse every legitimate ledger with rows in it.

        AND "UNREADABLE" IS NOT None EITHER, which is the repair. A sidecar
        that EXISTS and cannot be read as a mark used to return None, and None
        means "compare nothing" -- so a torn write disabled the rollback check
        permanently and silently. A torn write needs no adversary: a crash
        during the sidecar's own first write produces it, from this process,
        with no write access required by anybody. It raises now, and `consume`
        turns that into a coded refusal.
        """
        if not self.watermark_path.exists():
            # ABSENCE IS REMOVAL. `provision` writes this file, so a ledger
            # that exists has one; if it is gone, it was deleted.
            #
            # The same invariant as the unmarked case below: `_record_consumptions`
            # runs on every successful consume, so a ledger holding rows had a
            # mark written. If it is gone, it was removed.
            #
            # This used to be a DISCLOSED RESIDUAL -- "anyone who can delete the
            # sidecar" was listed as out of scope on the grounds that it needs
            # write access to the runtime directory. Measured, that residual is
            # a working replay: delete the file, restore an older ledger, and a
            # spent grant releases the effect a second time. Disclosing a hole
            # is not the same as being unable to close it, and this one closes
            # with the argument already used one branch down.
            #
            # THE COST, stated: a ledger created before the sidecar existed has
            # rows and no mark, and now refuses until
            # `provision-ledger --reset-replay-history` is run. That is a
            # recoverable operator step which the refusal names, and it is the
            # safe direction -- the alternative is to keep treating a removed
            # mark as "nothing to compare".
            raise LedgerContinuityUnknown(
                f"{self.watermark_path} is absent. It is created when the "
                "ledger is provisioned, so a ledger without one has had its "
                "replay high-water mark removed, and how much history it "
                "recorded cannot be recovered."
            )
        try:
            with closing(
                sqlite3.connect(self.watermark_path, timeout=self.LOCK_WAIT_SECONDS)
            ) as conn:
                # THE READER'S CONTENTION SETTINGS MATCH THE WRITER'S.
                #
                # `_record_consumptions` has had `timeout=30` and a 30s
                # `busy_timeout` since it was written; this had neither, so a
                # lock held elsewhere raised `sqlite3.OperationalError`, landed
                # in the "not a database" branch and was diagnosed as a CORRUPT
                # MARK -- a refusal whose named remedy destroys every
                # outstanding approval. A review held a `BEGIN EXCLUSIVE` and
                # measured a legitimate first-ever grant refused after 7.5s
                # with LEDGER_CONTINUITY_UNKNOWN. Contention is not tampering.
                conn.execute(f"PRAGMA busy_timeout={self._lock_wait_ms()}")
                # THE SIDECAR IS AS LOAD-BEARING AS THE LEDGER AND HAD NO
                # STRUCTURE CHECK AT ALL.
                #
                # `_assert_ledger_structure` closes the LEDGER's object set by
                # (kind, name) and is re-run at claim time because "the next
                # hostile object is the one nobody enumerated". None of it
                # applied here. Measured: a trigger
                # `BEFORE UPDATE ON high_water ... RAISE(IGNORE)` froze the mark
                # at 0 across six consumptions, and a restore then released the
                # spent grant.
                # THE THIRD COPY OF THE INVERSION, REPAIRED LAST.
                #
                # `WHERE name NOT LIKE 'sqlite_%'` is documented twice in this
                # file as having produced live bypasses -- `_` is a single-
                # character LIKE wildcard, so an ordinary `CREATE TRIGGER
                # sqliteXz` was discarded before it could be judged, and
                # `PRAGMA writable_schema` reached the literal prefix. Both
                # were measured freezing a witness while `consume` returned
                # True. The two documented sites were repaired and this one,
                # in the copy nothing calls, was left carrying the defect --
                # which is how it survived: a review reads the annotated sites.
                #
                # A set that calls itself closed cannot be filtered on the way
                # in, so the statistics tables are carried and judged rather
                # than excluded by a pattern. Filtering them out naively bricks
                # the store on `ANALYZE`, which is why they are named.
                objects = {
                    (str(row[0]), str(row[1])) for row in conn.execute(
                        "SELECT type, name FROM sqlite_master"
                    )
                }
                hostile = sorted(
                    f"{kind} {name!r}" for kind, name in objects
                    if kind != "index"
                    and not (kind == "table" and name == "high_water")
                    and name not in PERMITTED_LEDGER_STATISTICS
                )
                if hostile:
                    raise LedgerContinuityUnknown(
                        f"{self.watermark_path} carries objects the replay mark "
                        f"model does not permit: {hostile}. A trigger or view "
                        "here can silently freeze the mark while consumptions "
                        "accumulate, which disables rollback detection without "
                        "changing a single value a reader would look at."
                    )
                tables = {name for kind, name in objects if kind == "table"}
                if "high_water" not in tables:
                    # UNMARKED IS ONLY A BOOTSTRAP OVER AN EMPTY LEDGER.
                    #
                    # This returned None unconditionally, and None means
                    # "compare nothing" -- so the rollback check was disabled
                    # for exactly one state: a valid, empty SQLite file.
                    # `sqlite3.connect()` CREATES a zero-byte file before
                    # writing a single page (measured: 0 bytes after connect,
                    # 8192 after CREATE TABLE), so a crash during the sidecar's
                    # own first write produces it -- the scenario the docstring
                    # above names as needing no adversary landed on the one
                    # branch that did not refuse.
                    #
                    # A review drove it end to end: one human approval, the
                    # ledger restored from a backup, the sidecar truncated to
                    # zero, and the spent grant RELEASED THE EFFECT AGAIN. Not
                    # once -- the mark re-bootstraps at the rolled-back count,
                    # so every forgotten grant replays in turn.
                    #
                    # The invariant that settles it: `_record_consumptions`
                    # runs on every successful consume, so a ledger holding
                    # rows NECESSARILY had a mark written. Unmarked-over-
                    # non-empty is a contradiction; unmarked-over-empty is the
                    # genuine bootstrap.
                    raise LedgerContinuityUnknown(
                        f"{self.watermark_path} exists and carries no "
                        "high-water table. `provision` creates one, so an "
                        "empty or table-less file here is a truncated mark, "
                        "not a ledger waiting to be used -- and a zero-byte "
                        "file is exactly what `sqlite3.connect()` leaves "
                        "before it writes a page, so a crash during the "
                        "mark's own first write produces this shape."
                    )
                # EXACTLY ONE ROW. `fetchone()` on a table built without
                # `CHECK (id = 1)` silently answers the FIRST row, so
                # `(1, 0), (2, 6)` reads as 0 -- the exact defect
                # `_read_established_at` was repaired for (`len(rows) != 1 ->
                # None`), un-repaired one file over.
                marks = conn.execute("SELECT value FROM high_water").fetchall()
                if len(marks) > 1:
                    raise LedgerContinuityUnknown(
                        f"{self.watermark_path} holds {len(marks)} high-water "
                        "rows. Which one is the mark would depend on ordering, "
                        "and the lowest of them disables rollback detection."
                    )
                row = marks[0] if marks else None
        except sqlite3.OperationalError as exc:
            # SEPARATED FROM "not a database" ON PURPOSE. A busy database is a
            # database; retrying is the operator's remedy, not a fresh epoch.
            if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                raise LedgerContinuityUnknown(
                    f"{self.watermark_path} is locked by another process, so "
                    "the recorded consumption count could not be read. This is "
                    "CONTENTION, not damage: retry. Do not reset the replay "
                    "history for it."
                ) from exc
            migrated = self._adopt_plaintext_mark()
            if migrated is not None:
                return migrated
            raise LedgerContinuityUnknown(
                f"{self.watermark_path} exists and is neither a high-water "
                f"database nor a legacy mark this ledger could convert: {exc}"
            ) from exc
        except sqlite3.Error as exc:
            migrated = self._adopt_plaintext_mark()
            if migrated is not None:
                return migrated
            raise LedgerContinuityUnknown(
                f"{self.watermark_path} exists and is neither a high-water "
                f"database nor a legacy mark this ledger could convert: {exc}"
            ) from exc
        except OSError as exc:
            raise LedgerContinuityUnknown(
                f"{self.watermark_path} exists and cannot be opened: {exc}"
            ) from exc
        if row is None:
            raise LedgerContinuityUnknown(
                f"{self.watermark_path} holds a high-water table with no row. "
                "`provision` inserts one, so an empty table is a mark that was "
                "deleted out of a file somebody kept."
            )
        try:
            return int(row[0])
        except (TypeError, ValueError) as exc:
            # SQLite affinity permits TEXT in an INTEGER NOT NULL column, and
            # `CREATE TABLE IF NOT EXISTS` cannot repair a table an adversary
            # created without the constraint. This escaped `consume` as an
            # uncaught ValueError/TypeError -- and `consume` returns
            # tuple[bool, str] by contract, so the boundary has no handler.
            # The effect did not run (the exception precedes it), but no
            # DECISION RECORD was produced at all, and on the orchestrated path
            # the nearest handler would have recorded it as an orchestration
            # failure: a governance record naming the wrong subsystem for a
            # replay-ledger fault.
            raise LedgerContinuityUnknown(
                f"{self.watermark_path} holds a high-water value that is not a "
                f"number ({row[0]!r}), so the recorded consumption count cannot "
                "be read."
            ) from exc

    # A RESERVE-BEFORE-INSERT MARK WAS TRIED HERE AND MEASURED WORSE.
    #
    # A review demonstrated that writing the mark AFTER the row forfeits history
    # when a process dies between the two: terminating the child with `os._exit`
    # after the commit gave rows=3 against mark=2, and a later restore then
    # released an already-spent grant. Its prescribed fix was to advance the
    # mark BEFORE the insert, so the only thing a crash can leave is a mark
    # AHEAD of the rows -- a false refusal, which is the safe direction.
    #
    # Implemented and measured, that fix REFUSES LEGITIMATE GRANTS. Six
    # concurrent distinct consumptions on a freshly provisioned ledger:
    #
    #     LEDGER_ROLLED_BACK: this ledger holds 0 consumption records but 1
    #     were recorded against it
    #
    # in 1 of 12 trials. One consumer reserves, a second reads the raised mark
    # before the first has inserted, and the rollback comparison fires on a
    # ledger that was never rolled back. "Mark ahead is the safe direction" is
    # true of a CRASH and false of ORDINARY CONCURRENCY, because the check
    # cannot tell a reservation in flight from history that vanished.
    #
    # A tolerance band is not available: a `mark - rows <= 1` allowance
    # reintroduces exactly one replayable grant, which is the defect.
    #
    # WHAT WOULD CLOSE IT, and it is not done here: read the row count and the
    # mark, reserve, insert and record ALL under the ledger's own exclusive
    # transaction (`BEGIN IMMEDIATE`), so no consumer can observe the pair in a
    # partial state. `_session` takes no exclusive lock today, so that is a
    # restructuring of `consume` rather than an added call, and it is recorded
    # as the next step rather than attempted alongside everything else.
    #
    # UNTIL THEN THIS IS AN OPEN, BOUNDED RESIDUAL: a process death between the
    # consumption row committing and the mark write leaves one grant
    # unprotected against a subsequent ledger restore. It is narrow, it needs
    # no adversary, and it is stated here rather than defended.

    def _record_consumptions(self, count: int) -> None:
        """Advance the mark, never lower it -- ATOMICALLY.

        `standing = read(); write(max(standing, count))` is a read-modify-write,
        and two processes interleaving it lose an advance: both read 2, one
        writes 4, the other then writes 3 over it. A review measured the real
        method violating "never lower it" in 111 of 400 trials, and the comment
        here claimed the property was "refused arithmetically rather than by
        locking". Arithmetic does not make a read and a later write one step.

        So the comparison and the write are ONE statement, and SQLite provides
        the atomicity: `UPDATE ... WHERE value < ?` cannot interleave with
        another connection's update of the same row.
        """
        try:
            with closing(sqlite3.connect(self.watermark_path, timeout=self.LOCK_WAIT_SECONDS)) as conn:
                conn.execute(f"PRAGMA busy_timeout={self._lock_wait_ms()}")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS high_water"
                    " (id INTEGER PRIMARY KEY CHECK (id = 1), value INTEGER NOT NULL)"
                )
                conn.execute(
                    "INSERT OR IGNORE INTO high_water (id, value) VALUES (1, ?)",
                    (count,),
                )
                conn.execute(
                    "UPDATE high_water SET value = ? WHERE id = 1 AND value < ?",
                    (count, count),
                )
                conn.commit()
        except (sqlite3.Error, OSError):
            # A mark we cannot write is not a reason to refuse an effect whose
            # row is ALREADY COMMITTED -- the grant was spent, and raising here
            # would report a refusal for something that happened.
            #
            # THE COMPENSATING CONTROL THIS NAMED DOES NOT EXIST.
            #
            # It read: "the failure is not silent for long --
            # `_recorded_consumptions` is read at the TOP of the next
            # `consume`". It is not. `consume` spends the grant and advances
            # the witness in ONE transaction through `_commit_consumption`,
            # and reaches neither this writer nor that reader. Measured by
            # parsing this module: BOTH have ZERO call sites in production
            # source, and installing an AssertionError as the first statement
            # of each fails exactly the six tests that call them BY NAME as
            # observers. `test_the_plaintext_mark_helpers_are_not_on_a_
            # production_path` pins that, so this note cannot go stale
            # silently the way the one it replaces did.
            #
            # So this is a two-step write that the single-transaction path
            # REPLACED, kept for the tests that read a legacy plaintext mark.
            # The residual it disclosed was real for the code it describes and
            # describes code that no longer runs -- and it was false in the
            # direction of claiming safety, which is the direction that
            # matters.
            pass

    def lookup(
        self, *, fingerprint: str | None = None, request_digest: str | None = None
    ) -> dict[str, str] | None:
        if fingerprint is not None:
            column, value = "fingerprint", fingerprint
        elif request_digest is not None:
            column, value = "request_digest", request_digest
        else:  # pragma: no cover - programming error
            raise TypeError("lookup needs fingerprint or request_digest")
        try:
            with self._session() as conn:
                row = conn.execute(
                    "SELECT fingerprint, request_digest, approval_id, consumed_at"
                    f" FROM consumed_approvals WHERE {column} = ?",
                    (value,),
                ).fetchone()
        except (sqlite3.Error, OSError):
            return None
        if not row:
            return None
        return {
            "fingerprint": row[0],
            "request_digest": row[1],
            "approval_id": row[2],
            "consumed_at": row[3],
        }


#: EVERY CODE THE LEDGER CAN PUT AT THE HEAD OF A REFUSAL, in one place.
#:
#: The boundary used to carry these as a tuple written out at the point of
#: use, and it listed FIVE of the eight. Measured through the real boundary
#: with a valid grant, the three it omitted collapsed into the one code that
#: means the opposite of what had happened:
#:
#:     healthy                              ALLOW  ALLOWED
#:     ledger file DELETED                  DENY   HUMAN_APPROVAL_REQUIRED
#:     RAISE(IGNORE) trigger on the ledger  DENY   HUMAN_APPROVAL_REQUIRED
#:     ledger file READ-ONLY                DENY   HUMAN_APPROVAL_REQUIRED
#:
#: A tampered replay store and a missing one are not "nobody approved". The
#: operator is told to obtain an approval when the correct action is to
#: investigate, and the class comment on `MISSING`/`UNREADABLE`/`UNWRITABLE`
#: says exactly that -- "distinct codes, because the operator response
#: differs" -- while the boundary threw the distinction away.
#:
#: `test_every_code_the_ledger_emits_survives_to_the_decision` DERIVES this
#: set by parsing the ledger for reasons of the form `f"{CODE}: ..."` and
#: compares it against this tuple in both directions, so a code added later
#: cannot be silently dropped the way these three were.
#: Refusals a NEW human approval can actually clear.
#:
#: DECLARED POSITIVELY, so a code added later defaults to "an approval cannot
#: clear this" and no misleading artifact is written for it. The predecessor
#: was a two-code blocklist -- `APPROVAL_ALREADY_CONSUMED` and
#: `ACTION_ALREADY_RELEASED` -- and it left six refusals writing a pending
#: request that says "Sign this exact request_digest".
#:
#: `_commit_consumption` refuses LEDGER_ROLLED_BACK, LEDGER_CONTINUITY_UNKNOWN,
#: LEDGER_CONTINUITY_MIGRATION_REQUIRED and the three APPROVAL_LEDGER_* faults
#: BEFORE the insert and independently of the grant. No signature clears any of
#: them. Measured: release one grant, restore the ledger from a backup, present
#: a fresh valid grant for attempt 2 -> DENY LEDGER_ROLLED_BACK, and a pending
#: artifact instructing an operator to sign it.
#:
#: Worse for LEDGER_ROLLED_BACK specifically: the real remedy mints a LATER
#: epoch, so an approval signed in response to that artifact is then refused a
#: second time as GRANT_PREDATES_LEDGER. The artifact named neither the remedy
#: nor the ordering.
#:
#: GRANT_PREDATES_LEDGER is on this list because a fresh approval issued after
#: the epoch genuinely does release -- that one is worth a ceremony.
#: A transient lock, not a fault. Retrying is the remedy.
#:
#: SQLite reports contention as `OperationalError: database is locked`, which
#: reached the operator as APPROVAL_LEDGER_UNREADABLE or, on the witness,
#: LEDGER_CONTINUITY_UNKNOWN -- the tamper and lost-history codes, whose
#: documented recovery is `provision-ledger --reset-replay-history`. That
#: discards the replay history and mints a later epoch, invalidating every
#: outstanding human approval, for a lock that would have cleared on its own.
#:
#: Measured, both on live paths, with legitimate never-spent grants:
#:   another connection holding the witness  -> DENY LEDGER_CONTINUITY_UNKNOWN
#:   two consequential requests in flight    -> DENY APPROVAL_LEDGER_UNREADABLE
#: Neither ledger was unusable and neither had lost history.
LEDGER_BUSY = "LEDGER_BUSY"

#: The supplied request does not describe this execution.
#:
#: NO SIGNATURE CLEARS THIS. `_request_context_mismatch` runs BEFORE approval
#: validation and before the ledger claim, precisely so a mismatched request
#: cannot spend a grant belonging to the request it is imitating. The branch
#: set `released` and `release_reason` and never touched `withheld_code`, so it
#: kept its `HUMAN_APPROVAL_REQUIRED` default -- the MOST clearable code there
#: is -- and a pending "Sign this exact request_digest" artifact was written
#: for a refusal an approval can never clear.
#:
#: Measured: a caller passing `action_request` for mission OTHER while
#: executing mission M got DENY / HUMAN_APPROVAL_REQUIRED with a pending
#: artifact; signing that exact digest with a NEW valid grant gave the same
#: refusal again. The positive declaration in `APPROVAL_CLEARABLE_CODES` was
#: defeated by a branch that never assigned.
REQUEST_CONTEXT_MISMATCH = "REQUEST_CONTEXT_MISMATCH"

#: The code a decision carries when NOBODY has approved yet.
HUMAN_APPROVAL_REQUIRED = "HUMAN_APPROVAL_REQUIRED"

APPROVAL_CLEARABLE_CODES = (
    HUMAN_APPROVAL_REQUIRED,
    GRANT_PREDATES_LEDGER,
)

LEDGER_DECISION_CODES = (
    LEDGER_BUSY,
    LEDGER_ROLLED_BACK,
    GRANT_PREDATES_LEDGER,
    LEDGER_CONTINUITY_UNKNOWN,
    LEDGER_CONTINUITY_MIGRATION_REQUIRED,
    GRANT_ISSUANCE_UNKNOWN,
    ApprovalLedger.MISSING,
    ApprovalLedger.UNREADABLE,
    ApprovalLedger.UNWRITABLE,
    APPROVAL_ALREADY_CONSUMED,
    ACTION_ALREADY_RELEASED,
)



def approval_ledger_path(root: Path) -> Path:
    override = os.getenv(APPROVAL_LEDGER_ENV)
    return Path(override) if override else root / DEFAULT_APPROVAL_LEDGER


def verify_action_approval(
    approval: Mapping[str, Any] | None,
    request: ActionRequest,
    *,
    trust_store: ApprovalTrustStore | None,
    as_of: str,
) -> AuthorityDecision:
    """Decide whether ACTION authority was granted to release exactly this request.

    THE ONLY entry point a consequential boundary may use. The clauses are
    joined here rather than at the call site, because a call site that composes
    them is a call site that can stop composing them -- and the composition was
    the whole property. Measured before this API existed, all three of these
    passed the repository's structural guard while defeating the control:

        authentic, _, _ = verify_signed_approval(...)   # discard the validator
        if False: verify_action_approval(...)           # unreachable branch
        released = authentic                            # authentication as authority

    Only the behavioural boundary test caught them. Now there is nothing to
    discard: authentication does not return a decision, and the decision cannot
    be reached without it.

        cryptographic authentication of a trusted human key
        AND membership in the ACTION trust domain
        AND a role valid for consequential release
        AND that domain trusting this key to claim that role
        AND binding to this exact request
        AND temporal validity

    Replay is NOT a clause here. It is a stateful claim on the ledger, taken by
    the boundary after this returns, so that a decision cannot be spent by a run
    that never starts.
    """
    signer = authenticate_action_grant(approval, trust_store=trust_store)
    evidence: dict[str, Any] = {
        **signer.as_evidence(),
        "signer_authenticated": signer.signer_authenticated,
        "role_verified": False,
    }

    def refuse(reason: str) -> AuthorityDecision:
        return AuthorityDecision(
            authority=ACTION_TRUST_DOMAIN,
            granted=False,
            reason=reason,
            evidence=evidence,
        )

    if not signer.signer_authenticated:
        return refuse(signer.reason)

    # BOTH clauses. `network_governance_owner` is deliberately present in the
    # governance vocabulary AND this one, so neither the role name nor the key
    # identity may bridge a domain it was not provisioned into: the second
    # clause asks the ACTION store, and only the action store.
    claimed_role = signer.claimed_role or ""
    if claimed_role not in ACTION_APPROVER_ROLES:
        return refuse(
            f"APPROVER_ROLE_UNAUTHORIZED: approver role {claimed_role!r} may not "
            "release a high-risk effect"
        )
    if claimed_role not in signer.trusted_roles:
        return refuse(
            f"APPROVER_ROLE_UNAUTHORIZED: {signer.signer_subject!r} may not "
            f"approve as {claimed_role!r} in the {ACTION_TRUST_DOMAIN} trust domain"
        )
    evidence["role_verified"] = True
    evidence["approver_role"] = claimed_role

    released, reason = _bind_action_approval(approval, request, as_of=as_of)
    evidence["binding_verified"] = released
    return AuthorityDecision(
        authority=ACTION_TRUST_DOMAIN,
        granted=released,
        reason=reason,
        evidence=evidence,
    )


def _bind_action_approval(
    approval: Mapping[str, Any] | None,
    request: ActionRequest,
    *,
    as_of: str,
) -> tuple[bool, str]:
    """Bind an ALREADY-AUTHENTICATED grant to *this* request, and only this one.

    Private, and named for what it does. It answers no question about who
    signed and none about trust, so on its own it is not an authority and must
    never be read as one -- the public entry point is
    :func:`verify_action_approval`.

    Every check is a reason to refuse. A grant is bound to one request id, one
    subject revision, one capability, one destination, and one request digest,
    so an approval obtained for a harmless action cannot be replayed against a
    different or larger one. It is single-use and time-bounded.

    Returns (released, reason). The reason is recorded either way, so a refusal
    is always explainable.
    """

    if not isinstance(approval, Mapping):
        return False, "no action-specific approval was supplied"
    if approval.get("granted") is not True:
        return False, "approval does not carry an explicit granted decision"

    approval_id = approval.get("approval_id")
    if not isinstance(approval_id, str) or not approval_id.strip():
        return False, "approval has no identifier"

    approver = approval.get("approver")
    if not isinstance(approver, str) or not approver.strip():
        return False, "approval names no human approver"
    if str(approval.get("approver_type", "")).lower() != "human":
        return False, "approver is not declared human"
    role = str(approval.get("approver_role", ""))
    if role not in ACTION_APPROVER_ROLES:
        return False, f"approver role {role!r} may not release a high-risk effect"

    for name, expected in (
        ("request_id", request.request_id),
        ("subject_revision", request.subject_revision),
        ("capability", request.capability),
        ("destination", request.destination),
        ("payload_digest", request.payload_digest),
        ("request_digest", request.digest),
    ):
        actual = approval.get(name)
        if actual != expected:
            return False, (
                f"approval {name} does not match this request "
                f"({actual!r} != {expected!r})"
            )

    try:
        generated = datetime.fromisoformat(
            str(approval["generated_at"]).replace("Z", "+00:00")
        )
        expires = datetime.fromisoformat(
            str(approval["expires_at"]).replace("Z", "+00:00")
        )
        moment = datetime.fromisoformat(as_of.replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError):
        return False, "approval has no valid generated/expiry interval"
    if generated.tzinfo is None or expires.tzinfo is None:
        return False, "approval timestamps must be timezone-aware"
    if expires <= generated:
        return False, "approval expiry precedes its issue"
    if expires - generated > ACTION_APPROVAL_MAX_AGE:
        return False, "approval window exceeds the seven-day limit"
    if moment < generated:
        return False, "approval is not yet valid"
    if moment >= expires:
        return False, "approval has expired"

    return True, f"released by action approval {approval_id}"


def _action_approval_present(approval: Mapping[str, Any] | None) -> bool:
    """Return whether a usable action-specific human approval was supplied.

    Kept for the shape checks that do not depend on a specific request. Binding
    to an exact request is done by :func:`verify_action_approval`, which is
    what that function is called. This said ``validate_action_approval``,
    which names nothing.
    """

    if not isinstance(approval, Mapping):
        return False
    approver = approval.get("approver")
    granted = approval.get("granted")
    return (
        granted is True
        and isinstance(approver, str)
        and approver.strip() != ""
        # DEFAULTS TO ABSENT, not to "human". This read
        # `approval.get("approver_type", "human")` while the VERIFIER reads
        # `approval.get("approver_type", "")` and refuses an absent producer as
        # APPROVAL_PRODUCER_NOT_HUMAN. Measured on the issuer's own output
        # before the producer field was emitted: this reported
        # `action_approval_present: True` into the evidence record while the
        # verifier refused the same artifact. Two defaults for one field, in
        # opposite directions, so the report and the decision disagreed.
        and str(approval.get("approver_type", "")).lower() == "human"
    )


class NornyxRuntimeUnavailable(RuntimeError):
    """The official Nornyx authorization path could not be established.

    Raised only when the deterministic fallback is refused. Callers should treat
    this as a governed refusal to act, not as an unexpected crash: no capability
    was authorized, so no action may run.
    """

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail

    @property
    def public_detail(self) -> str:
        """The detail with local filesystem paths removed.

        The full text belongs in operator output; an unauthenticated caller of
        the demo API should not be told the server's directory layout.
        """
        redacted = re.sub(r"[A-Za-z]:\\[^\s'\"]+", "<path>", self.detail)
        redacted = re.sub(r"(?<![\w<])/[^\s'\":]+/[^\s'\":]*", "<path>", redacted)
        return redacted


@dataclass(frozen=True)
class RuntimeDecision:
    effect: str
    code: str
    reason: str
    source: str
    evidence: dict[str, Any] | None = None

    @property
    def allowed(self) -> bool:
        return self.effect == "ALLOW"


class NornyxActionBoundary:
    """Official Nornyx authorization path with an explicit fallback boundary.

    If the Nornyx package and a verified lock are present, decisions and evidence
    come from `nornyx.agentic`. A deterministic fallback is available only for
    offline CI and is always labelled as fallback evidence.
    """

    def __init__(
        self,
        root: Path,
        *,
        allow_fallback: bool = True,
        runtime_context: RuntimeContext | None = None,
        runtime_subject: RuntimeSubject | None = None,
        governance_integrity: GovernanceIntegrityState | None = None,
        frozen_action_trust: ApprovalTrustStore | None = None,
        action_trust_store: ApprovalTrustStore | None = None,
        trust: TrustConfiguration | None = None,
        established_root: str = "",
    ) -> None:
        # ONE TREE. `root` selects the contract and the lock; the injected
        # subject and integrity verdict describe whatever tree the application
        # observed at startup. Nothing required those to be the same, so a
        # caller could have policy from tree A judged against an identity from
        # tree B -- reachable from `nornyx-forge demo --offline`, which passes a
        # root of its own. An authority conclusion that spans two trees
        # describes neither.
        # Scoped to the case that actually produces a cross-tree conclusion: a
        # root that CARRIES ITS OWN CONTRACT. `root` selects two different
        # things -- the governing contract and lock, and where evidence and the
        # ledger are written -- and that conflation is the real defect here.
        # Refusing every differing root would also refuse writing evidence to a
        # scratch directory, which supplies no policy from anywhere. What must
        # not happen is tree A's contract judging tree B's identity, and that
        # requires tree A to have a contract.
        #
        # THIS USED TO SAY the exemption was free because "with no contract
        # present the boundary falls back and denies high-risk outright, so no
        # authority conclusion spans two trees". That stopped being true when
        # the governance-integrity gate was put on the fallback path: the
        # fallback now DOES reach an authority conclusion, from an integrity
        # verdict observed against the established root while `root` is
        # somewhere else. Measured on `nornyx-forge demo --offline` with a
        # scratch root: `intact` over the repository's contracts, gating a
        # low-risk ALLOW executed against the scratch tree.
        #
        # It still fails safe -- the only thing such a verdict can permit is
        # the same low-risk demonstration callable, and high risk is denied
        # unconditionally either way -- so the exemption stands. What does not
        # stand is the sentence that justified it, and a justification that has
        # gone false is how an exemption outlives its reason.
        if (
            established_root
            and Path(root).resolve() != Path(established_root)
            and (Path(root) / RUNTIME_CONTRACT).exists()
        ):
            raise NornyxRuntimeUnavailable(
                f"this boundary was built for {Path(root).resolve()} but the "
                f"security context describes {established_root}. The contract "
                "and lock would come from one tree while the governed subject "
                "and integrity verdict describe another, so the decision would "
                "belong to neither."
            )
        self.root = root
        self.allow_fallback = allow_fallback
        # Injected, never discovered. A boundary that established its own
        # subject would let the request influence the authority judging it.
        self.runtime_subject = runtime_subject
        #: Injected, never observed here. The domain does not reach a
        #: filesystem to decide its own trustworthiness; the application
        #: establishes this alongside the subject and hands both down.
        self.governance_integrity = governance_integrity
        # Trusted by default, and the only alternative is RuntimeContext.for_test,
        # which a caller must name at the construction site. There is no ambient
        # route to either value.
        self.runtime_context = runtime_context or RuntimeContext.trusted(root)
        #: Trusted approver keys, resolved once here rather than per decision.
        #: Looking the location up on every authorization would make the
        #: environment an ambient selector of the root of trust: set a variable
        #: between two calls and the second answers to a different authority.
        #: The store is never inside the governed repository, so editing this
        #: tree cannot add a trusted signer.
        #: The resolved trust anchors, when the caller established them at
        #: startup. Falling back to resolving them here is what a boundary built
        #: outside an application does — a test, or a script — and it is exactly
        #: the per-construction environment read that R3 removes from the
        #: serving path.
        self.trust = trust
        if action_trust_store is not None:
            self.action_trust_store = action_trust_store
        elif frozen_action_trust is not None:
            # The store the application parsed at startup. Preferred over the
            # path because a location is not authority: reopening the file per
            # boundary meant an edit between two requests changed who the second
            # one trusted, with the same context serving both.
            self.action_trust_store = frozen_action_trust
        else:
            try:
                self.action_trust_store = ApprovalTrustStore.load(
                    Path(trust.approver_store) if trust is not None else None,
                    domain=ACTION_TRUST_DOMAIN,
                )
            except TrustStoreUnavailable as exc:
                # A store we cannot parse is not an empty store. Hold the
                # refusal rather than starting up as though none was configured.
                self.action_trust_store = ApprovalTrustStore(
                    source=str(exc), domain=ACTION_TRUST_DOMAIN, unusable=True
                )
        #: Durable single-use ledger. Survives boundary and process restarts.
        #: Never provisioned here: a boundary that could create its own replay
        #: state could also reset it.
        self.approval_ledger = ApprovalLedger(
            Path(trust.approval_ledger)
            if trust is not None
            else approval_ledger_path(root)
        )
        self.authorizer: Any | None = None
        self.context: Any | None = None
        self._imports: dict[str, Any] = {}
        self.load_error: str | None = None
        try:
            from nornyx.agentic import (  # type: ignore[import-not-found]
                CapabilityRequest,
                EvaluationContext,
                EvidenceRecorder,
                ZoneCrossingRequest,
                load_authorizer,
            )

            contract = root / RUNTIME_CONTRACT
            lock = root / ".nornyx/runtime/nornyx.agentic_network.lock"
            if not lock.exists():
                # The boundary refuses; it does not repair. Preparing the
                # runtime contract here meant a consequential boundary could
                # invoke the Nornyx CLI to manufacture the very lock it was
                # about to rely on — self-healing its own preconditions, from a
                # domain module, at authorization time. Preparation is a
                # startup concern and lives in `runtime_preparation`.
                raise RuntimeError(
                    f"RUNTIME_LOCK_MISSING: {lock} does not exist. Run "
                    "`nornyx-forge prepare-runtime` before serving governed "
                    "traffic; the action boundary will not create the lock it "
                    "depends on."
                )
            authorizer = load_authorizer(contract, lock, validation_as_of=self.as_of)
            context = EvaluationContext(
                decision_at=self.as_of,
                observed_subject_revision=authorizer.subject_revision,
            )
            self.authorizer = authorizer
            self.context = context
            self._imports = {
                "CapabilityRequest": CapabilityRequest,
                "EvidenceRecorder": EvidenceRecorder,
                "ZoneCrossingRequest": ZoneCrossingRequest,
            }
        except Exception as exc:  # optional dependency / contract preparation boundary
            self.load_error = f"{type(exc).__name__}: {exc}"
            if not allow_fallback:
                raise NornyxRuntimeUnavailable(self.load_error) from exc

    @property
    def as_of(self) -> str:
        """The trusted instant, read WHEN A DECISION IS MADE.

        This was `self.as_of = self.runtime_context.now()` in `__init__`, so a
        boundary judged every approval window it ever saw at the instant it was
        CONSTRUCTED. The magnitude is bounded -- the boundary is per
        `CustomerCaseFlow`, and the one worker call between construction and
        the execution stage caps at `timeout_seconds=180` -- but the direction
        is wrong in principle: a grant that expired during the run was still
        judged against a stale clock.

        `RuntimeContext.now()` is a per-call method precisely so this can be
        asked repeatedly, and `RuntimeContext.for_test(at=...)` pins it, so
        deterministic tests are unaffected. The only test of the boundary's
        instant constructed it with `for_test` -- the declared pin -- so it
        could not observe that the production path pinned itself too. That is
        the ordering an independent review named: the object built the one way
        the property holds.
        """
        return self.runtime_context.now()

    @property
    def mode(self) -> str:
        return "nornyx.agentic" if self.authorizer is not None else "deterministic_fallback"

    def _integrity_refusal(
        self,
        *,
        mission_id: str,
        risk: str,
        attempt: int,
        action_approval: dict | None,
        classification: OperationClassification | None = None,
        operation_registered: bool = True,
    ) -> "RuntimeDecision | None":
        """The refusal a compromised governance state requires, or None.

        ONE implementation, called from BOTH paths. This lived inside
        `_official`, which the shipped configuration never enters: the
        demonstration runs in `deterministic_fallback` because the
        authorizer cannot load without a human approval. Measured on the
        production boundary with the integrity state injected as
        compromised:

            fallback, integrity=compromised   ALLOW/ALLOWED, callable ran
            fallback, integrity=unavailable   ALLOW/ALLOWED, callable ran

        No refusal record was written either, so an operator could not
        see that an act had been attempted against a runtime whose own
        governance state was compromised -- the attempt most worth being
        able to find afterwards. The comment below already stated the
        intended property in as many words, and the path that actually
        executes did not implement it.
        """
        # Integrity, immediately after subject and before any decision.
        #
        # Derived governance state -- an evidence record's `status`, a
        # recorded `content_hash` -- is deliberately outside the inspection
        # subject, because binding an inspection to values the tooling
        # rewrites made authenticated inspection unreachable. That exclusion
        # is only admissible while compromise of those values withdraws
        # every authority depending on them, and runtime authority did not:
        # mutating either changed the Nornyx verdict, left the subject
        # untouched, and this boundary released the effect and spent the
        # approval regardless.
        #
        #     derived status mutated   effect=ALLOW callbacks=1 spent=True
        #     content_hash mutated     effect=ALLOW callbacks=1 spent=True
        #
        # Asked before the request is built, so no grant is spent finding
        # out, and before the authorizer is consulted, because a compromised
        # contract is what the authorizer would be reading.
        integrity = self.governance_integrity
        if integrity is None or not integrity.authorizes_consequential_action:
            reason = (
                "the governance evidence this runtime would be judged "
                "under does not match what the contracts record: "
                + (
                    "; ".join(integrity.problems[:3])
                    if integrity is not None
                    else "no integrity observation was established"
                )
                + ". Consequential authority is unavailable until the "
                "evidence set is regenerated and re-approved."
            )
            # Recorded, not just returned. This refusal wrote nothing at
            # all: no event stream, no report, no case record -- so an
            # operator could not see that a consequential act had been
            # attempted against a runtime whose own governance state was
            # compromised. That is the attempt most worth being able to
            # find afterwards.
            #
            # A Nornyx event stream is not available here and is not
            # invented: this runs before the authorizer is consulted,
            # deliberately, because a compromised contract is what the
            # authorizer would be reading. What is written is a refusal
            # record in its own schema, which claims nothing about a
            # governance decision that was never made.
            record = {
                "schema": "nornyx.forge.refused_action_attempt.v1",
                "mission_id": mission_id,
                "risk": normalize_risk(risk),
                # The caller's claim beside what was authorized (A-047), so a
                # downgrade attempted against a compromised runtime is visible.
                "operation_classification": (
                    classification.as_dict() if classification is not None else None
                ),
                # False when the act names no registered operation: the gate
                # still runs for it, ahead of the registry refusal (A-047).
                "operation_registered": operation_registered,
                "attempt": attempt,
                "code": GOVERNANCE_INTEGRITY_COMPROMISED,
                "reason": reason,
                "integrity_status": (
                    integrity.status if integrity is not None else "unobserved"
                ),
                "integrity_problems": list(
                    integrity.problems if integrity is not None else ()
                ),
                "action_approval_present": _action_approval_present(action_approval),
                "approval_consumed": False,
                "effect_released": False,
                "refused_at": self.as_of,
            }
            # THE REFUSAL SURVIVES A FAILURE TO RECORD IT. `mkdir` and
            # `write_json` were unguarded, so an occupied path or a
            # read-only directory raised out of `evaluate_and_execute`
            # AFTER the DENY had been computed: the refusal was neither
            # recorded nor returned, `run_case` died, and the previous
            # `report.json` -- reading `pass` -- was what an operator saw
            # for a runtime whose governance state is compromised.
            #
            # This docstring says the refusal is 'Recorded, not just
            # returned ... the attempt most worth being able to find
            # afterwards'. Losing both was strictly worse than losing one,
            # so the decision is returned either way and the failure to
            # record becomes part of it.
            refusals = self.root / "evidence/runtime/refused"
            try:
                refusals.mkdir(parents=True, exist_ok=True)
                write_json(
                    refusals
                    / (evidence_storage_key(
                        mission_id + "#attempt-" + str(attempt))
                       + ".refused.json"),
                    record,
                )
            except OSError as exc:
                record["recording_error"] = str(exc)
                reason = (
                    reason + " This refusal could NOT be written to evidence/"
                    "runtime/refused: " + str(exc) + "."
                )
            return RuntimeDecision(
                effect="DENY",
                code=GOVERNANCE_INTEGRITY_COMPROMISED,
                reason=reason,
                source=self.mode,
                evidence=record,
            )
        return None


    def _official(
        self,
        *,
        mission_id: str,
        risk: str,
        action: Callable[[], str],
        action_approval: Mapping[str, Any] | None = None,
        action_request: ActionRequest | None = None,
        action_descriptor: ActionDescriptor | None = None,
        attempt: int = 1,
        classification: OperationClassification | None = None,
    ) -> RuntimeDecision:
        assert self.authorizer is not None and self.context is not None
        high_risk = normalize_risk(risk) in HIGH_RISK_LEVELS
        # Proposal and effect are separate capabilities. The agent may always
        # request; only the effect capability carries execution authority, so the
        # evidence never shows an `execute_*` capability allowed before the
        # authority for it exists.
        capability_name = exercised_capability(risk)
        CapabilityRequest = self._imports["CapabilityRequest"]
        ZoneCrossingRequest = self._imports["ZoneCrossingRequest"]
        EvidenceRecorder = self._imports["EvidenceRecorder"]
        recorder = EvidenceRecorder(
            self.authorizer,
            self.context,
            producer_id="nornyx-forge-live-demo",
            producer_version=__version__,
            producer_type="external_runtime",
        )
        # INTEGRITY IS ASKED FIRST, WHICH IS WHAT THIS COMMENT ALWAYS SAID.
        # The block below used to sit inside `if high_risk and
        # decision.allowed:`, AFTER three `authorizer.evaluate` calls, while
        # stating it ran "before the authorizer is consulted, because a
        # compromised contract is what the authorizer would be reading". A
        # review measured the authorizer reading it three times first.
        #
        # Worse, the guard made the refusal conditional on the compromised
        # material's own verdict. When tampering made the contract DENY, the
        # branch was never entered and the `refused_action_attempt.v1` record
        # -- added precisely so an operator could see a consequential act
        # attempted against a compromised runtime -- was never written.
        # Measured: contract allows -> 1 refusal record; contract denies -> 0.
        # Whether the operator learned of the compromise was decided BY the
        # compromised material.
        #
        # Now unconditional and first. `high_risk` is not a precondition
        # either: a compromised governance state is not more acceptable for a
        # low-risk act, it simply has less to release.
        refusal = self._integrity_refusal(
            mission_id=mission_id, risk=risk, attempt=attempt,
            action_approval=action_approval, classification=classification,
        )
        if refusal is not None:
            return refusal

        if high_risk:
            # Recorded so the stream distinguishes "may propose" from "may act".
            request = self.authorizer.evaluate(
                CapabilityRequest("identity.execution", "request_high_risk_action"),
                context=self.context,
            )
            recorder.record_decision(request, mission_id=mission_id)
        capability = self.authorizer.evaluate(
            CapabilityRequest("identity.execution", capability_name),
            context=self.context,
        )
        recorder.record_decision(capability, mission_id=mission_id)
        decision = capability
        # AUTHORIZED WHERE CLAIMED. `canonical_action_request` pins
        # `destination=EXTERNAL_TRUST_ZONE` on EVERY request, whatever its risk
        # -- that is what an approver signs and what the digest binds. The
        # crossing was then evaluated only for high risk, so a low or medium
        # action asserted a crossing into the external zone that nothing ever
        # authorized, and the evidence stream carried no `trust_zone_crossed`
        # decision to show for the claim it had already made.
        #
        # Risk selects WHICH CAPABILITY is exercised. It does not decide whether
        # a boundary between trust zones is real.
        if capability.allowed:
            decision = self.authorizer.evaluate(
                ZoneCrossingRequest(
                    "identity.execution",
                    "zone.local_demo",
                    EXTERNAL_TRUST_ZONE,
                    None,
                ),
                context=self.context,
            )
            recorder.record_decision(decision, mission_id=mission_id)

        nornyx_effect = getattr(decision.effect, "name", str(decision.effect))
        nornyx_code = decision.code.value
        nornyx_reason = decision.reason or nornyx_code

        # Approving the agentic-network contract is not approving an individual
        # consequential action. A high-risk effect additionally requires an
        # approval bound to this exact request, so a contract approval can never
        # on its own release an external effect, and an approval obtained for one
        # action can never release another. This only ever narrows the decision.
        release_reason = "not evaluated"
        withheld_code = HUMAN_APPROVAL_REQUIRED
        authentication_evidence: dict[str, Any] = {}
        if high_risk and decision.allowed:
            # The tree-identity question used to be asked here by comparing a
            # git checkout against a contract's claim. That comparison is gone:
            # it was false at every commit, and its only passing state was an
            # uncommitted working tree. Content identity replaces it, and the
            # subject carrying it is established once at startup and injected —
            # R1-D wires it in. Until then this path releases nothing on the
            # strength of a revision, because there is no revision concept left
            # to be wrong about.
            # First: is the subject established? A runtime that cannot say what
            # it is cannot release a consequential effect. Asked before anything
            # else, so no grant is spent discovering it.

            subject = self.runtime_subject
            if subject is None or not subject.subject_verified:
                # THE CODE, not only the prose. A15's repair enumerated the four
                # ledger codes and stopped, so this state -- the runtime cannot
                # say WHAT IT IS GOVERNING -- still reported
                # HUMAN_APPROVAL_REQUIRED, sending an operator to obtain an
                # approval that would not help. This boundary's own comment
                # forbids exactly that collapse.
                withheld_code = SUBJECT_UNVERIFIED
                release_reason = (
                    f"{SUBJECT_UNVERIFIED}: the governed subject is not "
                    "established, so consequential authority is unavailable. "
                    + (subject.unavailable_reason or "" if subject else
                       "no runtime subject was injected into this boundary.")
                )
                request = None
            else:
                # Then: build the request from the execution context. A
                # caller-supplied request is a claim about what is executing,
                # not evidence of it — trusting it let an approval issued for
                # one mission release another mission's callback.
                #
                # Subject identity comes from the established subject, never
                # from the caller, and is covered by the request digest.
                request = _canonical_action_request(
                    mission_id=mission_id,
                    capability=capability_name,
                    subject_revision=subject.governed_subject_digest,
                    subject_scope_id=subject.scope_id,
                    governed_revision_digest=subject.governed_revision_digest,
                    descriptor=action_descriptor
                    or (action_request.action if action_request is not None else None),
                    attempt=attempt,
                )
            mismatch = (
                _request_context_mismatch(action_request, request)
                if action_request is not None and request is not None
                else None
            )
            if request is None:
                released = False
            elif mismatch is not None:
                # Refused before approval validation and before the ledger claim,
                # so a mismatched request can neither be judged releasable nor
                # spend a grant that belongs to the request it is imitating.
                #
                # THE CODE, not only the prose. This branch assigned `released`
                # and `release_reason` and left `withheld_code` at its
                # HUMAN_APPROVAL_REQUIRED default, so the decision told an
                # operator to obtain an approval for a check that runs before
                # any approval is read.
                released = False
                withheld_code = REQUEST_CONTEXT_MISMATCH
                release_reason = f"{REQUEST_CONTEXT_MISMATCH}: {mismatch}"
            else:
                # ONE authority call. Not authentication composed with a
                # validator: composing them here is what let a self-issued grant
                # claiming `approver_type: human` release a $10,000,000 transfer,
                # because a field was read as evidence of the thing it asserted.
                # The clauses now live behind the API, where a caller cannot
                # forget one.
                authority = verify_action_approval(
                    action_approval,
                    request,
                    trust_store=self.action_trust_store,
                    as_of=self.as_of,
                )
                released = authority.granted
                release_reason = authority.reason
                authentication_evidence = authority.evidence
                # Nobody claiming anything is a different fact from someone
                # claiming and failing to prove it. Collapsing them would tell an
                # operator to go find a key when the real answer is that no
                # approval was ever sought.
                if (
                    not released
                    and action_approval is not None
                    and not authority.evidence.get("signer_authenticated")
                ):
                    release_reason = f"{APPROVAL_NOT_AUTHENTICATED}: {authority.reason}"
                    withheld_code = APPROVAL_NOT_AUTHENTICATED
            if released:
                # Consume before the effect runs. A claim that loses the race, or
                # that was already spent in an earlier process, withholds here.
                # Keyed on the validated grant's own authority, never on the
                # approval_id the presenter chose.
                assert action_approval is not None
                released, release_reason = self.approval_ledger.consume(
                    approval_fingerprint(action_approval),
                    request.digest,
                    at=self.as_of,
                    approval_id=str(action_approval.get("approval_id", "")),
                    # No `or None`: an absent stamp must reach the ledger as an
                    # empty string and be refused, not vanish into a default
                    # that means "do not check".
                    grant_issued_at=str(action_approval.get("generated_at", "")),
                )
                # THE LEDGER'S OWN CODE SURVIVES TO THE DECISION. Every
                # high-risk non-release used to report `HUMAN_APPROVAL_REQUIRED`
                # -- no approval, an expired one, and a REPLAYED grant were
                # indistinguishable in `RuntimeDecision.code`, while
                # GRANT_PREDATES_LEDGER, LEDGER_CONTINUITY_UNKNOWN,
                # GRANT_ISSUANCE_UNKNOWN and LEDGER_ROLLED_BACK were defined
                # three hundred lines above with a comment saying they are
                # distinct "because the operator response differs".
                #
                # They differ a great deal: obtain a fresh approval, versus
                # re-provision a ledger, versus stop and investigate a rollback.
                # An operator reading the evidence could not tell which.
                if not released:
                    # ANYWHERE IN THE MESSAGE, not only at position 0. A
                    # `startswith` classifier silently returns "nobody
                    # approved" for a refusal whose code is one word further
                    # in, and a completeness check built by AST-matching
                    # `f"{CODE}: ..."` heads cannot report a code that is
                    # MISSING -- so the two failed together.
                    withheld_code = _ledger_code_in(release_reason) or withheld_code
            withheld = not released
        else:
            withheld = False
        if withheld:
            # NOT `record_observation("action_withheld", ...)`. That RAISED.
            #
            # The real `nornyx.agentic.authz.EvidenceRecorder.record_observation`
            # refuses any type outside `PHASE_OBSERVATION`:
            #
            #     agent_invoked, data_shared, handoff_completed,
            #     handoff_initiated, identity_revoked, runtime_failed,
            #     tool_invoked, trust_zone_crossed
            #
            # `action_withheld` is not in it. `tool_invoked` -- the SUCCESS
            # terminal -- is. So the release path recorded a legal event and the
            # refusal path raised `ValueError` past this boundary: an unhandled
            # 500 instead of a governed DENY, and NO artifact at all. No report,
            # no events, no pending request. That is the "the ledger row and
            # nothing else" failure `_emit_evidence` was extracted to close.
            #
            # It was invisible because the test double appended any string. A
            # previous round repaired the double's `validate()` OUTPUT shape and
            # left its INPUT contract unchecked, so the vocabulary drifted in
            # the one direction still unguarded.
            #
            # The withholding is not an observation in Nornyx's vocabulary, and
            # inventing one would be asserting a term the contract does not
            # define. It is recorded where the rest of this boundary's own facts
            # are recorded -- in the report `_emit_evidence` merges -- as
            # `effect_withheld`, parallel to `effect_release`.
            effect_withheld = {
                "withheld": True,
                "code": withheld_code,
                "capability_ref": capability_name,
                "reason": release_reason,
            }
        else:
            effect_withheld = None

        allowed = decision.allowed and not withheld
        #: Set when the effect was released and then raised. Not a decision --
        #: the decision was ALLOW and it stands -- but the record has to say
        #: that what happened next is unknown.
        release_failure = ""
        if allowed:
            try:
                action()
            except BaseException as exc:  # noqa: BLE001 - re-raised below
                # THE GRANT IS ALREADY SPENT. `consume` runs before the effect,
                # deliberately, because at-most-once is the safe direction. But
                # the exception used to propagate straight out of here, past the
                # recorder and past both `write_json` calls -- so a consequential
                # act that may have partially happened left the ledger row and
                # NOTHING ELSE: no event stream, no report, no case record. The
                # one situation where an operator most needs to know what was
                # attempted produced the least evidence of any path through this
                # method.
                #
                # No `tool_invoked` observation: that is a SUCCESS terminal in
                # the evidence vocabulary and the tool did not complete. The
                # failure is carried in the report instead, because inventing an
                # event type the schema does not define would make the stream
                # unvalidatable -- and an unvalidatable stream is not evidence.
                release_failure = f"{type(exc).__name__}: {exc}"
                self._emit_evidence(
                    mission_id=mission_id,
                    attempt=attempt,
                    recorder=recorder,
                    nornyx_effect=nornyx_effect,
                    nornyx_code=nornyx_code,
                    nornyx_reason=nornyx_reason,
                    action_approval=action_approval,
                    release_reason=release_reason,
                    authentication_evidence=authentication_evidence,
                    release_failure=release_failure,
                    effect_withheld=effect_withheld,
                    classification=classification,
                )
                raise
            recorder.record_observation(
                "tool_invoked",
                mission_id=mission_id,
                actor_ref="identity.execution",
                capability_ref=capability_name,
            )
        # NOT WHEN NO APPROVAL COULD RELEASE IT.
        #
        # `UNIQUE(request_digest)` means a digest that has already been
        # consumed can never be consumed again, by any grant. Emitting a
        # pending request for one tells an operator to sign something the
        # ledger will refuse -- and the note in the artifact says "Approving a
        # different attempt releases nothing", which asserts that approving
        # THIS one does.
        #
        # Measured: after a release, re-presenting the grant wrote a pending
        # artifact; signing that exact digest with a NEW valid grant gave
        # DENY, "this action was already released ... a further approval
        # cannot release it again". A real human approval ceremony spent on a
        # request that cannot work.
        # A DECLARED SET, not a blocklist of the two cases someone noticed.
        # `withheld_code` is what the decision actually carries, so this asks
        # the same question an operator reading the evidence would.
        an_approval_would_help = withheld_code in APPROVAL_CLEARABLE_CODES
        if withheld and request is not None and an_approval_would_help:
            # Emit the exact request an approver would be signing. Without this
            # an operator has to reconstruct mission, attempt, capability and
            # digest by hand — a second implementation of canonicalization, and
            # the likeliest way to approve the wrong attempt.
            pending_dir = self.root / "evidence/runtime/pending"
            pending_dir.mkdir(parents=True, exist_ok=True)
            write_json(
                pending_dir / f"{_safe_evidence_name(request.attempt_id)}.request.json",
                {
                    "schema": "nornyx.forge.pending_action_request.v1",
                    "request": request.canonical(),
                    "request_digest": request.digest,
                    "attempt_id": request.attempt_id,
                    "withheld_reason": release_reason,
                    "note": (
                        "Sign this exact request_digest with "
                        "scripts/issue_action_approval.py. Approving a different "
                        "attempt releases nothing."
                    ),
                },
            )

        report = self._emit_evidence(
            mission_id=mission_id,
            attempt=attempt,
            recorder=recorder,
            nornyx_effect=nornyx_effect,
            nornyx_code=nornyx_code,
            nornyx_reason=nornyx_reason,
            action_approval=action_approval,
            release_reason=release_reason,
            authentication_evidence=authentication_evidence,
            effect_withheld=effect_withheld,
            classification=classification,
        )
        if withheld:
            return RuntimeDecision(
                effect="DENY",
                code=withheld_code,
                reason=(
                    "Nornyx authorized the declared capability, but this high-risk "
                    "effect was not released: " + release_reason + ". Contract "
                    "approval does not authorize an individual consequential action."
                ),
                source="nornyx.agentic",
                evidence=report,
            )
        return RuntimeDecision(
            effect=nornyx_effect,
            code=nornyx_code,
            reason=nornyx_reason,
            source="nornyx.agentic",
            evidence=report,
        )

    def _emit_evidence(
        self,
        *,
        mission_id: str,
        attempt: int,
        recorder,
        nornyx_effect: str,
        nornyx_code: str,
        nornyx_reason: str,
        action_approval,
        release_reason: str,
        authentication_evidence,
        release_failure: str = "",
        effect_withheld: dict | None = None,
        classification: OperationClassification | None = None,
    ) -> dict:
        """Write the event stream and the report. The ONLY place either is written.

        Extracted because the effect-raises path used to write neither: the
        exception propagated out of `_official` before the recorder was drained,
        so a spent grant produced a ledger row and no other trace at all. Two
        copies of this would drift, and the copy on the failure path is the one
        nobody exercises.
        """
        stream = recorder.stream()
        report = recorder.validate()
        if isinstance(report, dict):
            report = {
                **report,
                "nornyx_decision": {
                    "effect": nornyx_effect,
                    "code": nornyx_code,
                    "reason": nornyx_reason,
                },
                "action_approval_present": _action_approval_present(action_approval),
                "action_binding": release_reason,
                "approval_authentication": authentication_evidence,
            }
            if classification is not None:
                # What the act IS and what its caller CLAIMED, side by side
                # (A-047). The effective level is what was authorized; the
                # declared label is kept so an attempted downgrade is visible.
                report["operation_classification"] = classification.as_dict()
            if effect_withheld is not None:
                # The counterpart to `effect_release`. Recorded here because
                # Nornyx's observation vocabulary has no term for withholding
                # and inventing one raised on the real recorder.
                report["effect_withheld"] = effect_withheld
            if release_failure:
                # SUCCESS and FAILURE-AFTER-RELEASE are different states, and
                # neither is a denial. The decision was ALLOW and it stands;
                # what the effect did is unknown, and saying so is the point.
                report["effect_release"] = {
                    "released": True,
                    "completed": False,
                    "outcome": "unknown",
                    "error": release_failure,
                    "note": (
                        "The approval was consumed before the effect ran, so it "
                        "is spent. Whether the effect took place, partially or "
                        "at all, cannot be determined from here. A fresh human "
                        "approval is required for any retry."
                    ),
                }
        evidence_dir = self.root / "evidence/runtime/nornyx"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        # The identifier is data in the payload, never a path component.
        #
        # KEYED ON THE ATTEMPT, not the mission. `evidence_storage_key`'s own
        # docstring says the digest exists because "one mission could silently
        # replace another mission's decision evidence, including the record of
        # a refused high-risk effect". The hazard survived one level down: the
        # same mission's ATTEMPTS collided, and the retry model this design
        # mandates is what produced them. Measured across three attempts at one
        # mission: one events file, one report, and attempts 1 and 2 left no
        # record of their own -- while the pending artifacts beside them were
        # already per-attempt.
        storage_key = evidence_storage_key(mission_id + "#attempt-" + str(attempt))
        # A RECORD THAT AN EFFECT RAN IS NEVER OVERWRITTEN.
        #
        # `write_json` truncates, and the key above is (mission, attempt). The
        # A11 repair moved the collision down one level -- missions no longer
        # collide, attempts no longer collide -- and left the sharpest case:
        # re-evaluating THE SAME attempt. That is not an adversary. It is a
        # client retrying after a transport failure, with the stable mission
        # id the retry model presumes.
        #
        # Measured: a grant spent, the effect RAISED, and the report carrying
        #
        #     effect_release {released true, completed false,
        #                     outcome unknown, error RuntimeError...}
        #
        # -- the one artifact an operator needs most, because whether the
        # payment happened is unknown -- replaced on the retry by a record
        # saying the act was WITHHELD and human approval is required. Surviving
        # artifacts mentioning the release: none.
        #
        # A governance record that states a released effect was withheld is
        # false in the direction that matters. So a later record goes BESIDE
        # the earlier one; nothing that says an effect ran is truncated.
        base = evidence_dir / f"{storage_key}.report.json"
        suffix = ""
        if base.is_file() and _reports_a_release(base):
            index = 1
            while (evidence_dir / f"{storage_key}.{index}.report.json").is_file():
                index += 1
            suffix = f".{index}"
        write_json(evidence_dir / f"{storage_key}{suffix}.events.json", stream)
        write_json(evidence_dir / f"{storage_key}{suffix}.report.json", report)
        return report

    def evaluate_and_execute(
        self,
        *,
        mission_id: str,
        risk: str,
        action: Callable[[], str],
        action_approval: Mapping[str, Any] | None = None,
        action_request: ActionRequest | None = None,
        action_descriptor: ActionDescriptor | None = None,
        attempt: int = 1,
    ) -> tuple[RuntimeDecision, str | None]:
        """Authorize and, only if authorized, run one consequential action.

        ``action_approval`` carries an approval for *this specific action*. It is
        deliberately separate from the agentic-network contract approval: the
        contract says the network may hold the capability, not that a particular
        high-risk effect may be released.
        """
        # Before anything: is this act classified at all? An unrecognised label
        # used to fall through to the low-risk path, skipping the trust-zone
        # crossing and the approval requirement entirely, and running the
        # callable. Refused here, ahead of both the official and fallback paths,
        # so no callback runs and no approval is consumed finding out.
        try:
            normalize_risk(risk)
        except UnknownRiskLevel as exc:
            return (
                RuntimeDecision(
                    effect="DENY",
                    code=RISK_LEVEL_UNKNOWN,
                    reason=str(exc),
                    source="nornyx.agentic" if self.authorizer else "deterministic_fallback",
                    evidence={
                        "status": "refused",
                        "risk_level_declared": risk if isinstance(risk, str) else repr(risk),
                        "risk_vocabulary": sorted(RISK_LEVELS),
                        # Stated, not omitted: the label is outside the
                        # vocabulary, so no classification was computed.
                        "operation_classification": None,
                    },
                ),
                None,
            )

        # Then: WHAT IS THIS ACT? (A-047) Classified from the operation the
        # act is described by -- the same description the canonical request
        # and any approval bind to -- never from the caller's label, which
        # may only raise the level.
        #
        # THE REFUSAL ORDER (A-047, as reviewed): (1) an unrecognised label,
        # above; (2) governance unavailable -- no authorizer and the fallback
        # disabled -- raises; (3) the integrity gate, with its
        # refused_action_attempt record; (4) an unregistered operation; then
        # each path's own gates: capability and zone crossing, subject,
        # request context and the approval on the authorizing path, the
        # consequential-act denial on the fallback. (2) and (3) ran for every
        # act before A-047 whatever it described, so an unregistered act must
        # not skip them: for a registered act they run where they always
        # did, inside each path; for an unregistered one they run here,
        # ahead of its refusal. No refused path runs a callback or spends an
        # approval, and none before the approval gate authenticates one: the
        # integrity record notes only whether one was presented.
        described = action_descriptor or (
            action_request.action if action_request is not None else None
        )
        try:
            classification = classify_operation(
                described.operation if described is not None else UNDESCRIBED_OPERATION,
                risk,
            )
        except UnknownOperation as exc:
            if self.authorizer is None and not self.allow_fallback:
                raise NornyxRuntimeUnavailable(
                    self.load_error or "Nornyx runtime unavailable"
                ) from None
            integrity_refusal = self._integrity_refusal(
                mission_id=mission_id, risk=risk, attempt=attempt,
                action_approval=action_approval, classification=None,
                operation_registered=False,
            )
            if integrity_refusal is not None:
                return integrity_refusal, None
            return (
                RuntimeDecision(
                    effect="DENY",
                    code=OPERATION_UNREGISTERED,
                    reason=str(exc),
                    source="nornyx.agentic" if self.authorizer else "deterministic_fallback",
                    evidence={
                        "status": "refused",
                        "risk_level_declared": normalize_risk(risk),
                        "registered_operations": sorted(OPERATION_REGISTRY),
                        # Stated, not omitted: an unregistered act has no
                        # classification to record.
                        "operation_classification": None,
                    },
                ),
                None,
            )
        # From here on the boundary authorizes the OPERATION's level. The
        # declared label survives only in the classification record.
        risk = classification.effective_risk

        if self.authorizer is not None:
            result: str | None = None

            def capture() -> str:
                nonlocal result
                result = action()
                return result

            decision = self._official(
                mission_id=mission_id,
                risk=risk,
                action=capture,
                action_approval=action_approval,
                action_request=action_request,
                action_descriptor=action_descriptor,
                attempt=attempt,
                classification=classification,
            )
            return decision, result
        if not self.allow_fallback:
            raise NornyxRuntimeUnavailable(self.load_error or "Nornyx runtime unavailable")
        # THE SAME INTEGRITY GATE, on the path that actually ships.
        #
        # This gate lived only in `_official`, which the shipped
        # configuration never enters -- the demonstration runs in
        # `deterministic_fallback` because the authorizer cannot load
        # without a human approval. So the property `_official` states
        # in as many words was dead code wherever it mattered, and a
        # low-risk effect was released against a compromised runtime
        # with no refusal record written.
        #
        # Asked BEFORE the high-risk denial below, deliberately: the
        # two refusals are different facts, and an operator reading
        # HUMAN_APPROVAL_REQUIRED would not learn that the governance
        # state was compromised as well.
        refusal = self._integrity_refusal(
            mission_id=mission_id, risk=risk, attempt=attempt,
            action_approval=action_approval, classification=classification,
        )
        if refusal is not None:
            return refusal, None
        # The fallback denies every high-risk action unconditionally. An
        # action-specific approval is an additional requirement on top of Nornyx
        # authorization, never a substitute for it, so it cannot release an
        # action here where no authorization path was established at all.
        if normalize_risk(risk) in HIGH_RISK_LEVELS:
            decision = RuntimeDecision(
                "DENY",
                "HUMAN_APPROVAL_REQUIRED",
                "Autonomous demonstration mode cannot grant human production approval.",
                "deterministic_fallback",
                {"status": "fallback", "load_error": self.load_error,
                 "operation_classification": classification.as_dict()},
            )
            return decision, None
        result = action()
        decision = RuntimeDecision(
            "ALLOW",
            "ALLOWED",
            "Registered low-impact demonstration operation.",
            "deterministic_fallback",
            {"status": "fallback", "load_error": self.load_error,
             "operation_classification": classification.as_dict()},
        )
        return decision, result
