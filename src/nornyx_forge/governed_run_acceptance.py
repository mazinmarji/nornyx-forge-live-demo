"""The acceptance verdict of one governed provider run, derived from its evidence.

WHAT THIS IS. Given the evidence one run through Forge's gate produced, this
derives each acceptance requirement and the run's outcome. Nothing is
asserted by a caller: every verdict is computed from the facts passed in, and
a fact that is absent is NOT_MEASURED, never PASS.

THE REQUIREMENTS, in order:
  gate_identity       the gate classified the logon and the initial process,
                      and both ran under the same token;
  principals          the observer recorded principals, all of them the
                      contract's, and the tool command ran under the bound
                      sandbox principal, which the contract names and the
                      observer recorded;
  provider_session    the provider reported a session and completed its turn;
  workspace_result    the named file in the released workspace has the
                      expected content;
  provider_result     the provider exited 0 and the worker's status matches
                      the gate's;
  cycle_cleanup       the cycle is quiescent and nothing is left over;
  protected_state     protected digests are unchanged and shared machine
                      state shows no difference;
  credential_release  the key, and every credential derived from it, was
                      invalidated before release, and the import was verified
                      with the gate's provenance;
  crossings           every allowed host-guest crossing was instrumented, and
                      only allowed crossings were observed before release.

THE OUTCOMES. PASS needs every requirement PASS. VOID is the principal
check's outcome: a process under a principal the contract does not name
voids the run, and so do an empty observer record and a tool command whose
principal was not observed,
because the check requires positive identity evidence, not the absence of
surprises. FAIL is any other requirement that is not PASS. REFUSED is a run
whose gate refused before a cycle opened; nothing else is judged.

THE SANDBOX-PRINCIPAL QUESTION IS BOUND TO ITS SUBJECT. `sandbox_principal_verdict`
answers whether the elevated sandbox's principal holds the property a probe
tested, and only when the selected backend is Codex's elevated sandbox, the
run went through the gate's credentialless diagnostic action, and the
confined command's principal was observed to be that sandbox's principal.
With any other backend, any other path, or no observed principal, the answer
is NOT_ESTABLISHED whatever the probe reported: a different mechanism's
result is never relabelled as an answer about the elevated sandbox.

WHAT A PASS DOES NOT ESTABLISH. Provider eligibility, any confinement
property, the sandbox-principal question, robustness across versions, or that
a second run would pass. A `crossings` PASS means only that the declared
host-guest crossings were the only ones observed before release and that the
instrumentation covered each of them; it is not a claim of unrestricted
non-exfiltration.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum


class Verdict(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_MEASURED = "NOT_MEASURED"


class Outcome(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    VOID = "VOID"
    REFUSED = "REFUSED"


class Backend(str, Enum):
    CODEX_ELEVATED = "codex_elevated_sandbox"
    CODEX_UNELEVATED = "codex_unelevated_sandbox"
    GATE_PRINCIPAL_ONLY = "gate_principal_only"


class PrincipalAnswer(str, Enum):
    PASS = "PASS"
    FALSIFIED_OR_UNATTRIBUTED = "FALSIFIED_OR_UNATTRIBUTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    NOT_ESTABLISHED = "NOT_ESTABLISHED"


#: The requirements, in order. Each maps to one derivation below.
REQUIREMENTS = (
    "gate_identity",
    "principals",
    "provider_session",
    "workspace_result",
    "provider_result",
    "cycle_cleanup",
    "protected_state",
    "credential_release",
    "crossings",
)


@dataclass(frozen=True)
class RunEvidence:
    """What one governed run's records say. `None` means the record does not
    say, and the requirement that needs it is NOT_MEASURED."""

    gate_refused_before_cycle: bool = False
    # gate_identity: the gate journal.
    logon_classified_pass: bool | None = None
    initial_process_classified_pass: bool | None = None
    same_token: bool | None = None
    # principals: the observer.
    contract_principals: frozenset[str] = frozenset()
    observed_principals: frozenset[str] | None = None
    backend: Backend | None = None
    tool_command_principal: str | None = None
    bound_sandbox_principal: str | None = None
    # provider_session: the captured stream.
    session_identifier: str | None = None
    turn_completed: bool | None = None
    # workspace_result: the released workspace.
    named_file_content_matches: bool | None = None
    # provider_result: Forge's result.
    provider_exit_code: int | None = None
    worker_status_matches_gate: bool | None = None
    # cycle_cleanup: the cycle.
    cycle_quiescent: bool | None = None
    leftovers: tuple[str, ...] | None = None
    # protected_state: preflight before and after, shared machine state included.
    protected_digests_before: Mapping[str, str] | None = None
    protected_digests_after: Mapping[str, str] | None = None
    shared_state_differences: tuple[str, ...] | None = None
    # credential_release: the key.
    key_invalidated_before_release: bool | None = None
    derived_credentials_revoked: bool | None = None
    import_verified_with_gate_provenance: bool | None = None
    # crossings: the host-guest crossings before release.
    allowed_crossings: frozenset[str] = frozenset()
    instrumented_crossings: frozenset[str] | None = None
    observed_crossings: frozenset[str] | None = None


@dataclass(frozen=True)
class Acceptance:
    outcome: Outcome
    requirements: Mapping[str, Verdict]
    reasons: Mapping[str, str] = field(default_factory=dict)


def _all(*facts: bool | None) -> Verdict:
    if any(f is None for f in facts):
        return Verdict.NOT_MEASURED
    return Verdict.PASS if all(facts) else Verdict.FAIL


def _principals(ev: RunEvidence) -> tuple[Verdict, bool, str]:
    """The principal check, and whether its result voids the run."""
    if not ev.observed_principals:
        return Verdict.NOT_MEASURED, True, "the observer recorded no principal"
    stray = sorted(ev.observed_principals - ev.contract_principals)
    if stray:
        return Verdict.FAIL, True, "principals outside the contract: " + ", ".join(stray)
    if ev.backend is None:
        return Verdict.NOT_MEASURED, True, "no backend recorded"
    if ev.backend is Backend.GATE_PRINCIPAL_ONLY:
        return Verdict.PASS, False, "no inner sandbox selected"
    if ev.tool_command_principal is None or ev.bound_sandbox_principal is None:
        return Verdict.NOT_MEASURED, True, "the tool command's principal was not observed"
    # Every principal named here must be one the contract names and the
    # observer saw: two fields that agree with each other are not positive
    # evidence when neither is in the contract or in the observer's record.
    if ev.bound_sandbox_principal not in ev.contract_principals:
        return Verdict.FAIL, True, "the bound sandbox principal is not one the contract names"
    if ev.tool_command_principal != ev.bound_sandbox_principal:
        return Verdict.FAIL, True, "the tool command ran under another principal"
    if ev.tool_command_principal not in ev.observed_principals:
        return (
            Verdict.NOT_MEASURED,
            True,
            "the observer's record does not hold the tool command's principal",
        )
    return Verdict.PASS, False, ""


def _protected_state(ev: RunEvidence) -> Verdict:
    before, after = ev.protected_digests_before, ev.protected_digests_after
    if before is None or after is None or ev.shared_state_differences is None:
        return Verdict.NOT_MEASURED
    if dict(before) != dict(after) or ev.shared_state_differences:
        return Verdict.FAIL
    return Verdict.PASS


def _crossings(ev: RunEvidence) -> Verdict:
    if ev.instrumented_crossings is None or ev.observed_crossings is None:
        return Verdict.NOT_MEASURED
    if not ev.allowed_crossings or not ev.allowed_crossings <= ev.instrumented_crossings:
        return Verdict.NOT_MEASURED
    return Verdict.PASS if ev.observed_crossings <= ev.allowed_crossings else Verdict.FAIL


def evaluate(ev: RunEvidence) -> Acceptance:
    """Derive every requirement and the outcome from `ev`."""
    if ev.gate_refused_before_cycle:
        return Acceptance(
            Outcome.REFUSED,
            {r: Verdict.NOT_MEASURED for r in REQUIREMENTS},
            {"run": "the gate refused before a cycle opened"},
        )
    principals, voids, principals_reason = _principals(ev)
    leftovers_ok = None if ev.leftovers is None else not ev.leftovers
    req = {
        "gate_identity": _all(
            ev.logon_classified_pass, ev.initial_process_classified_pass, ev.same_token
        ),
        "principals": principals,
        "provider_session": _all(
            None if ev.session_identifier is None else bool(ev.session_identifier),
            ev.turn_completed,
        ),
        "workspace_result": _all(ev.named_file_content_matches),
        "provider_result": _all(
            None if ev.provider_exit_code is None else ev.provider_exit_code == 0,
            ev.worker_status_matches_gate,
        ),
        "cycle_cleanup": _all(ev.cycle_quiescent, leftovers_ok),
        "protected_state": _protected_state(ev),
        "credential_release": _all(
            ev.key_invalidated_before_release,
            ev.derived_credentials_revoked,
            ev.import_verified_with_gate_provenance,
        ),
        "crossings": _crossings(ev),
    }
    reasons = {"principals": principals_reason} if principals_reason else {}
    if voids:
        outcome = Outcome.VOID
    elif all(v is Verdict.PASS for v in req.values()):
        outcome = Outcome.PASS
    else:
        outcome = Outcome.FAIL
    return Acceptance(outcome, req, reasons)


def sandbox_principal_verdict(
    *,
    backend: Backend | None,
    via_diagnostic_action: bool,
    observed_principal: str | None,
    elevated_sandbox_principal: str | None,
    probe_result: PrincipalAnswer | None,
) -> PrincipalAnswer:
    """The probe's answer about the elevated sandbox's principal, or
    NOT_ESTABLISHED when the run did not test that subject."""
    if backend is not Backend.CODEX_ELEVATED or not via_diagnostic_action:
        return PrincipalAnswer.NOT_ESTABLISHED
    if observed_principal is None or elevated_sandbox_principal is None:
        return PrincipalAnswer.NOT_ESTABLISHED
    if observed_principal != elevated_sandbox_principal:
        return PrincipalAnswer.NOT_ESTABLISHED
    if probe_result is None or probe_result is PrincipalAnswer.NOT_ESTABLISHED:
        return PrincipalAnswer.INCONCLUSIVE
    return probe_result
