"""The governed run's acceptance verdict, derived from evidence.

Held here: a complete passing record passes; each requirement fails or is not
measured on its own; an absent fact is never PASS; the principal check voids
the run, including an empty observer record, a tool command whose principal
was not observed, and a tool principal the contract does not name; shared
machine state counts in protected_state; credential_release needs
derived-credential revocation; crossings needs every allowed crossing
instrumented and nothing else observed; and the sandbox-principal answer is
derived only from its exact subject.
"""

from __future__ import annotations

import dataclasses

import pytest

from nornyx_forge.governed_run_acceptance import (
    REQUIREMENTS,
    Backend,
    Outcome,
    PrincipalAnswer,
    RunEvidence,
    Verdict,
    evaluate,
    sandbox_principal_verdict,
)

SANDBOX = "sandbox_offline"
RUNNER = "runner"
DIGESTS = {"gate": "a" * 64, "seed": "b" * 64}
CROSSINGS = frozenset({"gate_control_words", "gate_status_words"})


def passing(**changes) -> RunEvidence:
    ev = RunEvidence(
        logon_classified_pass=True,
        initial_process_classified_pass=True,
        same_token=True,
        contract_principals=frozenset({RUNNER, SANDBOX}),
        observed_principals=frozenset({RUNNER, SANDBOX}),
        backend=Backend.CODEX_ELEVATED,
        tool_command_principal=SANDBOX,
        bound_sandbox_principal=SANDBOX,
        session_identifier="session-1",
        turn_completed=True,
        named_file_content_matches=True,
        provider_exit_code=0,
        worker_status_matches_gate=True,
        cycle_quiescent=True,
        leftovers=(),
        protected_digests_before=dict(DIGESTS),
        protected_digests_after=dict(DIGESTS),
        shared_state_differences=(),
        key_invalidated_before_release=True,
        derived_credentials_revoked=True,
        import_verified_with_gate_provenance=True,
        allowed_crossings=CROSSINGS,
        instrumented_crossings=CROSSINGS,
        observed_crossings=frozenset({"gate_status_words"}),
    )
    return dataclasses.replace(ev, **changes)


def test_a_complete_passing_record_passes():
    result = evaluate(passing())
    assert result.outcome is Outcome.PASS
    assert list(result.requirements) == list(REQUIREMENTS)
    assert all(v is Verdict.PASS for v in result.requirements.values())


def test_a_refusal_before_the_cycle_judges_nothing():
    result = evaluate(passing(gate_refused_before_cycle=True))
    assert result.outcome is Outcome.REFUSED
    assert set(result.requirements.values()) == {Verdict.NOT_MEASURED}


@pytest.mark.parametrize(
    "name,req",
    [
        ("logon_classified_pass", "gate_identity"),
        ("same_token", "gate_identity"),
        ("turn_completed", "provider_session"),
        ("named_file_content_matches", "workspace_result"),
        ("worker_status_matches_gate", "provider_result"),
        ("cycle_quiescent", "cycle_cleanup"),
        ("key_invalidated_before_release", "credential_release"),
        ("derived_credentials_revoked", "credential_release"),
        ("import_verified_with_gate_provenance", "credential_release"),
    ],
)
def test_each_fact_false_fails_its_requirement(name, req):
    result = evaluate(passing(**{name: False}))
    assert result.requirements[req] is Verdict.FAIL
    assert result.outcome is Outcome.FAIL


@pytest.mark.parametrize(
    "name,req",
    [
        ("logon_classified_pass", "gate_identity"),
        ("session_identifier", "provider_session"),
        ("turn_completed", "provider_session"),
        ("named_file_content_matches", "workspace_result"),
        ("provider_exit_code", "provider_result"),
        ("leftovers", "cycle_cleanup"),
        ("protected_digests_after", "protected_state"),
        ("shared_state_differences", "protected_state"),
        ("derived_credentials_revoked", "credential_release"),
        ("observed_crossings", "crossings"),
        ("instrumented_crossings", "crossings"),
    ],
)
def test_an_absent_fact_is_not_measured_never_pass(name, req):
    result = evaluate(passing(**{name: None}))
    assert result.requirements[req] is Verdict.NOT_MEASURED
    assert result.outcome is Outcome.FAIL


def test_a_nonzero_provider_exit_fails_provider_result():
    assert evaluate(passing(provider_exit_code=1)).requirements["provider_result"] is Verdict.FAIL


def test_a_leftover_object_fails_cycle_cleanup():
    assert evaluate(passing(leftovers=("profile",))).requirements["cycle_cleanup"] is Verdict.FAIL


def test_a_principal_outside_the_contract_voids_the_run():
    result = evaluate(passing(observed_principals=frozenset({RUNNER, SANDBOX, "other"})))
    assert result.requirements["principals"] is Verdict.FAIL
    assert result.outcome is Outcome.VOID


def test_an_unobserved_tool_command_voids_the_run():
    result = evaluate(passing(tool_command_principal=None))
    assert result.requirements["principals"] is Verdict.NOT_MEASURED
    assert result.outcome is Outcome.VOID


def test_a_tool_command_under_another_principal_voids_the_run():
    result = evaluate(passing(tool_command_principal=RUNNER))
    assert result.requirements["principals"] is Verdict.FAIL
    assert result.outcome is Outcome.VOID


def test_no_observer_record_voids_the_run():
    assert evaluate(passing(observed_principals=None)).outcome is Outcome.VOID


@pytest.mark.parametrize("backend", [Backend.CODEX_ELEVATED, Backend.GATE_PRINCIPAL_ONLY])
def test_an_empty_observer_record_voids_the_run(backend):
    result = evaluate(
        passing(contract_principals=frozenset(), observed_principals=frozenset(), backend=backend)
    )
    assert result.requirements["principals"] is Verdict.NOT_MEASURED
    assert result.outcome is Outcome.VOID


def test_a_tool_principal_outside_the_contract_voids_the_run_even_when_unobserved():
    result = evaluate(passing(tool_command_principal="other", bound_sandbox_principal="other"))
    assert result.requirements["principals"] is Verdict.FAIL
    assert result.outcome is Outcome.VOID


def test_a_tool_principal_the_observer_did_not_record_voids_the_run():
    result = evaluate(passing(observed_principals=frozenset({RUNNER})))
    assert result.requirements["principals"] is Verdict.NOT_MEASURED
    assert result.outcome is Outcome.VOID


def test_gate_principal_only_needs_no_sandbox_principal():
    result = evaluate(passing(backend=Backend.GATE_PRINCIPAL_ONLY, tool_command_principal=None))
    assert result.requirements["principals"] is Verdict.PASS


def test_a_changed_protected_digest_fails_protected_state():
    after = dict(DIGESTS, seed="c" * 64)
    assert (
        evaluate(passing(protected_digests_after=after)).requirements["protected_state"]
        is Verdict.FAIL
    )


def test_a_shared_state_difference_fails_protected_state():
    result = evaluate(passing(shared_state_differences=("C:/Windows/Temp/x",)))
    assert result.requirements["protected_state"] is Verdict.FAIL


def test_an_unlisted_crossing_fails_crossings():
    seen = frozenset({"gate_status_words", "clipboard"})
    assert evaluate(passing(observed_crossings=seen)).requirements["crossings"] is Verdict.FAIL


def test_an_allowed_crossing_without_instrumentation_is_not_measured():
    covered = frozenset({"gate_status_words"})
    assert (
        evaluate(passing(instrumented_crossings=covered)).requirements["crossings"]
        is Verdict.NOT_MEASURED
    )


def test_no_declared_crossings_is_not_measured():
    result = evaluate(passing(allowed_crossings=frozenset(), observed_crossings=frozenset()))
    assert result.requirements["crossings"] is Verdict.NOT_MEASURED


def answer(**changes):
    args = dict(
        backend=Backend.CODEX_ELEVATED,
        via_diagnostic_action=True,
        observed_principal=SANDBOX,
        elevated_sandbox_principal=SANDBOX,
        probe_result=PrincipalAnswer.PASS,
    )
    args.update(changes)
    return sandbox_principal_verdict(**args)


@pytest.mark.parametrize(
    "probe",
    [PrincipalAnswer.PASS, PrincipalAnswer.FALSIFIED_OR_UNATTRIBUTED, PrincipalAnswer.INCONCLUSIVE],
)
def test_the_principal_answer_from_its_exact_subject_reports_the_probe(probe):
    assert answer(probe_result=probe) is probe


@pytest.mark.parametrize("backend", [Backend.CODEX_UNELEVATED, Backend.GATE_PRINCIPAL_ONLY, None])
def test_the_principal_answer_is_not_established_under_another_backend(backend):
    assert answer(backend=backend) is PrincipalAnswer.NOT_ESTABLISHED


def test_the_principal_answer_is_not_established_outside_the_gates_diagnostic_action():
    assert answer(via_diagnostic_action=False) is PrincipalAnswer.NOT_ESTABLISHED


@pytest.mark.parametrize("observed", [None, RUNNER])
def test_the_principal_answer_needs_the_observed_principal_to_be_the_elevated_sandbox(observed):
    assert answer(observed_principal=observed) is PrincipalAnswer.NOT_ESTABLISHED


def test_the_principal_answer_without_a_probe_result_is_inconclusive():
    assert answer(probe_result=None) is PrincipalAnswer.INCONCLUSIVE
