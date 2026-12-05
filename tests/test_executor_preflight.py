"""The read-only preflight: drift refusal, absent facts, and the bound report.

Held here: a host that matches the contract passes; each pinned input
changed in turn refuses with exactly its own code and subject; every fact
the comparison reads, made unobserved in turn, refuses as not observed; the
administrative principal's own processes are not leftovers; access is judged
by effective mask, with reading attributes not counted as reading content;
and a report reads back only with its bound digest, its contract, a pass,
and an untouched observation.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from collections.abc import Callable

import pytest
from executor_fixtures import (
    ADMIN,
    ADMINISTRATORS,
    ANCESTORS,
    CONTROL_ONLY,
    READ_EXECUTE,
    RUNNER,
    SANDBOX_GROUP,
    SANDBOX_OFFLINE,
    SANDBOX_ONLINE,
    SERVICE,
    contract,
    contract_document,
    passing_observation,
)

from nornyx_forge.executor_contract import load_contract
from nornyx_forge.executor_preflight import (
    REPORT_SCHEMA,
    Code,
    Observation,
    ReportRefused,
    evaluate,
    report_bytes,
    report_sha256,
    verify_report,
)


def test_a_matching_host_passes_with_a_bound_report() -> None:
    c = contract()
    report = evaluate(c, passing_observation())
    assert report["verdict"] == "pass" and report["findings"] == [], report["findings"]
    assert report["schema"] == REPORT_SCHEMA
    assert report["contract_sha256"] == c.sha256
    data = report_bytes(report)
    assert verify_report(data, expected_sha256=report_sha256(report),
                         contract_sha256=c.sha256) == report


def test_the_report_is_deterministic() -> None:
    c = contract()
    assert report_sha256(evaluate(c, passing_observation())) == report_sha256(
        evaluate(c, passing_observation()))


def _principal(obs: Observation, sid: str, **changes) -> Observation:
    principals = dict(obs.principals)
    principals[sid] = dataclasses.replace(principals[sid], **changes)
    return dataclasses.replace(obs, principals=principals)


def _object(obs: Observation, oid: str, **changes) -> Observation:
    objects = dict(obs.objects)
    objects[oid] = dataclasses.replace(objects[oid], **changes)
    return dataclasses.replace(obs, objects=objects)


def _access(obs: Observation, oid: str, sid: str, mask: int | None) -> Observation:
    return _object(obs, oid, access=dict(obs.objects[oid].access, **{sid: mask}))


def _ancestor(obs: Observation, path: str, sid: str, mask: int | None) -> Observation:
    ancestors = dict(obs.ancestors)
    ancestors[path] = dict(ancestors[path], **{sid: mask})
    return dataclasses.replace(obs, ancestors=ancestors)


def _launch(obs: Observation, **changes) -> Observation:
    return dataclasses.replace(obs, launch=dataclasses.replace(obs.launch, **changes))


Drift = Callable[[Observation], Observation]
P = passing_observation()

#: Each pinned input changed in turn, and the one finding it must produce.
DRIFTS: list[tuple[str, Drift, Code, str]] = [
    ("preflight runs as another user", lambda o: _launch(o, user_sid=RUNNER),
     Code.IDENTITY, "launch context"),
    ("console instead of service session", lambda o: _launch(o, session="console"),
     Code.LAUNCH_CONTEXT, "launch context"),
    ("token not elevated", lambda o: _launch(o, elevated=False),
     Code.LAUNCH_CONTEXT, "launch context"),
    ("runner account deleted", lambda o: _principal(o, RUNNER, exists=False),
     Code.PRINCIPAL_ABSENT, "principal runner"),
    ("sandbox group deleted", lambda o: _principal(o, SANDBOX_GROUP, exists=False),
     Code.PRINCIPAL_ABSENT, "principal sandbox_group"),
    ("runner disabled", lambda o: _principal(o, RUNNER, enabled=False),
     Code.PRINCIPAL_STATE, "principal runner"),
    ("sandbox account out of its group",
     lambda o: _principal(o, SANDBOX_ONLINE, groups=P.principals[SANDBOX_ONLINE].groups
                          - {SANDBOX_GROUP}),
     Code.MEMBERSHIP_MISSING, "principal sandbox_online"),
    ("runner made an administrator",
     lambda o: _principal(o, RUNNER, groups=P.principals[RUNNER].groups | {ADMINISTRATORS}),
     Code.MEMBERSHIP_FORBIDDEN, "principal runner"),
    ("runner lost the batch right", lambda o: _principal(o, RUNNER, rights=frozenset()),
     Code.RIGHT_MISSING, "principal runner"),
    ("sandbox account may log on over the network",
     lambda o: _principal(o, SANDBOX_OFFLINE, rights=P.principals[SANDBOX_OFFLINE].rights
                          - {"SeDenyNetworkLogonRight"}),
     Code.RIGHT_MISSING, "principal sandbox_offline"),
    ("runner denied the batch logon it needs",
     lambda o: _principal(o, RUNNER, rights=P.principals[RUNNER].rights
                          | {"SeDenyBatchLogonRight"}),
     Code.RIGHT_FORBIDDEN, "principal runner"),
    ("sandbox account lost the interactive right it logs on with",
     lambda o: _principal(o, SANDBOX_OFFLINE, rights=P.principals[SANDBOX_OFFLINE].rights
                          - {"SeInteractiveLogonRight"}),
     Code.RIGHT_MISSING, "principal sandbox_offline"),
    ("sandbox account denied the interactive logon it needs",
     lambda o: _principal(o, SANDBOX_ONLINE, rights=P.principals[SANDBOX_ONLINE].rights
                          | {"SeDenyInteractiveLogonRight"}),
     Code.RIGHT_FORBIDDEN, "principal sandbox_online"),
    ("runner may log on interactively",
     lambda o: _principal(o, RUNNER, rights=P.principals[RUNNER].rights
                          | {"SeInteractiveLogonRight"}),
     Code.RIGHT_FORBIDDEN, "principal runner"),
    ("a process left under a sandbox account",
     lambda o: _principal(o, SANDBOX_ONLINE, processes=1),
     Code.LEFTOVER_PROCESS, "principal sandbox_online"),
    ("a runner profile left behind", lambda o: _principal(o, RUNNER, profile_present=True),
     Code.LEFTOVER_PROFILE, "principal runner"),
    ("gate removed", lambda o: _object(o, "gate", exists=False),
     Code.OBJECT_ABSENT, "object gate"),
    ("gate replaced by a directory", lambda o: _object(o, "gate", kind="directory"),
     Code.OBJECT_KIND, "object gate"),
    ("gate bytes changed", lambda o: _object(o, "gate", sha256="9" * 64),
     Code.DIGEST, "object gate"),
    ("provider binary changed", lambda o: _object(o, "provider", sha256="9" * 64),
     Code.DIGEST, "object provider"),
    ("sealed seed changed", lambda o: _object(o, "seed_config", sha256="9" * 64),
     Code.DIGEST, "object seed_config"),
    ("runner cannot execute the provider",
     lambda o: _access(o, "provider", RUNNER, READ_EXECUTE & ~0x20),
     Code.ACCESS_MISSING, "object provider"),
    ("sandbox group cannot read the tools",
     lambda o: _access(o, "tools", SANDBOX_GROUP, READ_EXECUTE & ~0x0001),
     Code.ACCESS_MISSING, "object tools"),
    ("runner can write Forge's zone",
     lambda o: _access(o, "forge_zone", RUNNER, CONTROL_ONLY | 0x0002),
     Code.ACCESS_EXCESS, "object forge_zone"),
    ("runner can delete a zone's children",
     lambda o: _access(o, "forge_zone", RUNNER, CONTROL_ONLY | 0x0040),
     Code.ACCESS_EXCESS, "object forge_zone"),
    ("runner can change the gate's permissions",
     lambda o: _access(o, "gate", RUNNER, CONTROL_ONLY | 0x40000),
     Code.ACCESS_EXCESS, "object gate"),
    ("runner can take the gate's ownership",
     lambda o: _access(o, "gate", RUNNER, CONTROL_ONLY | 0x80000),
     Code.ACCESS_EXCESS, "object gate"),
    ("sandbox account can read the sealed seed",
     lambda o: _access(o, "seed_config", SANDBOX_OFFLINE, CONTROL_ONLY | 0x0001),
     Code.ACCESS_EXCESS, "object seed_config"),
    # The seed's own mask is clean; its directory lets the runner delete it.
    ("runner can delete the sealed seed through its directory",
     lambda o: _ancestor(o, ANCESTORS[4], RUNNER, READ_EXECUTE | 0x0040),
     Code.ANCESTOR_ACCESS, f"ancestor {ANCESTORS[4]}"),
    ("sandbox account can rename the gate's directory",
     lambda o: _ancestor(o, ANCESTORS[3], SANDBOX_ONLINE, READ_EXECUTE | 0x10000),
     Code.ANCESTOR_ACCESS, f"ancestor {ANCESTORS[3]}"),
    ("sandbox group can re-permission Forge's zone above the gate",
     lambda o: _ancestor(o, ANCESTORS[1], SANDBOX_GROUP, READ_EXECUTE | 0x40000),
     Code.ANCESTOR_ACCESS, f"ancestor {ANCESTORS[1]}"),
    ("runner can take ownership of the drive root",
     lambda o: _ancestor(o, ANCESTORS[0], RUNNER, READ_EXECUTE | 0x80000),
     Code.ANCESTOR_ACCESS, f"ancestor {ANCESTORS[0]}"),
    ("a run home left from an earlier run", lambda o: _object(o, "run_home", exists=True),
     Code.RUN_STATE_PRESENT, "object run_home"),
    ("provisioning service installed",
     lambda o: dataclasses.replace(o, services={SERVICE: True}),
     Code.SERVICE_PRESENT, f"service {SERVICE}"),
]


@pytest.mark.parametrize("drift, code, subject", [(d, c, s) for _, d, c, s in DRIFTS],
                         ids=[name for name, _, _, _ in DRIFTS])
def test_each_pinned_input_changed_refuses_with_its_own_code(
        drift: Drift, code: Code, subject: str) -> None:
    report = evaluate(contract(), drift(passing_observation()))
    assert report["verdict"] == "refused"
    assert [(f["code"], f["subject"]) for f in report["findings"]] == [(code.value, subject)], (
        report["findings"])


def _unobserved_cases() -> list[tuple[str, Observation, str]]:
    """Every fact the comparison reads, set to None in turn."""
    o = passing_observation()
    cases = [(f"launch.{name}", _launch(o, **{name: None}), "launch context")
             for name in ("user_sid", "session", "elevated")]
    accounts = {RUNNER: "runner", SANDBOX_OFFLINE: "sandbox_offline",
                SANDBOX_ONLINE: "sandbox_online"}
    named = dict(accounts, **{ADMIN: "admin", SANDBOX_GROUP: "sandbox_group"})
    for sid, pid in named.items():
        fields = ["exists", "enabled", "groups", "rights"]
        if sid in accounts:
            fields += ["processes", "profile_present"]
        cases += [(f"{pid}.{name}", _principal(o, sid, **{name: None}), f"principal {pid}")
                  for name in fields]
    for oid, facts in o.objects.items():
        cases.append((f"{oid}.exists", _object(o, oid, exists=None), f"object {oid}"))
        if oid == "run_home":
            continue
        cases.append((f"{oid}.kind", _object(o, oid, kind=None), f"object {oid}"))
        if facts.sha256 is not None:
            cases.append((f"{oid}.sha256", _object(o, oid, sha256=None), f"object {oid}"))
        for sid in (RUNNER, SANDBOX_OFFLINE, SANDBOX_ONLINE, SANDBOX_GROUP):
            cases.append((f"{oid}.access[{named[sid]}]", _access(o, oid, sid, None),
                          f"object {oid}"))
    cases.append(("service", dataclasses.replace(o, services={SERVICE: None}),
                  f"service {SERVICE}"))
    for path in ANCESTORS:
        for sid in (RUNNER, SANDBOX_OFFLINE, SANDBOX_ONLINE, SANDBOX_GROUP):
            cases.append((f"ancestor {path} [{named[sid]}]", _ancestor(o, path, sid, None),
                          f"ancestor {path}"))
    return cases


UNOBSERVED = _unobserved_cases()


@pytest.mark.parametrize("observation, subject", [(o, s) for _, o, s in UNOBSERVED],
                         ids=[name for name, _, _ in UNOBSERVED])
def test_every_unobserved_fact_refuses_as_not_observed(observation: Observation,
                                                       subject: str) -> None:
    report = evaluate(contract(), observation)
    assert [(f["code"], f["subject"]) for f in report["findings"]] == [
        (Code.FACT_NOT_OBSERVED.value, subject)], report["findings"]


def test_a_principal_or_object_the_observer_omitted_is_not_observed() -> None:
    o = passing_observation()
    principals = {k: v for k, v in o.principals.items() if k != SANDBOX_ONLINE}
    objects = {k: v for k, v in o.objects.items() if k != "run_home"}
    report = evaluate(contract(), dataclasses.replace(o, principals=principals,
                                                      objects=objects, services={}))
    assert sorted((f["code"], f["subject"]) for f in report["findings"]) == [
        ("FACT_NOT_OBSERVED", "object run_home"),
        ("FACT_NOT_OBSERVED", "principal sandbox_online"),
        ("FACT_NOT_OBSERVED", f"service {SERVICE}"),
    ]


def test_ancestors_the_observer_omitted_are_not_observed_for_any_principal() -> None:
    report = evaluate(contract(), dataclasses.replace(passing_observation(), ancestors={}))
    findings = [(f["code"], f["subject"]) for f in report["findings"]]
    assert findings == [("FACT_NOT_OBSERVED", f"ancestor {path}")
                        for path in ANCESTORS for _ in range(4)], findings


def test_the_administrative_principal_may_hold_anything_on_an_ancestor() -> None:
    o = _ancestor(passing_observation(), ANCESTORS[2], ADMIN, 0x1F01FF)
    assert evaluate(contract(), o)["findings"] == []


def test_an_empty_observation_passes_nothing() -> None:
    report = evaluate(contract(), Observation())
    assert report["verdict"] == "refused"
    assert {f["code"] for f in report["findings"]} == {"FACT_NOT_OBSERVED"}


def test_reading_attributes_and_permissions_is_not_reading_a_sealed_seed() -> None:
    o = _access(passing_observation(), "seed_config", RUNNER, 0x20000 | 0x0080 | 0x100000)
    assert evaluate(contract(), o)["findings"] == []
    o = _access(o, "seed_config", RUNNER, 0x0008)
    assert [f["detail"] for f in evaluate(contract(), o)["findings"]] == ["runner has read"]


def test_required_read_needs_data_extended_attributes_and_attributes() -> None:
    for missing in (0x0001, 0x0008, 0x0080):
        o = _access(passing_observation(), "tools", RUNNER, READ_EXECUTE & ~missing)
        assert [f["detail"] for f in evaluate(contract(), o)["findings"]] == [
            "runner lacks read"], hex(missing)


def test_the_report_binds_the_contract() -> None:
    other = contract_document()
    other["environment"]["names"].append("COMSPEC")
    a = evaluate(contract(), passing_observation())
    b = evaluate(load_contract(other), passing_observation())
    assert a["contract_sha256"] != b["contract_sha256"]
    assert report_sha256(a) != report_sha256(b)


def _bound(report: dict) -> tuple[bytes, str]:
    return report_bytes(report), report_sha256(report)


def test_a_report_with_other_bytes_is_refused() -> None:
    c = contract()
    data, digest = _bound(evaluate(c, passing_observation()))
    with pytest.raises(ReportRefused, match="bound digest"):
        verify_report(data + b" ", expected_sha256=digest, contract_sha256=c.sha256)


def test_a_report_about_another_contract_is_refused() -> None:
    c = contract()
    data, digest = _bound(evaluate(c, passing_observation()))
    with pytest.raises(ReportRefused, match="another contract"):
        verify_report(data, expected_sha256=digest, contract_sha256="0" * 64)


def test_a_refusing_report_cannot_bind_a_run() -> None:
    c = contract()
    report = evaluate(c, _object(passing_observation(), "gate", sha256="9" * 64))
    data, digest = _bound(report)
    with pytest.raises(ReportRefused, match="refused this host"):
        verify_report(data, expected_sha256=digest, contract_sha256=c.sha256)


def test_a_pass_verdict_written_over_findings_is_refused() -> None:
    c = contract()
    report = evaluate(c, _object(passing_observation(), "gate", sha256="9" * 64))
    report["verdict"] = "pass"
    data, digest = _bound(report)
    with pytest.raises(ReportRefused, match="refused this host"):
        verify_report(data, expected_sha256=digest, contract_sha256=c.sha256)


def test_an_observation_edited_after_the_report_is_refused() -> None:
    c = contract()
    report = evaluate(c, passing_observation())
    report["observation"]["services"][SERVICE] = True
    data, digest = _bound(report)
    with pytest.raises(ReportRefused, match="observation does not have its digest"):
        verify_report(data, expected_sha256=digest, contract_sha256=c.sha256)


def test_a_report_not_in_canonical_form_is_refused() -> None:
    c = contract()
    report = evaluate(c, passing_observation())
    data = json.dumps(report, indent=1).encode()
    with pytest.raises(ReportRefused, match="canonical form"):
        verify_report(data, expected_sha256=hashlib.sha256(data).hexdigest(),
                      contract_sha256=c.sha256)


@pytest.mark.parametrize("data, reason", [
    (b"\xff", "not JSON"), (b"[1]", "not a preflight report"),
    (b'{"schema":"other"}', "not a preflight report"),
])
def test_bytes_that_are_not_a_report_are_refused(data: bytes, reason: str) -> None:
    with pytest.raises(ReportRefused, match=reason):
        verify_report(data, expected_sha256=hashlib.sha256(data).hexdigest(),
                      contract_sha256="0" * 64)
