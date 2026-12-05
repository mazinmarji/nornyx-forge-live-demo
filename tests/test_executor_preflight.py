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
    FILES,
    OPENERS,
    READ_EXECUTE,
    RUNNER,
    SANDBOX_GROUP,
    SANDBOX_OFFLINE,
    SANDBOX_ONLINE,
    SERVICE,
    SYSTEM,
    _rules,
    api_set_facts,
    contract,
    contract_document,
    module_facts,
    observe_closure,
    observe_modules,
    passing_observation,
)

from nornyx_forge.executor_contract import load_contract
from nornyx_forge.executor_preflight import (
    REPORT_SCHEMA,
    Code,
    ModuleFacts,
    Observation,
    ReportRefused,
    evaluate,
    report_bytes,
    report_sha256,
    verify_report,
)
from nornyx_forge.pe_imports import AMD64, ARM64, I386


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


# --- the loading closure -------------------------------------------------------

CODEX, HELPER, PROBE = "C:\\zf\\codex\\codex.exe", "C:\\zf\\codex\\helper.dll", \
    "C:\\zf\\tools\\probe.exe"
SURE = ", where its application search is sure to look"
SYNCH = "api-ms-win-core-synch-l1-2-0.dll"


def _host(files: dict | None = None, **facts: ModuleFacts) -> Callable[[str], ModuleFacts]:
    """The passing host's files, with `files` added or replaced and the facts
    of single paths, named by lower-cased path, set outright."""
    tables = dict(FILES)
    tables.update({k.lower(): v for k, v in (files or {}).items()})
    overrides = {k.lower(): v for k, v in facts.items()}

    def look(path: str) -> ModuleFacts:
        return overrides.get(path.lower()) or module_facts(path, tables)

    return look


def _loading(look: Callable[[str], ModuleFacts], document: dict | None = None,
             api_set: Callable[[str], bool | None] = api_set_facts
             ) -> list[tuple[str, str, str]]:
    c = load_contract(document) if document else contract()
    files, api_sets = observe_closure(c, look, api_set)
    o = dataclasses.replace(passing_observation(), files=files, api_sets=api_sets)
    return [(f["code"], f["subject"], f["detail"]) for f in evaluate(c, o)["findings"]
            if f["subject"].startswith(("image ", "loading "))]


def _set(path: str, **changes) -> ModuleFacts:
    return dataclasses.replace(module_facts(path), **changes)


def test_the_closure_follows_payload_modules_and_stops_at_the_system_directory() -> None:
    modules = passing_observation().files
    assert {CODEX.lower(), HELPER.lower(), PROBE.lower()} <= set(modules)
    # kernel32 and ole32 were found and checked, and their own imports were
    # not followed: they are the system's.
    assert modules[f"{SYSTEM}\\kernel32.dll".lower()].exists is True
    assert modules[f"{SYSTEM}\\ole32.dll".lower()].exists is True
    assert f"{SYSTEM}\\ntdll.dll".lower() not in modules
    assert f"{SYSTEM}\\user32.dll".lower() not in modules


def test_every_directory_the_loader_searches_is_looked_in() -> None:
    modules = passing_observation().files
    for name in ("kernel32.dll", "ole32.dll", "helper.dll"):
        assert f"C:\\zf\\codex\\{name}".lower() in modules, name
        assert f"{SYSTEM}\\{name}".lower() in modules, name
    assert "C:\\zf\\tools\\kernel32.dll".lower() in modules


def test_a_module_beside_the_image_that_the_contract_does_not_name_refuses() -> None:
    planted = "C:\\zf\\codex\\kernel32.dll"
    # Each finding names the file as its importer spells the import.
    assert sorted(_loading(_host({planted: ((), ())}))) == sorted([
        ("MODULE_UNDECLARED", "image provider as runner",
         f"C:\\zf\\codex\\KERNEL32.dll, which {CODEX} imports, is not one of the "
         "contract's files"),
        ("MODULE_UNDECLARED", "image provider as runner",
         f"{planted}, which {HELPER} imports, is not one of the contract's files"),
    ])


def test_an_api_set_need_not_exist_as_a_file_but_a_file_of_its_name_must_be_named() -> None:
    assert _loading(_host()) == []
    planted = "C:\\zf\\codex\\api-ms-win-core-synch-l1-2-0.dll"
    assert _loading(_host({planted: ((), ())})) == [
        ("MODULE_UNDECLARED", "image provider as runner",
         f"{planted}, which {CODEX} imports, is not one of the contract's files")]


@pytest.mark.parametrize("name", [SYNCH, "api-ms-win-nonexistent-l99-99-99.dll",
                                  "ext-ms-win-nonexistent-l1-1-0.dll"])
def test_an_api_set_this_host_does_not_implement_refuses(name: str) -> None:
    """The prefix says only how the loader resolves the name: through its
    schema. Whether this host's schema holds it is observed."""
    files = {CODEX: (("helper.dll", name), ())}
    assert _loading(_host(files), api_set=lambda _: False) == [
        ("MODULE_UNRESOLVED", "image provider as runner",
         f"{name}, which {CODEX} imports, is an API set this host does not implement")]


def test_an_api_set_whose_answer_was_not_read_refuses_as_not_observed() -> None:
    assert _loading(_host(), api_set=lambda _: None) == [
        ("FACT_NOT_OBSERVED", "image provider as runner",
         f"whether this host implements the API set {SYNCH} was not observed")]
    o = dataclasses.replace(passing_observation(), api_sets={})
    assert [(f["code"], f["detail"]) for f in evaluate(contract(), o)["findings"]] == [
        ("FACT_NOT_OBSERVED",
         f"whether this host implements the API set {SYNCH} was not observed")]


def test_an_api_set_found_as_a_file_still_needs_the_hosts_schema() -> None:
    """A file of an API set's name does not stand in for the schema."""
    declared = dict(FILES)
    planted = f"{SYSTEM}\\{SYNCH}"
    assert _loading(_host({planted: ((), ())}), api_set=lambda _: False) == [
        ("MODULE_UNRESOLVED", "image provider as runner",
         f"{SYNCH}, which {CODEX} imports, is an API set this host does not implement")]
    assert declared == FILES


def test_a_name_found_in_no_directory_refuses() -> None:
    files = {HELPER: (("kernel32.dll", "missing.dll"), ())}
    assert _loading(_host(files)) == [
        ("MODULE_UNRESOLVED", "image provider as runner",
         f"missing.dll, which {HELPER} imports, is in none of C:\\zf\\codex, {SYSTEM}"
         f"{SURE}")]


def test_a_delayed_import_is_followed_like_a_static_one() -> None:
    files = {CODEX: (("helper.dll",), ("ole32.dll", "later.dll"))}
    assert _loading(_host(files)) == [
        ("MODULE_UNRESOLVED", "image provider as runner",
         f"later.dll, which {CODEX} imports by delay, is in none of C:\\zf\\codex, {SYSTEM}"
         f"{SURE}")]


def test_an_import_is_matched_without_letter_case() -> None:
    files = {CODEX: (("HELPER.DLL", "Kernel32.DLL"), ())}
    assert _loading(_host(files)) == []


def test_a_module_whose_bytes_are_not_the_contracts_refuses() -> None:
    look = _host(**{HELPER: _set(HELPER, sha256="9" * 64)})
    assert _loading(look) == [
        ("MODULE_DIGEST", "image provider as runner",
         f"the tables of {HELPER} were read from bytes the contract does not name")]


@pytest.mark.parametrize("path", [HELPER, f"{SYSTEM}\\ole32.dll"])
def test_an_opener_that_cannot_read_and_execute_a_module_refuses(path: str) -> None:
    for mask in (READ_EXECUTE & ~0x0020, READ_EXECUTE & ~0x0001, CONTROL_ONLY):
        look = _host(**{path: _set(path, access={RUNNER: mask})})
        assert _loading(look) == [("MODULE_ACCESS", "image provider as runner",
                                   f"runner cannot read and execute {path}")], hex(mask)


def test_each_opener_is_judged_by_its_own_access() -> None:
    probe = _set(PROBE, access={SANDBOX_OFFLINE: READ_EXECUTE, SANDBOX_ONLINE: CONTROL_ONLY})
    assert _loading(_host(**{PROBE: probe})) == [
        ("MODULE_ACCESS", "image probe as sandbox_online",
         f"sandbox_online cannot read and execute {PROBE}")]


@pytest.mark.parametrize("facts, detail", [
    (dict(image=False, static=None, delayed=None),
     f"the import tables of {HELPER} cannot be read"),
    (dict(kind="directory"), f"{HELPER} is a directory, not a file"),
    (dict(kind="reparse_point"), f"{HELPER} is a reparse_point, not a file"),
])
def test_a_module_that_is_not_a_readable_image_refuses(facts: dict, detail: str) -> None:
    assert _loading(_host(**{HELPER: _set(HELPER, **facts)})) == [
        ("MODULE_NOT_IMAGE", "image provider as runner", detail)]


def test_a_32_bit_module_is_refused_and_not_followed() -> None:
    helper = _set(HELPER, machine=I386, static=("missing.dll",))
    assert _loading(_host(**{HELPER: helper})) == [
        ("MODULE_MACHINE", "image provider as runner", f"{HELPER} is not a 64-bit image")]


def test_a_module_for_another_machine_than_its_process_refuses() -> None:
    assert _loading(_host(**{HELPER: _set(HELPER, machine=ARM64)})) == [
        ("MODULE_MACHINE", "image provider as runner",
         f"{HELPER} is built for another machine than {CODEX}")]
    assert module_facts(CODEX).machine == AMD64


def test_an_absent_image_refuses() -> None:
    assert _loading(_host(**{PROBE: ModuleFacts(exists=False)})) == [
        ("MODULE_ABSENT", "image probe as sandbox_offline", f"{PROBE} does not exist"),
        ("MODULE_ABSENT", "image probe as sandbox_online", f"{PROBE} does not exist")]


@pytest.mark.parametrize("field", ["exists", "kind", "sha256", "image"])
def test_a_module_fact_not_read_refuses_as_not_observed(field: str) -> None:
    findings = _loading(_host(**{HELPER: _set(HELPER, **{field: None})}))
    assert findings and {code for code, _, _ in findings} == {"FACT_NOT_OBSERVED"}, findings


def test_an_access_not_read_refuses_as_not_observed() -> None:
    assert _loading(_host(**{HELPER: _set(HELPER, access={})})) == [
        ("FACT_NOT_OBSERVED", "image provider as runner",
         f"the effective access of runner to {HELPER} was not observed")]


def test_a_directory_not_looked_in_is_not_observed_and_not_unresolved() -> None:
    candidate = "C:\\zf\\codex\\ole32.dll"
    assert _loading(_host(**{candidate: ModuleFacts()})) == [
        ("FACT_NOT_OBSERVED", "image provider as runner",
         f"whether {candidate} exists was not observed")]


def test_paths_the_observer_did_not_record_are_not_observed() -> None:
    o = dataclasses.replace(passing_observation(), files={})
    findings = [(f["code"], f["subject"]) for f in evaluate(contract(), o)["findings"]]
    assert set(findings) == {("FACT_NOT_OBSERVED", "image provider as runner"),
                             ("FACT_NOT_OBSERVED", "image probe as sandbox_offline"),
                             ("FACT_NOT_OBSERVED", "image probe as sandbox_online")}


def test_an_unobserved_system_directory_refuses_the_whole_closure() -> None:
    o = dataclasses.replace(passing_observation(), system_directory=None)
    assert [(f["code"], f["subject"]) for f in evaluate(contract(), o)["findings"]] == [
        ("FACT_NOT_OBSERVED", "loading closure")]


def test_a_module_loaded_by_name_is_searched_from_its_process_directory() -> None:
    """An extension module loaded into the provider's process finds a module
    beside the provider; the same image as its own process does not."""
    doc = contract_document()
    rule = next(r for o in doc["objects"] if o["id"] == "probe" for r in o["access"]
                if r["principal"] == "runner")
    rule["required"] = ["execute", "read"]
    doc["images"].append({"object": "probe", "opened_by": "runner", "in_process_of": "provider",
                          "search": "application"})
    files = {PROBE: (("KERNEL32.dll", "helper.dll"), ())}
    unresolved = (f"helper.dll, which {PROBE} imports, is in none of C:\\zf\\tools, {SYSTEM}"
                  f"{SURE}")
    assert _loading(_host(files), doc) == [
        ("MODULE_UNRESOLVED", "image probe as sandbox_offline", unresolved),
        ("MODULE_UNRESOLVED", "image probe as sandbox_online", unresolved)]


def _plugin_document(search: str) -> dict:
    """The probe loaded by name into the provider's process with `search`,
    importing a declared module that lies only beside the probe."""
    doc = contract_document()
    rule = next(r for o in doc["objects"] if o["id"] == "probe" for r in o["access"]
                if r["principal"] == "runner")
    rule["required"] = ["execute", "read"]
    doc["objects"].append({
        "id": "probe_dep", "class": "provisioned", "kind": "file", "path": DEP,
        "sha256": module_facts(DEP, {DEP.lower(): (("KERNEL32.dll",), ())}).sha256,
        "access": _rules({p: ["execute", "read"] for p in ("runner", "sandbox_offline",
                                                            "sandbox_online")})})
    doc["images"].append({"object": "probe", "opened_by": "runner", "in_process_of": "provider",
                          "search": search})
    return doc


DEP = "C:\\zf\\tools\\dep.dll"
PLUGIN_FILES = {PROBE: (("KERNEL32.dll", "dep.dll"), ()), DEP: (("KERNEL32.dll",), ())}


def test_a_dependency_only_beside_a_module_loaded_by_name_does_not_resolve() -> None:
    """The standard search does not look in a loaded module's own directory
    for what it imports, so a declared module there resolves nothing."""
    assert _loading(_host(PLUGIN_FILES), _plugin_document("application")) == [
        ("MODULE_UNRESOLVED", "image probe as runner",
         f"dep.dll, which {PROBE} imports, is in none of C:\\zf\\codex, {SYSTEM}{SURE}")]


def test_a_search_of_the_images_own_directory_resolves_there_and_follows() -> None:
    doc = _plugin_document("image_directory")
    assert _loading(_host(PLUGIN_FILES), doc) == []
    files, _ = observe_closure(load_contract(doc), _host(PLUGIN_FILES))
    # Followed: the dependency's own imports were looked for.
    assert "C:\\zf\\tools\\kernel32.dll".lower() in files
    unresolved = {PROBE: (("KERNEL32.dll", "dep.dll"), ()), DEP: (("gone.dll",), ())}
    doc = _plugin_document("image_directory")
    next(o for o in doc["objects"] if o["id"] == "probe_dep")["sha256"] = module_facts(
        DEP, {DEP.lower(): (("gone.dll",), ())}).sha256
    findings = _loading(_host(unresolved), doc)
    assert ("MODULE_UNRESOLVED", "image probe as runner",
            f"gone.dll, which {DEP} imports, is in none of C:\\zf\\tools, C:\\zf\\codex, "
            f"{SYSTEM}, where its image_directory search is sure to look") in findings


def test_a_delayed_import_is_loaded_by_the_standard_search_whatever_loaded_its_importer(
        ) -> None:
    """The delay-load helper calls LoadLibrary when the import is first used,
    so the image's own directory is not searched for it, even under a search
    that loaded the image from there."""
    files = {PROBE: (("KERNEL32.dll",), ("dep.dll",)), DEP: (("KERNEL32.dll",), ())}
    assert _loading(_host(files), _plugin_document("image_directory")) == [
        ("MODULE_UNRESOLVED", "image probe as runner",
         f"dep.dll, which {PROBE} imports by delay, is in none of C:\\zf\\codex, {SYSTEM}"
         f"{SURE}")]


def test_what_a_delayed_import_brings_in_is_loaded_by_the_standard_search_too() -> None:
    """A module the probe loads by delay, beside the provider, statically
    imports one that lies only beside the probe: that load is the helper's
    LoadLibrary too, so it does not resolve."""
    lazy = "C:\\zf\\codex\\lazy.dll"
    tables = {lazy: (("dep.dll",), ()), DEP: (("KERNEL32.dll",), ()),
              PROBE: (("KERNEL32.dll",), ("lazy.dll",))}
    doc = _plugin_document("image_directory")
    doc["objects"].append(dict(
        next(o for o in doc["objects"] if o["id"] == "probe_dep"), id="probe_lazy",
        path=lazy, sha256=module_facts(lazy, {lazy.lower(): tables[lazy]}).sha256))
    # As their own processes, the probe's sandbox accounts do not find the
    # lazy module at all: it lies beside the provider, not beside the probe.
    elsewhere = (f"lazy.dll, which {PROBE} imports by delay, is in none of C:\\zf\\tools, "
                 f"{SYSTEM}{SURE}")
    assert sorted(_loading(_host(tables), doc)) == sorted([
        ("MODULE_UNRESOLVED", "image probe as runner",
         f"dep.dll, which {lazy} imports, is in none of C:\\zf\\codex, {SYSTEM}{SURE}"),
        ("MODULE_UNRESOLVED", "image probe as sandbox_offline", elsewhere),
        ("MODULE_UNRESOLVED", "image probe as sandbox_online", elsewhere)])


def test_a_name_imported_both_ways_is_loaded_with_its_importer() -> None:
    files = {PROBE: (("KERNEL32.dll", "dep.dll"), ("dep.dll",)), DEP: (("KERNEL32.dll",), ())}
    assert _loading(_host(files), _plugin_document("image_directory")) == []


def test_a_planted_module_beside_a_module_loaded_by_name_refuses_under_either_search() -> None:
    """The directory a recorded search passes by is still looked in: a module
    planted there refuses, though it would resolve nothing."""
    planted = "C:\\zf\\tools\\helper.dll"
    files = {PROBE: (("KERNEL32.dll", "helper.dll"), ()), planted: ((), ())}
    for search in ("application", "image_directory"):
        findings = _loading(_host(files), _plugin_document(search))
        assert ("MODULE_UNDECLARED", "image probe as runner",
                f"{planted}, which {PROBE} imports, is not one of the contract's files"
                ) in findings, search


def test_an_image_in_the_system_directory_is_itself_followed() -> None:
    doc = contract_document()
    shell = f"{SYSTEM}\\probe.exe"
    next(o for o in doc["objects"] if o["id"] == "probe")["path"] = shell
    files = {shell: (("missing.dll",), ())}
    c = load_contract(doc)
    look = _host(files, **{shell: ModuleFacts(
        exists=True, kind="file", sha256=c.object("probe").sha256, image=True, machine=AMD64,
        static=("missing.dll",), delayed=(), access={sid: READ_EXECUTE for sid in OPENERS})})
    unresolved = f"missing.dll, which {shell} imports, is in none of {SYSTEM}{SURE}"
    assert _loading(look, doc) == [
        ("MODULE_UNRESOLVED", "image probe as sandbox_offline", unresolved),
        ("MODULE_UNRESOLVED", "image probe as sandbox_online", unresolved)]


def test_a_module_that_imports_itself_or_its_importer_is_read_once() -> None:
    seen: list[str] = []
    base = _host({HELPER: (("helper.dll", "codex.exe"), ())})

    def counting(path: str) -> ModuleFacts:
        seen.append(path.lower())
        return base(path)

    observe_modules(contract(), counting)
    assert _loading(base) == []
    assert seen.count(HELPER.lower()) <= 3  # once followed, then found as a candidate


def test_the_closure_is_in_the_report() -> None:
    document = evaluate(contract(), passing_observation())["observation"]
    assert document["system_directory"] == SYSTEM
    codex = document["files"][CODEX.lower()]
    assert codex["image"] is True and codex["machine"] == AMD64
    assert codex["static"] == list(FILES[CODEX.lower()][0])
    assert codex["delayed"] == ["ole32.dll"]
    assert document["files"]["C:\\zf\\codex\\kernel32.dll".lower()]["exists"] is False
    assert document["api_sets"] == {SYNCH: True}

