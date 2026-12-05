"""The executor contract: its shape, its rules, and its digest.

Held here: an elevated-sandbox contract and a gate-only contract are
admitted; every rule refuses on its own with its own reason; every reason in
a document is reported, not the first; and the digest is the canonical JSON's
SHA-256, so any change to a document changes it.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from typing import Any

import pytest
from executor_fixtures import ADMINISTRATORS, ANCESTORS, contract_document, gate_only_document

from nornyx_forge.executor_contract import (
    ContractRefused,
    DesktopPolicy,
    Kind,
    Role,
    Search,
    Session,
    StateClass,
    ancestors,
    canonical_json,
    load_contract,
)
from nornyx_forge.governed_run_acceptance import Backend


def test_an_elevated_sandbox_contract_is_admitted_as_written() -> None:
    c = load_contract(contract_document())
    assert c.backend is Backend.CODEX_ELEVATED
    assert c.desktop_policy is DesktopPolicy.PER_RUN_DESKTOP_IN_INTERACTIVE_STATION
    assert (c.launch_context.session, c.launch_context.elevated) == (Session.SERVICE, True)
    assert [p.role for p in c.principals] == [Role.ADMINISTRATIVE, Role.RUNNER, Role.SANDBOX,
                                              Role.SANDBOX, Role.SANDBOX_GROUP]
    assert c.administrative.id == "admin"
    seed = next(o for o in c.objects if o.id == "seed_config")
    assert (seed.state, seed.kind) == (StateClass.SEALED, Kind.FILE)
    assert all("read" in rule.forbidden for rule in seed.access)
    assert c.services_absent == ("CodexSandboxProvisioning",)
    assert "PATH" in c.environment_names
    assert [(i.object, i.opened_by, i.in_process_of, i.search) for i in c.images] == [
        ("provider", "runner", None, Search.APPLICATION),
        ("probe", "sandbox_offline", None, Search.APPLICATION),
        ("probe", "sandbox_online", None, Search.APPLICATION)]
    assert c.object("probe").path.endswith("probe.exe")


def test_a_module_loaded_by_name_names_the_image_whose_process_loads_it() -> None:
    doc = contract_document()
    for search in Search:
        doc["images"] = doc["images"][:3] + [{
            "object": "provider_helper", "opened_by": "runner", "in_process_of": "provider",
            "search": search.value}]
        image = load_contract(doc).images[-1]
        assert (image.object, image.opened_by, image.in_process_of, image.search) == (
            "provider_helper", "runner", "provider", search)


def test_a_gate_only_contract_needs_no_sandbox_principal_and_no_service() -> None:
    c = load_contract(gate_only_document())
    assert c.backend is Backend.GATE_PRINCIPAL_ONLY
    assert {p.role for p in c.principals} == {Role.ADMINISTRATIVE, Role.RUNNER}
    assert c.services_absent == ()
    assert [i.opened_by for i in c.images] == ["runner"]


def test_the_digest_is_the_canonical_json_sha256() -> None:
    doc = contract_document()
    assert load_contract(doc).sha256 == hashlib.sha256(
        json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    assert canonical_json({"b": 1, "a": [2]}) == b'{"a":[2],"b":1}'


def test_any_change_to_the_document_changes_the_digest() -> None:
    before = load_contract(contract_document()).sha256
    doc = contract_document()
    doc["environment"]["names"].append("COMSPEC")
    assert load_contract(doc).sha256 != before


def _principal(doc: dict[str, Any], pid: str) -> dict[str, Any]:
    return next(p for p in doc["principals"] if p["id"] == pid)


def _object(doc: dict[str, Any], oid: str) -> dict[str, Any]:
    return next(o for o in doc["objects"] if o["id"] == oid)


def _rule(doc: dict[str, Any], oid: str, pid: str) -> dict[str, Any]:
    return next(r for r in _object(doc, oid)["access"] if r["principal"] == pid)


def _drop_rule(doc: dict[str, Any], oid: str, pid: str) -> None:
    obj = _object(doc, oid)
    obj["access"] = [r for r in obj["access"] if r["principal"] != pid]


Edit = Callable[[dict[str, Any]], Any]

REFUSALS: list[tuple[str, Edit, str]] = [
    ("unknown key", lambda d: d.update(extra=1), "unknown key 'extra'"),
    ("missing key", lambda d: d.pop("desktop_policy"), "missing key 'desktop_policy'"),
    # A first-version document names no images, so it is not admitted as
    # this version under another label.
    ("earlier schema", lambda d: d.update(schema="nornyx.forge.executor_contract.v1"),
     "schema: must be"),
    ("no images", lambda d: d.update(images=[]), "images: must be a non-empty list"),
    ("images not a list", lambda d: d.update(images={}), "images: must be a non-empty list"),
    ("image with an unknown key", lambda d: d["images"][0].update(args=[]),
     "unknown key 'args'"),
    ("image without its process key", lambda d: d["images"][0].pop("in_process_of"),
     "missing key 'in_process_of'"),
    ("image without its search", lambda d: d["images"][0].pop("search"),
     "missing key 'search'"),
    ("image with an unknown search", lambda d: d["images"][0].update(search="path"),
     "images[0].search: 'path' is not one of 'application', 'image_directory'"),
    ("executable that names its own directory",
     lambda d: d["images"][0].update(search="image_directory"),
     "images[0].search: an executable's own directory is its process's application "
     "directory"),
    ("image of an unknown object", lambda d: d["images"][0].update(object="nothing"),
     "'nothing' is not an object of this contract"),
    ("image of a directory", lambda d: d["images"][0].update(object="tools"),
     "'tools' is not a provisioned file"),
    ("image of a sealed seed", lambda d: d["images"][0].update(object="seed_config"),
     "'seed_config' is not a provisioned file"),
    ("image opened by the administrative principal",
     lambda d: d["images"][0].update(opened_by="admin"),
     "'admin' is not a runner or sandbox account"),
    ("image opened by the sandbox group",
     lambda d: d["images"][1].update(opened_by="sandbox_group"),
     "'sandbox_group' is not a runner or sandbox account"),
    ("image opened by an unknown principal",
     lambda d: d["images"][0].update(opened_by="nobody"),
     "'nobody' is not a runner or sandbox account"),
    ("image its opener may not execute",
     lambda d: _rule(d, "provider", "runner").update(required=["read"]),
     "'provider' must require read and execute for 'runner'"),
    ("image its opener may not read",
     lambda d: _rule(d, "probe", "sandbox_online").update(required=["execute"]),
     "'probe' must require read and execute for 'sandbox_online'"),
    ("one image and opener twice", lambda d: d["images"].append(dict(d["images"][0])),
     "'provider' opened by 'runner' is listed twice"),
    ("loaded into a process that is no image",
     lambda d: d["images"].append({"object": "provider_helper", "opened_by": "runner",
                                   "in_process_of": "gate", "search": "application"}),
     "'gate' is not an image 'runner' opens as its own process's executable"),
    ("loaded into another account's process",
     lambda d: d["images"][1].update(in_process_of="provider"),
     "'provider' is not an image 'sandbox_offline' opens"),
    ("loaded into a process that is itself loaded",
     lambda d: d["images"].extend([
         {"object": "provider_helper", "opened_by": "runner", "in_process_of": "provider",
          "search": "application"},
         {"object": "gate", "opened_by": "runner", "in_process_of": "provider_helper",
          "search": "application"}])
     or _rule(d, "gate", "runner").update(required=["execute", "read"]),
     "'provider_helper' is not an image 'runner' opens as its own process's executable"),
    ("elevated sandbox with no image a sandbox account opens",
     lambda d: d.update(images=d["images"][:1]),
     "a sandbox account must open at least one image"),
    ("unknown backend", lambda d: d.update(backend="codex_mxc"), "backend: 'codex_mxc'"),
    ("unknown desktop policy", lambda d: d.update(desktop_policy="default"),
     "desktop_policy: 'default'"),
    ("session as a number", lambda d: d["launch_context"].update(session=0),
     "launch_context.session"),
    ("elevation as a number", lambda d: d["launch_context"].update(elevated=1),
     "launch_context.elevated: must be true or false"),
    ("no principals", lambda d: d.update(principals=[]), "principals: must be a non-empty"),
    ("two administrative principals",
     lambda d: _principal(d, "runner").update(role="administrative"),
     "exactly one administrative"),
    ("no runner",
     lambda d: d.update(principals=[p for p in d["principals"] if p["role"] != "runner"]),
     "at least one runner"),
    ("elevated without a sandbox account",
     lambda d: d.update(principals=[p for p in d["principals"] if p["role"] != "sandbox"]),
     "needs a sandbox principal"),
    ("elevated without the sandbox group",
     lambda d: d.update(principals=[p for p in d["principals"] if p["role"] != "sandbox_group"]),
     "needs a sandbox_group principal"),
    ("elevated with no service named absent", lambda d: d.update(services_absent=[]),
     "provisioning service named as absent"),
    ("enabled as a number", lambda d: _principal(d, "runner").update(enabled=1),
     "enabled: must be true or false"),
    ("malformed SID", lambda d: _principal(d, "runner").update(sid="S-1-5-21-x"),
     "is not of the required form"),
    ("SID named twice",
     lambda d: _principal(d, "runner").update(sid=_principal(d, "admin")["sid"]),
     "names a SID another principal names"),
    ("id named twice", lambda d: _principal(d, "sandbox_online").update(id="sandbox_offline"),
     "'sandbox_offline' is listed twice"),
    ("unknown logon right",
     lambda d: _principal(d, "runner")["rights_held"].append("SeTcbPrivilege"),
     "'SeTcbPrivilege' is not a known name"),
    ("right held and absent",
     lambda d: _principal(d, "runner")["rights_absent"].append("SeBatchLogonRight"),
     "SeBatchLogonRight is both held and absent"),
    ("group required and forbidden",
     lambda d: _principal(d, "runner")["member_of"].append(ADMINISTRATORS),
     "is both a required and a forbidden group"),
    ("runner without the batch denial named absent",
     lambda d: _principal(d, "runner")["rights_absent"].remove("SeDenyBatchLogonRight"),
     "holds SeBatchLogonRight, so must name SeDenyBatchLogonRight as absent"),
    ("a held right without its denial named absent",
     lambda d: _principal(d, "sandbox_online")["rights_absent"].remove(
         "SeDenyInteractiveLogonRight"),
     "holds SeInteractiveLogonRight, so must name SeDenyInteractiveLogonRight"),
    ("runner without the batch right",
     lambda d: _principal(d, "runner").update(rights_held=[]),
     "a runner must hold SeBatchLogonRight"),
    ("sandbox account without the interactive right",
     lambda d: _principal(d, "sandbox_online")["rights_held"].remove("SeInteractiveLogonRight"),
     "a sandbox account must hold SeInteractiveLogonRight"),
    ("sandbox without one denial",
     lambda d: _principal(d, "sandbox_online")["rights_held"].remove("SeDenyNetworkLogonRight"),
     "must hold SeDenyNetworkLogonRight"),
    ("sandbox account outside the sandbox group",
     lambda d: _principal(d, "sandbox_online").update(member_of=["S-1-5-32-545"]),
     "must be a member of the sandbox group"),
    ("one service named twice in two cases",
     lambda d: d["services_absent"].append("codexsandboxprovisioning"), "are one service"),
    ("Administrators not forbidden",
     lambda d: _principal(d, "sandbox_offline").update(not_member_of=[]),
     "must name Administrators"),
    ("no objects", lambda d: d.update(objects=[]), "objects: must be a non-empty"),
    ("unknown state class", lambda d: _object(d, "gate").update({"class": "cached"}),
     "'cached' is not one of"),
    ("persistent object with no rule for a principal",
     lambda d: _drop_rule(d, "gate", "sandbox_online"),
     "has no access rule for 'sandbox_online'"),
    ("persistent object writable",
     lambda d: _rule(d, "forge_zone", "runner")["forbidden"].remove("write"),
     "must forbid write to 'runner'"),
    ("persistent object whose permissions may change",
     lambda d: _rule(d, "gate", "runner")["forbidden"].remove("change_permissions"),
     "must forbid change_permissions"),
    ("sealed seed readable",
     lambda d: _rule(d, "seed_config", "runner")["forbidden"].remove("read"),
     "must forbid read to 'runner'"),
    ("sealed seed that is a directory",
     lambda d: _object(d, "seed_config").update(kind="directory", sha256=None),
     "a sealed seed is a file"),
    ("persistent file without its digest", lambda d: _object(d, "gate").update(sha256=None),
     "a persistent file must carry its sha256"),
    ("directory with a digest", lambda d: _object(d, "tools").update(sha256="4" * 64),
     "a directory has no sha256"),
    ("malformed digest", lambda d: _object(d, "gate").update(sha256="ABC"),
     "is not of the required form"),
    ("run object with a rule",
     lambda d: _object(d, "run_home")["access"].append(
         {"principal": "runner", "required": [], "forbidden": ["write"]}),
     "a run object must exist only during a run"),
    ("run object with a digest",
     lambda d: _object(d, "run_home").update(kind="file", sha256="4" * 64),
     "a run object must exist only during a run"),
    ("rule for an unknown principal",
     lambda d: _object(d, "tools")["access"].append(
         {"principal": "stranger", "required": [], "forbidden": []}),
     "'stranger' is not a principal of this contract"),
    ("two rules for one principal",
     lambda d: _object(d, "tools")["access"].append(dict(_rule(d, "tools", "runner"))),
     "'runner' has a second rule here"),
    ("unknown access name", lambda d: _rule(d, "tools", "runner")["required"].append("list"),
     "'list' is not a known name"),
    ("access required and forbidden",
     lambda d: _rule(d, "tools", "runner")["forbidden"].append("read"),
     "'read' is both required and forbidden"),
    ("relative path", lambda d: _object(d, "tools").update(path="zf\\tools"),
     "must be an absolute path"),
    ("forward slash", lambda d: _object(d, "tools").update(path="C:/zf/tools"),
     "single backslashes"),
    ("device path", lambda d: _object(d, "tools").update(path="\\\\?\\C:\\zf\\tools"),
     "must be an absolute path"),
    ("dot-dot component", lambda d: _object(d, "tools").update(path="C:\\zf\\..\\tools"),
     "'..' component"),
    ("doubled separator", lambda d: _object(d, "tools").update(path="C:\\zf\\\\tools"),
     "an empty, '.' or '..' component"),
    ("trailing dot", lambda d: _object(d, "tools").update(path="C:\\zf\\tools."),
     "ending in a dot or a space"),
    ("one path in two letter cases", lambda d: _object(d, "tools").update(path="C:\\ZF"),
     "names the path"),
    ("proxy in the environment", lambda d: d["environment"]["names"].append("HTTPS_PROXY"),
     "is a proxy variable"),
    ("one environment name twice in two cases",
     lambda d: d["environment"]["names"].append("Path"), "are one name"),
    ("malformed environment name", lambda d: d["environment"]["names"].append("A=B"),
     "is not of the required form"),
    ("environment names not a list", lambda d: d["environment"].update(names="PATH"),
     "environment.names: must be a list"),
]


@pytest.mark.parametrize("edit, reason", [(e, r) for _, e, r in REFUSALS],
                         ids=[name for name, _, _ in REFUSALS])
def test_each_rule_refuses_on_its_own_with_its_reason(edit: Edit, reason: str) -> None:
    doc = contract_document()
    load_contract(doc)  # the unedited document is admitted
    edit(doc)
    with pytest.raises(ContractRefused) as refused:
        load_contract(doc)
    assert any(reason in problem for problem in refused.value.problems), refused.value.problems


def test_a_gate_only_contract_may_not_carry_a_sandbox_principal() -> None:
    doc = gate_only_document()
    doc["principals"].append({
        "id": "sandbox_offline", "role": "sandbox", "sid": "S-1-5-21-1-2-3-9",
        "enabled": True, "member_of": [], "not_member_of": [ADMINISTRATORS],
        "rights_held": [], "rights_absent": []})
    with pytest.raises(ContractRefused, match="belongs only to Codex's elevated sandbox"):
        load_contract(doc)


def test_the_ancestors_of_a_path_run_from_its_parent_to_its_drive_root() -> None:
    b = "\\"
    assert ancestors(f"C:{b}a{b}b{b}c.txt") == (f"C:{b}a{b}b", f"C:{b}a", f"C:{b}")
    assert ancestors(f"D:{b}a") == (f"D:{b}",)
    assert ancestors(f"C:{b}") == ()


def test_every_directory_above_a_persistent_object_is_a_protected_ancestor() -> None:
    c = load_contract(contract_document())
    # The run home's own parents are not listed: a run object is judged by
    # its absence, not by who could remove it.
    assert c.protected_ancestors == ANCESTORS


def test_one_ancestor_in_two_letter_cases_is_listed_once_as_first_spelled() -> None:
    doc = contract_document()
    _object(doc, "tools")["path"] = "C:\\ZF\\tools"
    paths = load_contract(doc).protected_ancestors
    assert [p.lower() for p in paths] == [p.lower() for p in ANCESTORS]
    assert "C:\\zf" in paths and "C:\\ZF" not in paths


def test_every_problem_is_reported_not_only_the_first() -> None:
    doc = contract_document()
    doc["environment"]["names"].append("http_proxy")
    _object(doc, "gate")["sha256"] = None
    _principal(doc, "runner")["rights_held"] = []
    with pytest.raises(ContractRefused) as refused:
        load_contract(doc)
    problems = refused.value.problems
    assert len(problems) == 3, problems
    assert str(refused.value) == "; ".join(problems)


@pytest.mark.parametrize("document", [None, [], "contract", 7])
def test_a_document_that_is_not_an_object_is_refused(document: Any) -> None:
    with pytest.raises(ContractRefused, match="contract: must be an object"):
        load_contract(document)
