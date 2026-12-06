"""The gated run as one flow: the order of its steps, what stops it, the close
that runs on every path once the cycle opened, and the state it records.

The launch core is the real one (`executor_launcher.launch`) on the launcher
tests' recording platform, and the Codex worker is the real one. The gate's
cycle is a recording fake: its acts are the gate's, and the flow names only
what it asks of them. One test binds the real handoff -- the stage, the import
and the static verification -- end to end."""

from __future__ import annotations

import functools
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from nornyx_forge import gate_handoff
from nornyx_forge.executor_contract import canonical_json, load_contract
from nornyx_forge.executor_launch import MAX_COMMAND_LINE, Secret
from nornyx_forge.executor_launcher import launch
from nornyx_forge.executor_preflight import REPORT_SCHEMA
from nornyx_forge.gated_flow import (
    ClosedCycle,
    GatedRun,
    Handoff,
    State,
    Step,
    run_gated,
)
from tests.test_executor_codex import ENV, KEY, _codex_document
from tests.test_executor_launcher import FakePlatform

PASSWORD = "runner-password-synthetic-flow-3"
WORKSPACE = "C:\\zr\\codex\\ws"
GOAL = "Add one test for the parser."
TOOLS = ("Read", "Edit", "Bash")
CYCLE = "c0123456789abcdef"
STAGE = "s0123456789abcdef"
RELEASE_DIGEST = "e" * 64


def _contract():
    return load_contract(_codex_document())


def _report(contract, **change) -> tuple[bytes, str]:
    """A preflight report `verify_report` accepts for `contract`: the bound
    bytes and their digest. The preflight's own judgement is tested in its
    module; here only the binding matters."""
    observation = {"host": "synthetic"}
    report = {"schema": REPORT_SCHEMA, "contract_sha256": contract.sha256,
              "observation": observation,
              "observation_sha256": hashlib.sha256(canonical_json(observation)).hexdigest(),
              "verdict": "pass", "findings": []}
    report.update(change)
    data = canonical_json(report)
    return data, hashlib.sha256(data).hexdigest()


class FakeCycle:
    """The gate's cycle acts, recorded. `open_error` or `close_error` makes
    that act raise; `cycle_id` is what open returns."""

    def __init__(self, *, open_error=None, close_error=None, cycle_id=CYCLE,
                 closed: ClosedCycle | None = None):
        self.calls: list[tuple[str, dict]] = []
        self.open_error, self.close_error = open_error, close_error
        self.cycle_id = cycle_id
        self.closed = closed or ClosedCycle(Path("release") / CYCLE, RELEASE_DIGEST)

    @property
    def names(self) -> list[str]:
        return [name for name, _ in self.calls]

    def open(self, **kwargs):
        self.calls.append(("open", kwargs))
        if self.open_error:
            raise self.open_error
        return self.cycle_id

    def close(self, cycle_id):
        self.calls.append(("close", {"cycle_id": cycle_id}))
        if self.close_error:
            raise self.close_error
        return self.closed


class FakeHandoff:
    """The handoff's three steps, recorded, each returning what it is told."""

    def __init__(self, *, stage=None, imported=None, verified=None):
        self.calls: list[tuple[str, tuple]] = []
        self.staged = stage or SimpleNamespace(state="WRITTEN", stage=STAGE,
                                               manifest_digest="a" * 64, reasons=())
        self.imported = imported or SimpleNamespace(state="COMPLETE", record_digest="b" * 64,
                                                    reasons=())
        self.verified = verified or SimpleNamespace(passed=True, findings=())

    def bound(self) -> Handoff:
        def stage():
            self.calls.append(("stage", ()))
            if isinstance(self.staged, BaseException):
                raise self.staged
            return self.staged

        def import_release(release, cycle_id, digest):
            self.calls.append(("import", (release, cycle_id, digest)))
            return self.imported

        def verify():
            self.calls.append(("verify", ()))
            return self.verified

        return Handoff(stage=stage, import_release=import_release, verify=verify)

    @property
    def names(self) -> list[str]:
        return [name for name, _ in self.calls]


def _spec(platform: FakePlatform, contract=None, **change) -> GatedRun:
    contract = contract or _contract()
    report, digest = _report(contract)
    kwargs = dict(
        contract=contract, preflight_report=report, preflight_sha256=digest,
        role="builder", goal=GOAL, allowed_tools=TOOLS, runner="runner", image="provider",
        workspace="workspace", home="run_home",
        environment={**ENV, "PROVIDER_KEY": Secret(KEY)},
        start=functools.partial(launch, account="runner-account", password=Secret(PASSWORD),
                                platform=platform))
    kwargs.update(change)
    return GatedRun(**kwargs)


def _flow(platform=None, cycle=None, handoff=None, **change):
    platform = platform or FakePlatform()
    cycle = cycle or FakeCycle()
    handoff = handoff or FakeHandoff()
    record = run_gated(_spec(platform, **change), cycle=cycle, handoff=handoff.bound())
    return record, platform, cycle, handoff


def _steps(record) -> list[tuple[str, bool]]:
    return [(s.step.value, s.ok) for s in record.steps]


# --- the passing path --------------------------------------------------------------

def test_a_run_that_succeeds_is_imported_and_verified_static_and_called_nothing_more():
    record, platform, cycle, handoff = _flow()
    assert record.state is State.VERIFIED_STATIC
    assert _steps(record) == [(s.value, True) for s in Step]
    assert cycle.names == ["open", "close"] and handoff.names == ["stage", "import", "verify"]
    assert not record.cycle_open
    verify = [s for s in record.steps if s.step is Step.VERIFY][0]
    assert "tests were not run" in verify.detail


def test_the_cycle_opens_for_the_written_stage_bound_to_both_digests():
    record, _, cycle, _ = _flow()
    (_, opened), _ = cycle.calls
    assert opened == {"role": "builder", "stage": STAGE, "stage_manifest_sha256": "a" * 64,
                      "preflight_sha256": record.preflight_sha256}


def test_the_cycles_id_is_the_runs_id_and_the_run_is_in_the_contracts_workspace():
    _, platform, _, _ = _flow()
    (args,) = [a for n, a in platform.calls if n == "create_suspended"]
    plan = args[1]
    assert plan.run_id == CYCLE
    assert plan.working_directory == WORKSPACE


def test_the_release_the_gate_cites_is_the_one_imported():
    record, _, _, handoff = _flow()
    (_, (release, cycle_id, digest)), = [c for c in handoff.calls if c[0] == "import"]
    assert (release, cycle_id, digest) == (Path("release") / CYCLE, CYCLE, RELEASE_DIGEST)
    assert record.release_manifest_sha256 == RELEASE_DIGEST
    assert record.import_record_sha256 == "b" * 64


def test_the_record_carries_the_launch_record_and_no_secret():
    record, *_ = _flow()
    document = record.as_document()
    assert document["state"] == "verified_static" and document["cycle_open"] is False
    assert document["launch_record"]["outcome"] == "exited"
    text = json.dumps(document)
    assert PASSWORD not in text and KEY not in text


# --- what stops the flow before the cycle opens ------------------------------------

@pytest.mark.parametrize("label, change", [
    ("another digest", {"preflight_sha256": "0" * 64}),
    ("another contract", {"contract_sha256": "1" * 64}),
    ("a refused host", {"verdict": "refused", "findings": [{"code": "X"}]}),
])
def test_a_report_that_is_not_the_bound_pass_refuses_before_anything_is_written(label, change):
    contract = _contract()
    if "preflight_sha256" in change:
        report, _ = _report(contract)
        extra = {"preflight_report": report, "preflight_sha256": change["preflight_sha256"]}
    else:
        report, digest = _report(contract, **change)
        extra = {"preflight_report": report, "preflight_sha256": digest}
    record, platform, cycle, handoff = _flow(contract=contract, **extra)
    assert record.state is State.REFUSED, label
    assert _steps(record) == [("preflight", False)]
    assert handoff.calls == [] and cycle.calls == [] and platform.calls == []


@pytest.mark.parametrize("field, value", [("workspace", "node"), ("home", "absent")])
def test_a_workspace_or_home_that_is_not_a_run_directory_refuses_before_the_stage(field, value):
    record, platform, cycle, handoff = _flow(**{field: value})
    assert record.state is State.REFUSED
    assert "not a run directory of the contract" in record.steps[0].detail
    assert handoff.calls == [] and cycle.calls == [] and platform.calls == []


@pytest.mark.parametrize("staged", [
    SimpleNamespace(state="REFUSED", stage=None, manifest_digest=None,
                    reasons=("the role's input zone is not empty",)),
    SimpleNamespace(state="REJECTED", stage=STAGE, manifest_digest=None,
                    reasons=("read-back differed",)),
    OSError(28, "No space left on device"),
])
def test_a_stage_that_was_not_written_stops_the_flow_before_the_cycle(staged):
    record, platform, cycle, _ = _flow(handoff=FakeHandoff(stage=staged))
    assert record.state is State.REFUSED
    assert _steps(record) == [("preflight", True), ("stage", False)]
    assert cycle.calls == [] and platform.calls == []


@pytest.mark.parametrize("cycle", [
    FakeCycle(open_error=RuntimeError("the previous cycle is not final")),
    FakeCycle(cycle_id=""),
    FakeCycle(cycle_id=None),
])
def test_a_cycle_that_does_not_open_starts_no_run_and_is_not_closed(cycle):
    record, platform, cycle, handoff = _flow(cycle=cycle)
    assert record.state is State.OPEN_FAILED
    assert cycle.names == ["open"] and platform.calls == []
    assert handoff.names == ["stage"] and not record.cycle_open


# --- once the cycle opened, it is closed on every path ------------------------------

def test_a_run_that_fails_is_closed_and_not_imported():
    record, platform, cycle, handoff = _flow(platform=FakePlatform(exit_code=1))
    assert record.state is State.RUN_FAILED
    assert cycle.names == ["open", "close"] and handoff.names == ["stage"]
    assert record.run_returncode == 1


def test_a_plan_the_contract_refuses_after_the_cycle_opened_still_closes_it():
    record, platform, cycle, handoff = _flow(goal="g" * MAX_COMMAND_LINE)
    assert record.state is State.RUN_FAILED
    assert platform.calls == [] and cycle.names == ["open", "close"]
    assert handoff.names == ["stage"]


def test_a_start_that_raises_is_a_failed_run_and_the_cycle_closes():
    def start(plan):
        raise RuntimeError("the platform broke")

    record, _, cycle, handoff = _flow(start=start)
    assert record.state is State.RUN_FAILED
    assert ("run", False) in _steps(record) and cycle.names == ["open", "close"]
    assert handoff.names == ["stage"]


def test_an_interrupt_during_the_run_still_closes_the_cycle_and_is_raised():
    def start(plan):
        raise KeyboardInterrupt

    cycle = FakeCycle()
    with pytest.raises(KeyboardInterrupt):
        run_gated(_spec(FakePlatform(), start=start), cycle=cycle,
                  handoff=FakeHandoff().bound())
    assert cycle.names == ["open", "close"]


@pytest.mark.parametrize("exit_code", [0, 1])
def test_a_close_that_fails_leaves_the_cycle_open_and_nothing_is_imported(exit_code):
    record, _, cycle, handoff = _flow(platform=FakePlatform(exit_code=exit_code),
                                      cycle=FakeCycle(close_error=OSError(5, "denied")))
    assert record.state is State.CYCLE_LEFT_OPEN and record.cycle_open
    assert record.as_document()["cycle_open"] is True
    assert handoff.names == ["stage"]
    assert record.release_manifest_sha256 is None


# --- after the close ----------------------------------------------------------------

@pytest.mark.parametrize("imported", [
    SimpleNamespace(state="REFUSED", record_digest=None,
                    reasons=("a credential pattern was found",)),
    SimpleNamespace(state="INCOMPLETE", record_digest=None, reasons=("read-back differed",)),
])
def test_a_release_that_is_not_imported_complete_is_not_verified(imported):
    record, _, _, handoff = _flow(handoff=FakeHandoff(imported=imported))
    assert record.state is State.IMPORT_REFUSED
    assert handoff.names == ["stage", "import"]
    assert record.import_record_sha256 is None


def test_a_static_gate_that_fails_is_recorded_with_its_findings():
    verified = SimpleNamespace(passed=False, findings=("ruff: F401 unused import",))
    record, *_ = _flow(handoff=FakeHandoff(verified=verified))
    assert record.state is State.STATIC_FAILED
    assert record.findings == ("ruff: F401 unused import",)


# --- the real handoff, end to end ---------------------------------------------------

def test_the_real_stage_import_and_static_verification_run_in_the_flows_order(tmp_path):
    from tests.test_gate_handoff import _application, _layout, _stage_dirs, build_release

    workspace, zone, records = _stage_dirs(tmp_path / "forge")
    destination = tmp_path / "verify" / CYCLE
    destination.parent.mkdir()
    files = _application()
    release, digest = build_release(tmp_path, files, cycle=CYCLE)
    handoff = Handoff(
        stage=functools.partial(gate_handoff.stage_inputs, workspace, zone, records,
                                role="codex"),
        import_release=lambda where, cycle_id, cited: gate_handoff.import_release(
            where, destination, cycle_id=cycle_id, layout=_layout(),
            expected_manifest_sha256=cited),
        verify=lambda: gate_handoff.verify_import_static(destination))
    cycle = FakeCycle(closed=ClosedCycle(release, digest))

    record = run_gated(_spec(FakePlatform(), role="codex"), cycle=cycle, handoff=handoff)
    assert record.state is State.VERIFIED_STATIC, record.as_document()
    (_, opened), _ = cycle.calls
    assert opened["role"] == "codex" and (zone / opened["stage"]).is_dir()
    assert files["BRD.md"] == (zone / opened["stage"] / "BRD.md").read_bytes()
    assert record.release_manifest_sha256 == digest
