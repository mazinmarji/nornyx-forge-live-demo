"""The gated run as one flow: preflight, stage, open the cycle, run, close the
cycle, import, verify -- each step recorded, and the furthest state reached
named for what it is.

WHAT THIS IS. The order of one governed Codex run, and its record. Every step
is a call to something the flow is given; the flow decides only what runs
after what, what stops the flow, and what the record says. It starts no
process, opens no file and reads no host itself.

THE STEPS, IN ORDER:
  1. preflight  The preflight report the caller supplies must be the one bound
                by its digest, about this contract, and a pass
                (`executor_preflight.verify_report`). Otherwise the flow
                stops before anything is written.
  2. stage      The handoff writes the role's input stage. Anything but a
                written stage stops the flow; a stage rejected after its
                intent was recorded stays where it is, as `stage_inputs`
                leaves it.
  3. open       The cycle is asked to open one cycle for that stage, bound to
                the stage manifest's digest and the preflight report's digest,
                and returns the cycle's id. A refusal or a failure stops the
                flow: no run is started. What the gate made before it failed
                is the gate's to report, so the flow says the opening failed
                and claims nothing about the host.
  4. run        The Codex worker's contract path (`CodexWorker` with a
                `ContractLaunch`): the contract's run workspace and home, the
                cycle's id as the run's id, and the `start` the caller
                supplies. A worker that raises is recorded as a failed run.
  5. close      Once the cycle opened, ALWAYS, whatever the run did, before
                anything is imported: the gate ends the run's processes, holds
                what the run wrote, ends the run's credential and releases. A
                close that fails leaves the cycle OPEN: nothing is imported,
                and the gate refuses its next run until the cycle is closed.
  6. import     Only the release of a run that succeeded, and only through the
                handoff's import, which refuses anything incomplete or
                carrying a credential pattern.
  7. verify     The trusted verifier in its static-only mode over the import.

THE STATES ARE HONEST. The record names the furthest state reached and never a
better one:
  refused          stopped before the cycle opened; no run was started
  open_failed      the cycle could not be opened; no run was started, and the
                   gate's own record says what it made
  cycle_left_open  the cycle opened and could not be closed; nothing imported
  run_failed       the cycle closed, and the run did not succeed; its release
                   is not imported
  import_refused   the run succeeded and its release was not imported
  static_failed    imported, and a static gate failed
  verified_static  imported, and every static gate passed

`verified_static` is the furthest. It is NOT an acceptance: the produced code's
tests were not run, and the static-only verifier's test gate fails by
construction. Issuing the produced-application manifest is a separate step.

WHAT IS SUPPLIED, AND WHY. The handoff (`gate_handoff`) and the launch core
(`executor_launcher`) are application modules, as this one is, and an
application module may not depend on another; so their functions reach the
flow as callables its caller binds, as the worker's `start` already does. The
cycle's acts are the gate's: the flow names only what it asks of them
(`RunCycle`) and holds no credential, no account and no password.

WHAT THIS DOES NOT DO. Authorize a run, provision anything, decide how the
gate opens or closes a cycle, read or invalidate the run's credential, or
claim that any provider is confined or eligible.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

from nornyx_forge.codex_worker import CodexWorker, ContractLaunch
from nornyx_forge.executor_contract import ExecutorContract, Kind, StateClass
from nornyx_forge.executor_launch import LaunchPlan, Secret
from nornyx_forge.executor_preflight import ReportRefused, verify_report

SCHEMA = "nornyx.forge.gated_flow_record.v1"


class State(str, Enum):
    REFUSED = "refused"
    OPEN_FAILED = "open_failed"
    CYCLE_LEFT_OPEN = "cycle_left_open"
    RUN_FAILED = "run_failed"
    IMPORT_REFUSED = "import_refused"
    STATIC_FAILED = "static_failed"
    VERIFIED_STATIC = "verified_static"


class Step(str, Enum):
    PREFLIGHT = "preflight"
    STAGE = "stage"
    OPEN = "open"
    RUN = "run"
    CLOSE = "close"
    IMPORT = "import"
    VERIFY = "verify"


@dataclass(frozen=True)
class ClosedCycle:
    """What the gate reports after a cycle closed: where it released the
    run's output, and the SHA-256 of the release manifest it cites."""

    release: Path
    manifest_sha256: str


class RunCycle(Protocol):
    """The gate's cycle acts, as the flow asks for them. Each raises when it
    does not do what it is asked; a raised close means the cycle is open."""

    def open(self, *, role: str, stage: str, stage_manifest_sha256: str,
             preflight_sha256: str) -> str: ...

    def close(self, cycle_id: str) -> ClosedCycle: ...


@dataclass(frozen=True)
class Handoff:
    """Forge's side of the gate's boundary, bound by the caller.

    `stage()` returns an outcome with `state` ("WRITTEN" when written),
    `stage`, `manifest_digest` and `reasons`; `import_release(release,
    cycle_id, manifest_sha256)` one with `state` ("COMPLETE" when imported),
    `record_digest` and `reasons`; `verify()` one with `passed` and
    `findings`. These are `gate_handoff`'s outcomes."""

    stage: Callable[[], Any]
    import_release: Callable[[Path, str, str], Any]
    verify: Callable[[], Any]


@dataclass(frozen=True)
class GatedRun:
    """One governed Codex run's inputs. `workspace` and `home` are the ids of
    two run directories of the contract; `start` is the launch core bound to
    the run's platform and the runner's logon."""

    contract: ExecutorContract
    preflight_report: bytes
    preflight_sha256: str
    role: str
    goal: str
    allowed_tools: tuple[str, ...]
    runner: str
    image: str
    workspace: str
    home: str
    environment: Mapping[str, str | Secret]
    start: Callable[[LaunchPlan], Any]
    bootstrap: str | None = None
    timeout_seconds: int = 3600


@dataclass(frozen=True)
class StepRecord:
    step: Step
    ok: bool
    detail: str


@dataclass(frozen=True)
class FlowRecord:
    state: State
    steps: tuple[StepRecord, ...]
    contract_sha256: str
    preflight_sha256: str
    stage: str | None = None
    stage_manifest_sha256: str | None = None
    cycle_id: str | None = None
    release_manifest_sha256: str | None = None
    import_record_sha256: str | None = None
    run_returncode: int | None = None
    launch_record: dict[str, Any] | None = None
    findings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def cycle_open(self) -> bool:
        """True when the cycle opened and was not closed."""
        return self.state is State.CYCLE_LEFT_OPEN

    def as_document(self) -> dict[str, Any]:
        """The record as data. It holds no secret: the launch record already
        withholds every secret of the plan, and no step's detail carries one."""
        return {
            "schema": SCHEMA,
            "state": self.state.value,
            "steps": [{"step": s.step.value, "ok": s.ok, "detail": s.detail}
                      for s in self.steps],
            "contract_sha256": self.contract_sha256,
            "preflight_sha256": self.preflight_sha256,
            "stage": self.stage,
            "stage_manifest_sha256": self.stage_manifest_sha256,
            "cycle_id": self.cycle_id,
            "cycle_open": self.cycle_open,
            "release_manifest_sha256": self.release_manifest_sha256,
            "import_record_sha256": self.import_record_sha256,
            "run_returncode": self.run_returncode,
            "launch_record": self.launch_record,
            "findings": list(self.findings),
        }


def _error(error: BaseException) -> str:
    return f"{type(error).__name__}: {error}"


def _run_directory(contract: ExecutorContract, object_id: str) -> str | None:
    """The path of a run directory of the contract, or None."""
    found = next((o for o in contract.objects if o.id == object_id), None)
    if found is None or found.state is not StateClass.RUN or found.kind is not Kind.DIRECTORY:
        return None
    return found.path


def run_gated(spec: GatedRun, *, cycle: RunCycle, handoff: Handoff) -> FlowRecord:
    """Carry one governed Codex run through the flow, and record it."""
    steps: list[StepRecord] = []
    facts: dict[str, Any] = {"contract_sha256": spec.contract.sha256,
                             "preflight_sha256": spec.preflight_sha256}

    def record(step: Step, ok: bool, detail: str) -> None:
        steps.append(StepRecord(step, ok, detail))

    def finish(state: State, **more: Any) -> FlowRecord:
        return FlowRecord(state=state, steps=tuple(steps), **{**facts, **more})

    # 1. The preflight, and the run directories the worker will name. Nothing
    # is written until both hold.
    try:
        verify_report(spec.preflight_report, expected_sha256=spec.preflight_sha256,
                      contract_sha256=spec.contract.sha256)
    except ReportRefused as refused:
        record(Step.PREFLIGHT, False, str(refused))
        return finish(State.REFUSED)
    workspace = _run_directory(spec.contract, spec.workspace)
    problems = [f"{label} {object_id!r} is not a run directory of the contract"
                for label, object_id in (("workspace", spec.workspace), ("home", spec.home))
                if _run_directory(spec.contract, object_id) is None]
    if problems:
        record(Step.PREFLIGHT, False, "; ".join(problems))
        return finish(State.REFUSED)
    record(Step.PREFLIGHT, True, "the bound report passed this contract")

    # 2. The stage.
    try:
        staged = handoff.stage()
    except Exception as error:  # noqa: BLE001 - every failure is a recorded refusal
        record(Step.STAGE, False, _error(error))
        return finish(State.REFUSED)
    if staged.state != "WRITTEN" or not staged.stage or not staged.manifest_digest:
        record(Step.STAGE, False, f"{staged.state}: " + "; ".join(staged.reasons))
        return finish(State.REFUSED, stage=staged.stage)
    facts.update(stage=staged.stage, stage_manifest_sha256=staged.manifest_digest)
    record(Step.STAGE, True, f"stage {staged.stage} written")

    # 3. The cycle opens, or no run starts.
    try:
        cycle_id = cycle.open(role=spec.role, stage=staged.stage,
                              stage_manifest_sha256=staged.manifest_digest,
                              preflight_sha256=spec.preflight_sha256)
    except Exception as error:  # noqa: BLE001 - the gate's failure is recorded, not raised
        record(Step.OPEN, False, _error(error))
        return finish(State.OPEN_FAILED)
    if not isinstance(cycle_id, str) or not cycle_id:
        record(Step.OPEN, False, f"the gate returned no cycle id ({cycle_id!r})")
        return finish(State.OPEN_FAILED)
    facts.update(cycle_id=cycle_id)
    record(Step.OPEN, True, f"cycle {cycle_id} open")

    # 4 and 5. The run, then the close on every path, an interrupt included.
    result = None
    closed: ClosedCycle | None = None
    try:
        worker = CodexWorker(launch=ContractLaunch(
            contract=spec.contract, run_id=cycle_id, runner=spec.runner, image=spec.image,
            workspace=spec.workspace, home=spec.home, environment=spec.environment,
            start=spec.start, bootstrap=spec.bootstrap))
        result = worker.run(role=spec.role, goal=spec.goal,
                            workspace=Path(workspace or ""),
                            allowed_tools=spec.allowed_tools,
                            timeout_seconds=spec.timeout_seconds)
    except Exception as error:  # noqa: BLE001 - a raising worker is a failed run
        record(Step.RUN, False, _error(error))
    else:
        facts.update(run_returncode=result.returncode, launch_record=result.launch_record)
        record(Step.RUN, bool(result.success),
               f"returncode {result.returncode}" + ("" if result.success else
                                                    f": {result.output[:500]}"))
    finally:
        try:
            closed = cycle.close(cycle_id)
        except Exception as error:  # noqa: BLE001 - recorded; the cycle stays open
            record(Step.CLOSE, False, _error(error))
        else:
            record(Step.CLOSE, True, f"cycle {cycle_id} closed")
    if closed is None:
        return finish(State.CYCLE_LEFT_OPEN)
    facts.update(release_manifest_sha256=closed.manifest_sha256)
    if result is None or not result.success:
        return finish(State.RUN_FAILED)

    # 6. The import.
    try:
        imported = handoff.import_release(closed.release, cycle_id, closed.manifest_sha256)
    except Exception as error:  # noqa: BLE001 - recorded as a refused import
        record(Step.IMPORT, False, _error(error))
        return finish(State.IMPORT_REFUSED)
    if imported.state != "COMPLETE":
        record(Step.IMPORT, False, f"{imported.state}: " + "; ".join(imported.reasons))
        return finish(State.IMPORT_REFUSED)
    facts.update(import_record_sha256=imported.record_digest)
    record(Step.IMPORT, True, "release imported complete")

    # 7. Static verification only.
    try:
        verification = handoff.verify()
    except Exception as error:  # noqa: BLE001 - recorded as a failed verification
        record(Step.VERIFY, False, _error(error))
        return finish(State.STATIC_FAILED)
    findings = tuple(verification.findings)
    if not verification.passed:
        record(Step.VERIFY, False, "; ".join(findings))
        return finish(State.STATIC_FAILED, findings=findings)
    record(Step.VERIFY, True, "every static gate passed; the subject's tests were not run")
    return finish(State.VERIFIED_STATIC, findings=findings)
