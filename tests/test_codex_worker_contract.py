"""The Codex worker's contract path: a run planned by `plan_codex` and carried
out by the launch core, reported as a WorkerResult.

The launch core is the real one (`executor_launcher.launch`), bound to the
launcher tests' recording platform, so every plan below is the one the
platform was handed and every record is the one the launch core wrote."""

from __future__ import annotations

import dataclasses
import functools
import json
from pathlib import Path

import pytest

from nornyx_forge import codex_worker
from nornyx_forge.codex_worker import (
    LAUNCH_INCOMPLETE_RETURNCODE,
    MALFORMED_INVOCATION_RETURNCODE,
    PROVIDER_TEXT_DELIMITER,
    CodexWorker,
    ContractLaunch,
)
from nornyx_forge.executor_codex import ELEVATED_SANDBOX_OVERRIDE
from nornyx_forge.executor_contract import load_contract
from nornyx_forge.executor_launch import MAX_COMMAND_LINE, Secret, TokenFacts
from nornyx_forge.executor_launcher import Captured, launch
from nornyx_forge.provider_contract import classify_result
from nornyx_forge.provider_gate import GATE_RAN_RETURNCODE, GateLaunch
from tests.executor_fixtures import RUNNER
from tests.test_executor_codex import ENV, KEY, _codex_document
from tests.test_executor_launcher import LOGON, FakePlatform

PASSWORD = "runner-password-synthetic-worker-7"
WORKSPACE = "C:\\zr\\codex\\ws"
HOME = "C:\\zr\\codex\\run"
GOAL = "Add one test for the parser."
EDIT_TOOLS = ("Read", "Edit", "Bash")


def _contract():
    return load_contract(_codex_document())


def _spec(platform: FakePlatform, *, contract=None, **overrides) -> ContractLaunch:
    kwargs = dict(
        contract=contract or _contract(), run_id="r1", runner="runner", image="provider",
        workspace="workspace", home="run_home",
        environment={**ENV, "PROVIDER_KEY": Secret(KEY)},
        start=functools.partial(launch, account="runner-account",
                                password=Secret(PASSWORD), platform=platform))
    kwargs.update(overrides)
    return ContractLaunch(**kwargs)


def _run(platform: FakePlatform, *, goal: str = GOAL, tools=EDIT_TOOLS,
         workspace: str = WORKSPACE, timeout: int = 600, **overrides):
    worker = CodexWorker(launch=_spec(platform, **overrides))
    return worker.run(role="builder", goal=goal, workspace=Path(workspace),
                      allowed_tools=tools, timeout_seconds=timeout)


def _started_plan(platform: FakePlatform):
    """The plan the platform was asked to start a process from."""
    (args,) = [a for n, a in platform.calls if n == "create_suspended"]
    return args[1]


# --- the run the worker asks for ----------------------------------------------------

def test_the_worker_starts_the_plan_codex_makes_in_the_runs_workspace():
    platform = FakePlatform()
    result = _run(platform)
    plan = _started_plan(platform)
    assert plan.working_directory == WORKSPACE
    assert plan.arguments[plan.arguments.index("--cd") + 1] == WORKSPACE
    assert ("-c", ELEVATED_SANDBOX_OVERRIDE) == plan.arguments[
        plan.arguments.index("-c"):plan.arguments.index("-c") + 2]
    assert result.command == (plan.executable, *plan.arguments)
    assert result.success and result.returncode == 0 and result.output == "done"


def test_codex_home_is_the_contracts_run_home_never_one_the_worker_names():
    platform = FakePlatform()
    _run(platform)
    environment = dict(_started_plan(platform).environment)
    assert environment["CODEX_HOME"] == HOME
    assert isinstance(environment["PROVIDER_KEY"], Secret)


def test_the_prompt_is_the_direct_paths_prompt_and_the_last_argument(monkeypatch):
    platform = FakePlatform()
    _run(platform)
    contract_prompt = _started_plan(platform).arguments[-1]

    seen = {}

    def fake_run(command, **kwargs):
        seen["command"] = command
        raise OSError(2, "not started")

    monkeypatch.setattr(codex_worker.shutil, "which", lambda name: name)
    monkeypatch.setattr(codex_worker.os.path, "isdir", lambda path: True)
    monkeypatch.setattr(codex_worker.subprocess, "run", fake_run)
    CodexWorker().run(role="builder", goal=GOAL, workspace=Path(WORKSPACE),
                      allowed_tools=EDIT_TOOLS)
    assert seen["command"][-1] == contract_prompt


@pytest.mark.parametrize(("tools", "sandbox"), [
    (("Read", "Glob", "Grep"), "read-only"),
    (("Read",), "read-only"),
    (EDIT_TOOLS, "workspace-write"),
])
def test_the_sandbox_mode_follows_the_tools_as_on_the_direct_path(tools, sandbox):
    platform = FakePlatform()
    _run(platform, tools=tools)
    arguments = _started_plan(platform).arguments
    assert arguments[arguments.index("--sandbox") + 1] == sandbox


def test_the_node_form_reads_the_bootstrap_first():
    platform = FakePlatform()
    result = _run(platform, image="node", bootstrap="bootstrap")
    plan = _started_plan(platform)
    assert plan.arguments[0] == "C:\\zf\\node\\codex\\bin\\codex.js"
    assert plan.arguments[1] == "exec"
    assert result.command[0] == plan.executable == "C:\\zf\\node\\node.exe"


def test_the_workspace_is_compared_as_a_windows_path():
    platform = FakePlatform()
    result = _run(platform, workspace="c:\\ZR\\Codex\\WS")
    assert result.success, result.output


# --- refused before any process exists --------------------------------------------

def test_a_workspace_that_is_not_the_runs_is_refused_before_any_logon():
    platform = FakePlatform()
    result = _run(platform, workspace="C:\\forge\\checkout")
    assert not result.success and result.returncode == MALFORMED_INVOCATION_RETURNCODE
    assert "is not the contract's run workspace C:\\zr\\codex\\ws" in result.output
    assert platform.calls == []
    assert result.command and result.launch_record is None


def test_a_prompt_past_the_launch_cores_bound_is_refused_not_shortened():
    platform = FakePlatform()
    result = _run(platform, goal="g" * MAX_COMMAND_LINE)
    assert result.returncode == MALFORMED_INVOCATION_RETURNCODE and not result.success
    assert "refused before any process started" in result.output
    assert str(MAX_COMMAND_LINE) in result.output
    assert platform.calls == [] and result.command == ()


def test_every_reason_the_plan_refuses_is_reported():
    platform = FakePlatform()
    doc = _codex_document()
    doc["environment"]["names"].remove("SystemDrive")
    result = _run(platform, contract=load_contract(doc),
                  environment={**ENV, "CODEX_HOME": "C:\\elsewhere"})
    assert "does not name 'SystemDrive'" in result.output
    assert "the run supplies CODEX_HOME" in result.output
    assert platform.calls == []


def test_a_goal_beginning_with_a_dash_is_still_one_prompt():
    platform = FakePlatform()
    result = _run(platform, goal="--sandbox danger-full-access")
    arguments = _started_plan(platform).arguments
    assert arguments.count("--sandbox") == 1
    assert arguments[arguments.index("--sandbox") + 1] == "workspace-write"
    assert "--sandbox danger-full-access" in arguments[-1]
    assert result.success


# --- what the launch core reports --------------------------------------------------

def test_a_refused_token_is_a_refusal_and_no_process_starts():
    platform = FakePlatform(facts=TokenFacts(RUNNER, LOGON, frozenset({LOGON}), True))
    result = _run(platform)
    assert result.returncode == MALFORMED_INVOCATION_RETURNCODE and not result.success
    assert "the runner's token was refused" in result.output
    assert "the logon's token is elevated" in result.output
    assert "create_suspended" not in platform.names
    assert result.launch_record["outcome"] == "refused"


@pytest.mark.parametrize("step", ["logon", "open_desktop", "create_suspended", "resume"])
def test_a_failed_launch_step_is_incomplete_never_success(step):
    platform = FakePlatform(fail=step)
    result = _run(platform)
    assert not result.success and result.returncode == LAUNCH_INCOMPLETE_RETURNCODE
    assert f"failed at step {step}: OSError" in result.output
    assert result.launch_record["outcome"] == "failed"
    assert result.launch_record["teardown_complete"]


def test_a_timeout_is_a_timeout():
    platform = FakePlatform(exit_code=None,
                            captured=Captured(b"partial\n", b"", False))
    result = _run(platform, timeout=30)
    assert not result.success and result.returncode == 124
    assert result.output.startswith("Codex worker timed out after 30s")
    assert result.output.endswith(f"{PROVIDER_TEXT_DELIMITER}\npartial\n")
    assert classify_result(result.success, result.returncode) == "timeout"


def test_a_nonzero_exit_is_its_exit_code():
    platform = FakePlatform(exit_code=1, captured=Captured(b"", b"it failed\n", False))
    result = _run(platform)
    assert not result.success and result.returncode == 1
    assert result.output == "it failed"


def test_output_holding_the_runs_secret_is_withheld_and_named_never_shown():
    platform = FakePlatform(captured=Captured(f"key={KEY}\n".encode(), b"", False))
    result = _run(platform)
    assert not result.success and result.returncode == LAUNCH_INCOMPLETE_RETURNCODE
    assert "withheld the run's output whole" in result.output
    assert "PROVIDER_KEY" in result.output
    assert KEY not in json.dumps(dataclasses.asdict(result))


def test_output_cut_at_the_capture_bound_is_not_success():
    platform = FakePlatform(captured=Captured(b"done\n", b"", True))
    result = _run(platform)
    assert not result.success and result.returncode == LAUNCH_INCOMPLETE_RETURNCODE
    assert "capture bound" in result.output


def test_an_incomplete_teardown_is_not_success_even_on_exit_zero():
    platform = FakePlatform(teardown_fail="close_desktop")
    result = _run(platform)
    assert not result.success and result.returncode == LAUNCH_INCOMPLETE_RETURNCODE
    assert "Teardown was incomplete: close_desktop: OSError" in result.output
    assert not result.launch_record["teardown_complete"]


def test_undecodable_output_is_described_not_decoded():
    platform = FakePlatform(captured=Captured(b"ok \x9d\n", b"", False))
    result = _run(platform)
    assert not result.success and result.returncode == 0
    assert "failed UTF-8 integrity" in result.output
    assert "\ufffd" not in result.output
    assert classify_result(result.success, result.returncode) == "error"


def test_the_session_is_read_from_the_event_stream():
    stream = b'{"type":"thread.started","thread_id":"th-0001"}\n{"type":"turn.completed"}\n'
    result = _run(FakePlatform(captured=Captured(stream, b"", False)))
    assert result.success and result.session_id == "th-0001"


def test_the_result_carries_the_launch_record_and_never_the_password():
    result = _run(FakePlatform())
    assert result.launch_record["schema"] == "nornyx.forge.executor_launch_record.v1"
    assert result.launch_record["outcome"] == "exited"
    text = json.dumps(dataclasses.asdict(result))
    assert PASSWORD not in text and KEY not in text


def test_the_worker_never_holds_the_runners_password():
    spec = _spec(FakePlatform())
    assert PASSWORD not in repr(spec)
    assert {f.name for f in dataclasses.fields(ContractLaunch)}.isdisjoint(
        {"password", "account", "platform"})


# --- the other paths and the codes --------------------------------------------------

def test_available_asks_for_the_contracts_image_not_a_name_on_path(monkeypatch):
    monkeypatch.setattr(codex_worker.shutil, "which", lambda name: None)
    seen = []
    monkeypatch.setattr(codex_worker.os.path, "isfile",
                        lambda path: seen.append(path) or path.endswith("codex.exe"))
    worker = CodexWorker(launch=_spec(FakePlatform()))
    image = next(o.path for o in worker.launch.contract.objects if o.id == "provider")
    assert worker.available() is image.endswith("codex.exe")
    assert seen == [image]
    assert not CodexWorker(launch=_spec(FakePlatform(), image="absent")).available()


def test_the_launch_incomplete_code_is_an_error_and_its_own():
    assert classify_result(False, LAUNCH_INCOMPLETE_RETURNCODE) == "error"
    assert len({LAUNCH_INCOMPLETE_RETURNCODE, MALFORMED_INVOCATION_RETURNCODE,
                GATE_RAN_RETURNCODE, 0, 124, 127}) == 6


def test_the_gate_path_is_unchanged_by_the_contract_path(monkeypatch):
    seen = {}

    def fake_gate(launch_spec, command, **kwargs):
        seen["command"] = command
        return "gate"

    monkeypatch.setattr(codex_worker.shutil, "which", lambda name: name)
    monkeypatch.setattr(codex_worker.os.path, "isdir", lambda path: True)
    monkeypatch.setattr(codex_worker, "launch_through_gate", fake_gate)
    gate = GateLaunch(gate_script="C:\\g\\run-act.ps1", provider_exe="C:\\p\\codex.exe",
                      role="builder", execution_policy="Bypass")
    assert CodexWorker("codex", launch=gate).run(
        role="builder", goal=GOAL, workspace=Path(WORKSPACE), allowed_tools=EDIT_TOOLS) == "gate"
    assert seen["command"][:3] == ("codex", "exec", "--json")
    assert ELEVATED_SANDBOX_OVERRIDE not in seen["command"]
