"""The launcher: the start's order, its teardown on every path, and where the
secrets go, against a platform that records every call."""

from __future__ import annotations

import json
from typing import Any

import pytest

from nornyx_forge.executor_contract import load_contract
from nornyx_forge.executor_launch import (
    ObservedProcess,
    RunObservation,
    Secret,
    TokenFacts,
    plan_launch,
)
from nornyx_forge.executor_launcher import (
    TEARDOWN,
    Captured,
    LaunchRecord,
    Outcome,
    Step,
    launch,
)
from tests.executor_fixtures import (
    RUNNER,
    SANDBOX_OFFLINE,
    SANDBOX_ONLINE,
    contract_document,
    passing_token,
)

KEY = "sk-synthetic-launcher-0123456789"
PASSWORD = "runner-password-synthetic-42"
LOGON = "S-1-5-5-0-777"
ENV = {"PATH": "C:\\Windows\\System32", "ProgramData": "C:\\ProgramData",
       "SystemRoot": "C:\\Windows", "TEMP": "C:\\zr\\t", "TMP": "C:\\zr\\t",
       "USERPROFILE": "C:\\zr\\p", "PROVIDER_KEY": Secret(KEY)}

START = ["logon", "token_facts", "load_profile", "open_desktop", "create_job",
         "start_observer", "create_suspended", "process_token_facts", "assign", "resume",
         "wait", "end_job", "output"]
#: The start steps a failure is injected at; end_job, which teardown also
#: calls, has its own test.
FAILING = [s for s in START if s != "end_job"]
#: What each start step leaves held, and so what teardown must release.
HOLDS = {"logon": "logon", "load_profile": "profile", "open_desktop": "desktop",
         "create_job": "job", "start_observer": "observer", "create_suspended": "process"}
#: What the fake observer reports it saw.
OBSERVATION = RunObservation(
    sids=(RUNNER,), interval_seconds=0.05, polls=3,
    processes=(ObservedProcess(4242, RUNNER, 0, "codex.exe"),), unattributed=(), errors=())


def _plan():
    doc = contract_document()
    doc["environment"]["names"].append("PROVIDER_KEY")
    return plan_launch(load_contract(doc), run_id="r1", runner="runner", image="provider",
                       arguments=["exec"], working_directory="run_home",
                       environment=ENV, timeout_seconds=30)


class FakePlatform:
    """Records every call with its arguments; fails where it is told to.
    `teardown_fail` fails a call only once the output has been collected,
    so it reaches teardown alone."""

    def __init__(self, *, fail: str | None = None, error: BaseException | None = None,
                 facts: TokenFacts | None = None, process_facts: TokenFacts | None = None,
                 exit_code: int | None = 0,
                 captured: Captured | None = None, teardown_fail: str | None = None):
        self.calls: list[tuple[str, tuple[Any, ...]]] = []
        self.fail = fail
        self.error = error or OSError(5, "Access is denied")
        self.facts = facts or passing_token(RUNNER, LOGON)
        self.process_facts = process_facts or self.facts
        self.exit_code = exit_code
        self.captured = captured or Captured(b"done\n", b"", False)
        self.teardown_fail = teardown_fail

    def _call(self, name: str, *args: Any, result: Any = None) -> Any:
        tearing_down = "output" in self.names
        self.calls.append((name, args))
        if name == self.fail or (name == self.teardown_fail and tearing_down):
            raise self.error
        return result

    @property
    def names(self) -> list[str]:
        return [n for n, _ in self.calls]

    def logon(self, account, password):
        return self._call("logon", account, password, result="H-logon")

    def token_facts(self, logon):
        return self._call("token_facts", logon, result=self.facts)

    def load_profile(self, logon, account):
        return self._call("load_profile", logon, account, result="H-profile")

    def open_desktop(self, logon, plan, logon_sid):
        return self._call("open_desktop", logon, plan, logon_sid, result="H-desktop")

    def create_job(self, limit_flags):
        return self._call("create_job", limit_flags, result="H-job")

    def start_observer(self, sids):
        return self._call("start_observer", sids, result="H-observer")

    def create_suspended(self, logon, plan, desktop, environment_block):
        return self._call("create_suspended", logon, plan, desktop, environment_block,
                          result="H-process")

    def process_token_facts(self, process):
        return self._call("process_token_facts", process, result=self.process_facts)

    def stop_observer(self, observer):
        return self._call("stop_observer", observer, result=OBSERVATION)

    def assign(self, job, process):
        self._call("assign", job, process)

    def resume(self, process):
        self._call("resume", process)

    def wait(self, process, timeout_seconds):
        return self._call("wait", process, timeout_seconds, result=self.exit_code)

    def output(self, process):
        return self._call("output", process, result=self.captured)

    def end_job(self, job):
        self._call("end_job", job)

    def end_process(self, process):
        self._call("end_process", process)

    def close_job(self, job):
        self._call("close_job", job)

    def close_process(self, process):
        self._call("close_process", process)

    def close_desktop(self, desktop):
        self._call("close_desktop", desktop)

    def unload_profile(self, logon, profile):
        self._call("unload_profile", logon, profile)

    def close_logon(self, logon):
        self._call("close_logon", logon)

    def delete_profile(self, user_sid):
        self._call("delete_profile", user_sid)


def _run(platform: FakePlatform) -> LaunchRecord:
    return launch(_plan(), account="runner-account", password=Secret(PASSWORD),
                  platform=platform)


def _teardown_for(held: set[str]) -> list[str]:
    needs = {"end_job": {"job"}, "end_process": {"process"},
             "stop_observer": {"observer"}, "close_job": {"job"},
             "close_process": {"process"}, "close_desktop": {"desktop"},
             "unload_profile": {"profile"}, "close_logon": {"logon"},
             "delete_profile": {"profile_attempted"}}
    return [s for s in TEARDOWN if needs[s] <= held]


# --- the order --------------------------------------------------------------------

def test_a_run_starts_in_order_and_tears_everything_down():
    platform = FakePlatform()
    record = _run(platform)
    assert record.outcome is Outcome.EXITED and record.exit_code == 0
    assert [s.name for s in record.steps] == START
    assert all(s.ok for s in record.steps)
    assert platform.names == START + list(TEARDOWN)
    assert [s.name for s in record.teardown] == list(TEARDOWN)
    assert record.teardown_complete
    assert record.stdout == b"done\n" and record.stderr == b""
    assert record.token == platform.facts and record.problems == ()
    assert record.process_token == platform.process_facts
    assert record.observation == OBSERVATION


def test_the_process_is_in_its_job_before_it_runs():
    platform = FakePlatform()
    _run(platform)
    names = platform.names
    assert names.index("create_job") < names.index("create_suspended")
    assert names.index("create_suspended") < names.index("assign") < names.index("resume")
    assert dict(platform.calls)["assign"] == ("H-job", "H-process")


def test_the_process_token_is_judged_while_the_process_is_suspended():
    platform = FakePlatform()
    _run(platform)
    names = platform.names
    assert (names.index("create_suspended") < names.index("process_token_facts")
            < names.index("assign") < names.index("resume"))
    assert dict(platform.calls)["process_token_facts"] == ("H-process",)


def test_the_observer_spans_the_run():
    """Started before the process exists; stopped only once it is ended."""
    platform = FakePlatform()
    _run(platform)
    names = platform.names
    assert names.index("start_observer") < names.index("create_suspended")
    assert names.index("end_process") < names.index("stop_observer")
    assert names.index("stop_observer") < names.index("close_process")
    assert dict(platform.calls)["stop_observer"] == ("H-observer",)


def test_the_observer_watches_the_runner_and_every_sandbox_account():
    platform = FakePlatform()
    _run(platform)
    assert dict(platform.calls)["start_observer"] == (
        tuple(sorted({RUNNER, SANDBOX_OFFLINE, SANDBOX_ONLINE})),)


def test_the_job_gets_the_plans_limits_and_the_wait_its_timeout():
    platform = FakePlatform()
    _run(platform)
    calls = dict(platform.calls)
    assert calls["create_job"] == (0x2400,)
    assert calls["wait"] == ("H-process", 30)
    assert calls["open_desktop"][0] == "H-logon" and calls["open_desktop"][2] == LOGON


def test_the_profile_deleted_is_the_judged_tokens():
    platform = FakePlatform()
    _run(platform)
    assert dict(platform.calls)["delete_profile"] == (RUNNER,)
    assert platform.names[-2:] == ["close_logon", "delete_profile"]


# --- where the secrets go ---------------------------------------------------------

def _holders(platform: FakePlatform, value: str) -> list[str]:
    return [name for name, args in platform.calls
            if any(value in (a.reveal() if isinstance(a, Secret) else str(a)) for a in args
                   if not hasattr(a, "as_document"))]


def test_the_password_reaches_the_logon_and_nothing_else():
    platform = FakePlatform()
    record = _run(platform)
    assert _holders(platform, PASSWORD) == ["logon"]
    assert PASSWORD not in json.dumps(record.as_document())


def test_the_key_reaches_the_process_creation_and_nothing_else():
    platform = FakePlatform()
    record = _run(platform)
    assert _holders(platform, KEY) == ["create_suspended"]
    block = dict(platform.calls)["create_suspended"][3]
    assert f"PROVIDER_KEY={KEY}\0" in block
    assert KEY not in json.dumps(record.as_document())


def test_output_holding_the_key_is_withheld_whole():
    platform = FakePlatform(captured=Captured(b"ok\n", f"leak {KEY}".encode(), False))
    record = _run(platform)
    assert record.outcome is Outcome.EXITED
    assert record.stdout is None and record.stderr is None
    assert record.disclosed == ("PROVIDER_KEY",)
    document = record.as_document()
    assert document["output_withheld"] is True and document["disclosed"] == ["PROVIDER_KEY"]
    assert KEY not in json.dumps(document)


def test_a_password_that_is_not_a_secret_is_refused_before_any_call():
    platform = FakePlatform()
    with pytest.raises(TypeError):
        launch(_plan(), account="a", password=PASSWORD, platform=platform)  # type: ignore[arg-type]
    assert platform.calls == []


# --- refusal, failure and timeout -------------------------------------------------

def test_a_refused_token_ends_the_start_before_anything_else_exists():
    platform = FakePlatform(facts=passing_token(
        RUNNER, LOGON, groups=frozenset({LOGON}), elevated=True,
        group_attributes=((LOGON, 0xC0000007),)))
    record = _run(platform)
    assert record.outcome is Outcome.REFUSED
    assert record.problems == ("the logon's token is not a batch logon's",
                               "the logon's token is elevated")
    assert platform.names == ["logon", "token_facts", "close_logon"]
    assert record.exit_code is None and record.stdout is None
    assert record.teardown_complete


@pytest.mark.parametrize("step", FAILING)
def test_a_failure_at_any_step_tears_down_exactly_what_exists(step):
    platform = FakePlatform(fail=step)
    record = _run(platform)
    assert record.outcome is Outcome.FAILED and record.exit_code is None
    assert [s.name for s in record.steps] == START[:START.index(step) + 1]
    assert record.steps[-1] == Step(step, False, "OSError: [Errno 5] Access is denied")
    held = {HOLDS[s] for s in START[:START.index(step)] if s in HOLDS}
    if START.index(step) >= START.index("load_profile"):
        held.add("profile_attempted")
    assert [s.name for s in record.teardown] == _teardown_for(held)
    assert platform.names == START[:START.index(step) + 1] + _teardown_for(held)
    assert record.teardown_complete


@pytest.mark.parametrize("process_facts, problem", [
    (passing_token(RUNNER, LOGON, integrity_rid=0x3000), "integrity 0x3000"),
    (passing_token(RUNNER, "S-1-5-5-0-778"), "is not the judged logon's"),
    (passing_token(RUNNER, LOGON, linked_token=None), "linked token was not read"),
])
def test_a_refused_process_token_is_never_resumed_and_is_ended(process_facts, problem):
    platform = FakePlatform(process_facts=process_facts)
    record = _run(platform)
    assert record.outcome is Outcome.REFUSED and record.exit_code is None
    assert any(problem in p for p in record.problems), record.problems
    assert all("process's token" in p for p in record.problems), record.problems
    assert [s.name for s in record.steps] == START[:START.index("process_token_facts") + 1]
    assert "assign" not in platform.names and "resume" not in platform.names
    assert platform.names.index("end_process") < platform.names.index("close_process")
    assert record.process_token == process_facts
    assert record.observation == OBSERVATION
    assert record.teardown_complete


@pytest.mark.parametrize("step", ["create_suspended", "process_token_facts", "assign"])
def test_a_process_not_in_its_job_is_never_resumed(step):
    platform = FakePlatform(fail=step)
    _run(platform)
    assert "resume" not in platform.names
    if step != "create_suspended":
        assert platform.names.index("end_process") < platform.names.index("close_process")


def test_a_run_past_its_timeout_is_ended_with_its_job():
    platform = FakePlatform(exit_code=None)
    record = _run(platform)
    assert record.outcome is Outcome.TIMED_OUT and record.exit_code is None
    assert [s.name for s in record.steps] == START
    assert record.stdout == b"done\n"


@pytest.mark.parametrize("exit_code", [0, None])
def test_the_job_is_ended_before_output_is_collected(exit_code):
    """A descendant still running would hold the output open."""
    platform = FakePlatform(exit_code=exit_code)
    _run(platform)
    names = platform.names
    assert names.index("wait") < names.index("end_job") < names.index("output")


@pytest.mark.parametrize("exit_code", [0, None])
def test_a_failure_to_end_the_job_is_a_failure(exit_code):
    platform = FakePlatform(exit_code=exit_code, fail="end_job")
    record = _run(platform)
    assert record.outcome is Outcome.FAILED and record.exit_code is None
    assert "output" not in platform.names
    # teardown still ends the job, and records that it failed again
    assert not record.teardown_complete
    assert [s.name for s in record.teardown if not s.ok] == ["end_job"]


def test_a_failed_profile_load_still_deletes_what_it_may_have_made():
    platform = FakePlatform(fail="load_profile")
    record = _run(platform)
    assert "unload_profile" not in platform.names
    assert dict(platform.calls)["delete_profile"] == (RUNNER,)
    assert [s.name for s in record.teardown] == ["close_logon", "delete_profile"]


def test_a_nonzero_exit_is_an_exit():
    record = _run(FakePlatform(exit_code=3))
    assert record.outcome is Outcome.EXITED and record.exit_code == 3


def test_truncation_is_recorded():
    record = _run(FakePlatform(captured=Captured(b"x" * 10, b"", True)))
    assert record.output_truncated and record.as_document()["output_truncated"] is True


# --- teardown ---------------------------------------------------------------------

@pytest.mark.parametrize("step", TEARDOWN)
def test_a_failed_teardown_step_does_not_strand_the_rest(step):
    platform = FakePlatform(teardown_fail=step)
    record = _run(platform)
    assert record.outcome is Outcome.EXITED
    assert [s.name for s in record.teardown] == list(TEARDOWN)
    assert [s.name for s in record.teardown if not s.ok] == [step]
    assert not record.teardown_complete
    assert record.as_document()["teardown_complete"] is False


def test_a_defect_still_tears_down_and_is_raised():
    platform = FakePlatform(fail="create_job", error=RuntimeError("defect"))
    with pytest.raises(RuntimeError, match="defect"):
        _run(platform)
    assert platform.names == ["logon", "token_facts", "load_profile", "open_desktop",
                              "create_job", "close_desktop", "unload_profile",
                              "close_logon", "delete_profile"]


# --- the record -------------------------------------------------------------------

def test_the_record_is_json_and_names_its_schema_and_plan():
    document = _run(FakePlatform()).as_document()
    assert json.loads(json.dumps(document)) == document
    assert document["schema"] == "nornyx.forge.executor_launch_record.v2"
    assert document["plan"]["schema"] == "nornyx.forge.executor_launch_plan.v2"
    assert document["stdout"]["bytes"] == 5 and document["stdout"]["text"] == "done\n"
    assert document["token"]["user_sid"] == RUNNER
    assert document["process_token"]["integrity_rid"] == 0x2000
    assert document["observation"]["complete"] is True
    assert document["observation"]["processes"] == [
        {"pid": 4242, "owner_sid": RUNNER, "session_id": 0, "image": "codex.exe"}]


def test_an_observer_that_fails_to_stop_leaves_no_observation():
    record = _run(FakePlatform(teardown_fail="stop_observer"))
    assert record.observation is None and record.as_document()["observation"] is None
    assert not record.teardown_complete
