"""The launcher: carries one launch plan out on a platform, then tears down.

WHAT THIS IS. The start path as an ordered use of a `LaunchPlatform`: log the
runner on as a batch job, judge its token, load its profile, prepare the
desktop, make the job, start the process observer, create the process
suspended, judge the process's own token, put it in the job, resume it, wait for it within the plan's timeout, end what is left of its
job, collect what it wrote, and tear down everything that was made. Every step is recorded as data, and so is
every outcome: a refusal, a failure, a timeout and an exit alike. The Windows
platform is a separate adapter; the tests drive this module with fakes. This
module calls no system function itself.

THE ORDER IS THE GUARANTEE:
  - the token is judged before a profile, a desktop or a process exists, and
    a token the plan refuses (`executor_launch.judge_token`) ends the start;
  - the process's own token is read while the process is suspended and is
    judged by the same judgement, and must be the judged logon's
    (`executor_launch.judge_process_token`); a process whose token is refused
    is never resumed, and teardown ends it while it is still suspended;
  - the process observer starts before the process is created and stops
    only once the process has been ended, so the observation spans the run:
    it records each process of the runner's SID and of every sandbox
    account's SID that it sees (`executor_launch.RunObservation`);
  - the job exists before the process, and the process is resumed only once
    it is in the job: a process that cannot be put in the job is never
    resumed, and teardown ends it while it is still suspended;
  - once the process exits, or outlives the timeout, its whole job is ended
    before its output is collected: a descendant still running would hold
    the output open, and the run is over when its first process is.

TEARDOWN RUNS ON EVERY PATH, in one fixed order (`TEARDOWN`): end the job's
processes, end the process itself (one that never entered the job is not
ended with it), stop the observer and keep its observation, close the job, close the process, close the desktop, unload
the profile, close the logon, delete the profile. Each step runs only for what
exists; the profile is deleted if loading it was attempted, since a load that
fails may already have made one. A failed step is recorded and the next still runs, so one failure
does not strand the rest; the record's `teardown_complete` is false if any
step failed. A failure while starting is recorded with the step it happened
in and never masks a teardown failure, nor the reverse.

THE SECRET'S PATH. The runner's password reaches the logon step and no other.
Each secret in the plan's environment reaches the process-creation step,
inside the block, and no other step. The record holds neither: a plan
document withholds every secret, and output in which a secret appears, in
UTF-8 or UTF-16, is withheld whole and the secret is named as disclosed. An
error a platform raises is recorded by its type and text; a platform must not
put a secret in either.

WHAT THIS DOES NOT DO. It does not check the host against the contract (the
preflight does), or make or remove the run's directories. It does not judge
or end a process started outside the job, such as one a sandbox account
runs: the observer sees such a process, when it lives across a listing, and
records it.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol

from nornyx_forge.executor_launch import (
    MAX_CAPTURE_BYTES,
    Captured,
    LaunchPlan,
    RunObservation,
    Secret,
    TokenFacts,
    disclosed,
    judge_process_token,
    judge_token,
)

__all__ = ["MAX_CAPTURE_BYTES", "TEARDOWN", "Captured", "LaunchPlatform", "LaunchRecord",
           "Outcome", "Step", "launch"]

SCHEMA = "nornyx.forge.executor_launch_record.v2"

class Outcome(str, Enum):
    EXITED = "exited"
    TIMED_OUT = "timed_out"
    REFUSED = "refused"
    FAILED = "failed"


class LaunchPlatform(Protocol):
    """The primitives a start uses. Each raises OSError when it fails. Each
    close and delete is called at most once for what it names; `end_job` and
    `end_process` may be called for what has already ended, and succeed;
    `delete_profile` succeeds where there is no profile to delete.
    `process_token_facts` reads the token of a process that is suspended;
    `stop_observer` stops what `start_observer` started and returns what it
    saw."""

    def logon(self, account: str, password: Secret) -> Any: ...
    def token_facts(self, logon: Any) -> TokenFacts: ...
    def load_profile(self, logon: Any, account: str) -> Any: ...
    def open_desktop(self, logon: Any, plan: LaunchPlan, logon_sid: str) -> Any: ...
    def create_job(self, limit_flags: int) -> Any: ...
    def start_observer(self, sids: tuple[str, ...]) -> Any: ...
    def create_suspended(self, logon: Any, plan: LaunchPlan, desktop: Any,
                         environment_block: str) -> Any: ...
    def process_token_facts(self, process: Any) -> TokenFacts: ...
    def assign(self, job: Any, process: Any) -> None: ...
    def resume(self, process: Any) -> None: ...
    def wait(self, process: Any, timeout_seconds: int) -> int | None: ...
    def output(self, process: Any) -> Captured: ...
    def end_job(self, job: Any) -> None: ...
    def end_process(self, process: Any) -> None: ...
    def stop_observer(self, observer: Any) -> RunObservation: ...
    def close_job(self, job: Any) -> None: ...
    def close_process(self, process: Any) -> None: ...
    def close_desktop(self, desktop: Any) -> None: ...
    def unload_profile(self, logon: Any, profile: Any) -> None: ...
    def close_logon(self, logon: Any) -> None: ...
    def delete_profile(self, user_sid: str) -> None: ...


#: The teardown steps, in the order they run.
TEARDOWN = ("end_job", "end_process", "stop_observer", "close_job", "close_process", "close_desktop", "unload_profile",
            "close_logon", "delete_profile")


@dataclass(frozen=True)
class Step:
    name: str
    ok: bool
    #: The error's type and text when the step failed.
    error: str | None = None

    def as_document(self) -> dict[str, Any]:
        return {"step": self.name, "ok": self.ok, "error": self.error}


@dataclass(frozen=True)
class LaunchRecord:
    plan: dict[str, Any]
    outcome: Outcome
    steps: tuple[Step, ...]
    teardown: tuple[Step, ...]
    problems: tuple[str, ...]
    token: TokenFacts | None
    #: The suspended process's own token, as read before it was resumed.
    process_token: TokenFacts | None
    #: What the process observer saw while the run lasted.
    observation: RunObservation | None
    exit_code: int | None
    stdout: bytes | None
    stderr: bytes | None
    output_truncated: bool
    disclosed: tuple[str, ...]

    @property
    def teardown_complete(self) -> bool:
        return all(s.ok for s in self.teardown)

    def as_document(self) -> dict[str, Any]:
        def blob(data: bytes | None) -> dict[str, Any] | None:
            if data is None:
                return None
            return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                    "text": data.decode("utf-8", errors="replace")}

        return {
            "schema": SCHEMA,
            "plan": self.plan,
            "outcome": self.outcome.value,
            "problems": list(self.problems),
            "token": None if self.token is None else self.token.as_document(),
            "process_token": (None if self.process_token is None
                              else self.process_token.as_document()),
            "observation": (None if self.observation is None
                            else self.observation.as_document()),
            "exit_code": self.exit_code,
            "steps": [s.as_document() for s in self.steps],
            "teardown": [s.as_document() for s in self.teardown],
            "teardown_complete": self.teardown_complete,
            "stdout": blob(self.stdout),
            "stderr": blob(self.stderr),
            "output_truncated": self.output_truncated,
            "output_withheld": bool(self.disclosed),
            "disclosed": list(self.disclosed),
        }


class _StepFailed(Exception):
    """A platform step raised OSError; its Step is already recorded."""


class _TokenRefused(Exception):
    """The token was refused; its problems are already recorded."""


@dataclass
class _Run:
    platform: LaunchPlatform
    plan: LaunchPlan
    steps: list[Step] = field(default_factory=list)
    held: dict[str, Any] = field(default_factory=dict)

    def step(self, name: str, call: Callable[[], Any]) -> Any:
        try:
            value = call()
        except OSError as e:
            self.steps.append(Step(name, False, f"{type(e).__name__}: {e}"))
            raise _StepFailed(name) from e
        self.steps.append(Step(name, True))
        return value


def _teardown(platform: LaunchPlatform, held: dict[str, Any],
              user_sid: str | None) -> tuple[Step, ...]:
    """Every teardown step for what `held` holds, in TEARDOWN's order; a failed
    step is recorded and the rest still run. A stopped observer's observation
    is kept in `held["observation"]`."""
    def stop_observer() -> None:
        held["observation"] = platform.stop_observer(held["observer"])

    calls: dict[str, Callable[[], None] | None] = {
        "end_job": (lambda: platform.end_job(held["job"])) if "job" in held else None,
        # A process that never entered the job, or was never resumed, is not
        # ended by the job: it is ended on its own.
        "end_process": ((lambda: platform.end_process(held["process"]))
                        if "process" in held else None),
        # After the process is ended, so that the observation spans the run.
        "stop_observer": stop_observer if "observer" in held else None,
        "close_job": (lambda: platform.close_job(held["job"])) if "job" in held else None,
        "close_process": ((lambda: platform.close_process(held["process"]))
                          if "process" in held else None),
        "close_desktop": ((lambda: platform.close_desktop(held["desktop"]))
                          if "desktop" in held else None),
        "unload_profile": ((lambda: platform.unload_profile(held["logon"], held["profile"]))
                           if "profile" in held else None),
        "close_logon": ((lambda: platform.close_logon(held["logon"]))
                        if "logon" in held else None),
        # A profile is deleted only if loading one was attempted, and only for
        # the SID the token was judged to hold: never for state the run did not
        # make. A failed load may have made one, so the attempt is what counts.
        "delete_profile": ((lambda: platform.delete_profile(user_sid))
                           if "profile_attempted" in held and user_sid is not None
                           else None),
    }
    done = []
    for name in TEARDOWN:
        call = calls[name]
        if call is None:
            continue
        try:
            call()
        except Exception as e:  # noqa: BLE001 - every failure is recorded; the rest still run
            done.append(Step(name, False, f"{type(e).__name__}: {e}"))
        else:
            done.append(Step(name, True))
    return tuple(done)


def launch(plan: LaunchPlan, *, account: str, password: Secret,
           platform: LaunchPlatform) -> LaunchRecord:
    """Start the plan's process as `account`, wait for it, and tear down.

    Returns the record of every outcome. Raises only for an error that is not
    a platform's OSError (a defect), after teardown has run."""
    if not isinstance(password, Secret):
        raise TypeError("the runner's password is a Secret")
    run = _Run(platform, plan)
    held = run.held
    problems: list[str] = []
    token: TokenFacts | None = None
    process_token: TokenFacts | None = None
    exit_code: int | None = None
    captured: Captured | None = None
    outcome = Outcome.FAILED
    judged_sid: str | None = None
    try:
        held["logon"] = run.step("logon", lambda: platform.logon(account, password))
        token = run.step("token_facts", lambda: platform.token_facts(held["logon"]))
        problems = judge_token(plan, token)
        if problems:
            outcome = Outcome.REFUSED
            raise _TokenRefused
        judged_sid = token.user_sid
        logon_sid = token.logon_sid
        assert logon_sid is not None  # judge_token refused a token without one
        held["profile_attempted"] = True
        held["profile"] = run.step("load_profile",
                                   lambda: platform.load_profile(held["logon"], account))
        held["desktop"] = run.step("open_desktop",
                                   lambda: platform.open_desktop(held["logon"], plan,
                                                                 logon_sid))
        held["job"] = run.step("create_job", lambda: platform.create_job(plan.job_limit_flags))
        held["observer"] = run.step("start_observer",
                                    lambda: platform.start_observer(plan.observed_sids))
        held["process"] = run.step("create_suspended", lambda: platform.create_suspended(
            held["logon"], plan, held["desktop"], plan.environment_block()))
        process_token = run.step("process_token_facts",
                                 lambda: platform.process_token_facts(held["process"]))
        problems = judge_process_token(plan, token, process_token)
        if problems:
            outcome = Outcome.REFUSED
            raise _TokenRefused
        run.step("assign", lambda: platform.assign(held["job"], held["process"]))
        run.step("resume", lambda: platform.resume(held["process"]))
        exit_code = run.step("wait",
                             lambda: platform.wait(held["process"], plan.timeout_seconds))
        outcome = Outcome.TIMED_OUT if exit_code is None else Outcome.EXITED
        run.step("end_job", lambda: platform.end_job(held["job"]))
        captured = run.step("output", lambda: platform.output(held["process"]))
    except _TokenRefused:
        pass
    except _StepFailed:
        outcome = Outcome.FAILED
    finally:
        teardown = _teardown(platform, held, judged_sid)

    found: tuple[str, ...] = ()
    stdout = stderr = None
    truncated = False
    if captured is not None:
        found = disclosed(plan, captured.stdout, captured.stderr)
        truncated = captured.truncated
        if not found:
            stdout, stderr = captured.stdout, captured.stderr
    return LaunchRecord(
        plan=plan.as_document(),
        outcome=outcome,
        steps=tuple(run.steps),
        teardown=teardown,
        problems=tuple(problems),
        token=token,
        process_token=process_token,
        observation=held.get("observation"),
        exit_code=exit_code if outcome is Outcome.EXITED else None,
        stdout=stdout,
        stderr=stderr,
        output_truncated=truncated,
        disclosed=found,
    )
