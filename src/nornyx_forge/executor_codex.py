"""The Codex provider under an executor contract: one run's launch plan.

WHAT THIS IS. `plan_codex` turns an admitted executor contract and one Codex
run's inputs into the launch plan `executor_launcher.launch` carries out, or
refuses with every reason it finds. It decides the provider's form, its
argument vector, its working directory and its environment from the
contract, and from nothing on the host. It starts nothing and reads nothing.

THE BACKEND IS THE CONTRACT'S. Only a contract whose backend is Codex's
elevated sandbox is accepted, and the run says so on Codex's own command line
(`-c windows.sandbox="elevated"`), so the sandbox the run asks for is the one
the contract names, not whatever a seeded configuration file holds. The
sandbox mode is `read-only` or `workspace-write`; no other mode is spelled.

THE PROVIDER HAS TWO FORMS:
  binary          the contract's image is Codex's own executable, and the
                  vector is that executable's;
  node bootstrap  the image is Node, and the vector's first argument is the
                  package's bootstrap script: a provisioned file of the
                  contract that the runner's rule requires it to read.
The image is the contract's either way: a process's executable, opened by the
runner. Which form a run uses is the caller's choice, checked here.

THE WORKSPACE AND THE HOME ARE THE RUN'S. `--cd` names the contract's run
workspace, which is also the process's working directory; `CODEX_HOME` names
the contract's run home. Both are run directories: what one run makes and its
cycle removes, absent before it. They are two directories, and neither is
inside the other, since the sandbox lets a run write its workspace and the
home holds the configuration that run is under. Forge's own workspace is
never named.

THE ENVIRONMENT IS THE CONTRACT'S NAMES. The contract must name every one of
`CODEX_ENVIRONMENT_NAMES`. The run supplies a value for every name but
`CODEX_HOME`, which is set here from the home object; a run that supplies
`CODEX_HOME` itself is refused. That these names suffice for Codex to start
and to set up its sandbox is measured on a host, not argued here.

THE PROMPT IS ONE ARGUMENT, AND THE LAST. A prompt that is empty or begins
with a dash is refused: Codex reads `-` as "read the prompt from standard
input" and would read any other leading dash as an option. The whole command
line, prompt included, must fit the token start's limit
(`executor_launch.MAX_COMMAND_LINE`, in UTF-16 code units); a longer prompt is
refused by the plan, never shortened.

WHAT A PLAN DOES NOT ESTABLISH. That the host matches the contract, that the
run is authorized, that Codex's sandbox confines the run, or that the names
in the environment are sufficient. Those are the preflight's, the gate's and
a host measurement's.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from nornyx_forge.executor_contract import (
    Backend,
    ExecutorContract,
    Kind,
    StateClass,
    ancestors,
)
from nornyx_forge.executor_launch import LaunchPlan, LaunchRefused, Secret, plan_launch

#: The sandbox modes a run may ask for. Codex's third, which turns its
#: sandbox off, is not spelled.
SANDBOX_MODES = ("read-only", "workspace-write")

#: The only backend a Codex run is planned under.
CODEX_BACKEND = Backend.CODEX_ELEVATED

#: The names the contract's environment must hold for a Codex run.
#: `CODEX_HOME` is set here; the run supplies the rest. `SystemDrive` is
#: among them because Windows expands the ProgramData known folder's stored
#: location through it: without it that folder does not resolve, which the
#: launch platform's Windows tests measure.
CODEX_ENVIRONMENT_NAMES = ("CODEX_HOME", "PATH", "ProgramData", "SystemDrive",
                           "SystemRoot", "TEMP", "TMP", "USERPROFILE")

#: The configuration override that names the contract's backend to Codex.
ELEVATED_SANDBOX_OVERRIDE = 'windows.sandbox="elevated"'


def codex_arguments(*, workspace_path: str, sandbox: str, prompt: str,
                    bootstrap_path: str | None = None) -> tuple[str, ...]:
    """The vector after the image: the bootstrap script first in the Node
    form, then `exec` and its options, the prompt last. Builds; refuses
    nothing."""
    return (
        *((bootstrap_path,) if bootstrap_path is not None else ()),
        "exec",
        "--json",
        "--cd", workspace_path,
        "--skip-git-repo-check",
        "--sandbox", sandbox,
        "-c", ELEVATED_SANDBOX_OVERRIDE,
        "--color", "never",
        prompt,
    )


def _run_directory(contract: ExecutorContract, object_id: str, what: str,
                   problems: list[str]) -> str | None:
    obj = next((o for o in contract.objects if o.id == object_id), None)
    if obj is None:
        problems.append(f"{what} {object_id!r} is not an object of the contract")
        return None
    if obj.state is not StateClass.RUN or obj.kind is not Kind.DIRECTORY:
        problems.append(f"{what} {object_id!r} is a {obj.state.value} {obj.kind.value}, "
                        "not a run directory")
        return None
    return obj.path


def _within(inner: str, outer: str) -> bool:
    """Whether `inner` is `outer` or below it, without regard to case."""
    return inner.lower() == outer.lower() or outer.lower() in (
        a.lower() for a in ancestors(inner))


def plan_codex(contract: ExecutorContract, *, run_id: str, runner: str, image: str,
               bootstrap: str | None, workspace: str, home: str, sandbox: str,
               prompt: str, environment: Mapping[str, str | Secret],
               timeout_seconds: int) -> LaunchPlan:
    """A launch plan for one Codex run, or LaunchRefused with every reason
    found here and every reason `plan_launch` finds. `bootstrap` is None for
    the binary form and the bootstrap script's object id for the Node form;
    `workspace` and `home` name run directories of the contract."""
    problems: list[str] = []
    if contract.backend is not CODEX_BACKEND:
        problems.append(f"the contract's backend is {contract.backend.value}, not "
                        f"{CODEX_BACKEND.value}: a Codex run is planned only under "
                        "Codex's elevated sandbox")

    bootstrap_path: str | None = None
    if bootstrap is not None:
        script = next((o for o in contract.objects if o.id == bootstrap), None)
        if script is None:
            problems.append(f"bootstrap {bootstrap!r} is not an object of the contract")
        elif script.state is not StateClass.PROVISIONED or script.kind is not Kind.FILE:
            problems.append(f"bootstrap {bootstrap!r} is a {script.state.value} "
                            f"{script.kind.value}, not a provisioned file")
        elif not any(rule.principal == runner and "read" in rule.required
                     for rule in script.access):
            problems.append(f"bootstrap {bootstrap!r} has no rule requiring that "
                            f"{runner!r} read it")
        else:
            bootstrap_path = script.path
        if any(i.object == bootstrap for i in contract.images):
            problems.append(f"bootstrap {bootstrap!r} is one of the contract's images, "
                            "not a script the image reads")

    workspace_path = _run_directory(contract, workspace, "workspace", problems)
    home_path = _run_directory(contract, home, "home", problems)
    if workspace_path is not None and home_path is not None and (
            _within(workspace_path, home_path) or _within(home_path, workspace_path)):
        problems.append(f"the workspace {workspace!r} and the home {home!r} are one "
                        "directory or one holds the other")

    if sandbox not in SANDBOX_MODES:
        problems.append(f"sandbox {sandbox!r} is not one of {', '.join(SANDBOX_MODES)}")
    if not isinstance(prompt, str) or not prompt:
        problems.append("the prompt is empty")
    elif prompt.startswith("-"):
        problems.append("the prompt begins with a dash, which Codex reads as an option "
                        "or as standard input")

    names = set(contract.environment_names)
    for name in CODEX_ENVIRONMENT_NAMES:
        if name not in names:
            problems.append(f"the contract's environment does not name {name!r}, "
                            "which a Codex run needs")
    if "CODEX_HOME" in environment:
        problems.append("the run supplies CODEX_HOME; it is set from the contract's home")

    supplied: dict[str, str | Secret] = {
        n: v for n, v in environment.items() if n != "CODEX_HOME"}
    if home_path is not None and "CODEX_HOME" in names:
        supplied["CODEX_HOME"] = home_path
    arguments: Sequence[str] = codex_arguments(
        workspace_path=workspace_path or "", sandbox=sandbox,
        prompt=prompt if isinstance(prompt, str) else "", bootstrap_path=bootstrap_path)
    try:
        plan = plan_launch(contract, run_id=run_id, runner=runner, image=image,
                           arguments=arguments, working_directory=workspace,
                           environment=supplied, timeout_seconds=timeout_seconds)
    except LaunchRefused as refused:
        known = set(problems)
        problems.extend(p for p in refused.problems if p not in known)
        raise LaunchRefused(problems) from None
    if problems:
        raise LaunchRefused(problems)
    return plan
