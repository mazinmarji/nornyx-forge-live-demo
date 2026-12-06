"""The Codex provider under an executor contract: one run's launch plan."""

from __future__ import annotations

import pytest

from nornyx_forge.executor_codex import (
    CODEX_ENVIRONMENT_NAMES,
    ELEVATED_SANDBOX_OVERRIDE,
    SANDBOX_MODES,
    codex_arguments,
    plan_codex,
)
from nornyx_forge.executor_contract import load_contract
from nornyx_forge.executor_launch import (
    LaunchRefused,
    Secret,
    command_line_units,
    windows_command_line,
)
from tests.executor_fixtures import RUNNER, _rules, contract_document, gate_only_document

KEY = "sk-synthetic-0123456789"
ENV = {"PATH": "C:\\Windows\\System32", "ProgramData": "C:\\ProgramData",
       "SystemDrive": "C:", "SystemRoot": "C:\\Windows", "TEMP": "C:\\zr\\codex\\run\\tmp",
       "TMP": "C:\\zr\\codex\\run\\tmp", "USERPROFILE": "C:\\zr\\codex\\run\\profile"}
PROMPT = "Do the bounded goal."
RX = ["execute", "read"]


def _codex_document(base=None) -> dict:
    """The fixture's contract with what a Codex run needs: a run workspace
    beside the run home, CODEX_HOME and a key among the names, and Node with
    the package's bootstrap script for the Node form."""
    doc = base if base is not None else contract_document()
    doc["environment"]["names"] += ["CODEX_HOME", "PROVIDER_KEY", "SystemDrive"]
    principals = [p["id"] for p in doc["principals"] if p["role"] != "administrative"]

    def rules(required):
        return [r for r in _rules(required) if r["principal"] in principals]

    doc["objects"] += [
        {"id": "workspace", "class": "run", "kind": "directory",
         "path": "C:\\zr\\codex\\ws", "sha256": None, "access": []},
        {"id": "home_in_workspace", "class": "run", "kind": "directory",
         "path": "C:\\zr\\codex\\ws\\home", "sha256": None, "access": []},
        {"id": "node", "class": "provisioned", "kind": "file",
         "path": "C:\\zf\\node\\node.exe", "sha256": "4" * 64,
         "access": rules({"runner": RX})},
        {"id": "bootstrap", "class": "provisioned", "kind": "file",
         "path": "C:\\zf\\node\\codex\\bin\\codex.js", "sha256": "5" * 64,
         "access": rules({"runner": ["read"]})},
    ]
    doc["images"].append({"object": "node", "opened_by": "runner", "in_process_of": None,
                          "search": "application"})
    return doc


def _contract(base=None):
    return load_contract(_codex_document(base))


def _plan(c=None, **overrides):
    kwargs = dict(run_id="r1", runner="runner", image="provider", bootstrap=None,
                  workspace="workspace", home="run_home", sandbox="workspace-write",
                  prompt=PROMPT, environment={**ENV, "PROVIDER_KEY": Secret(KEY)},
                  timeout_seconds=600)
    kwargs.update(overrides)
    return plan_codex(c or _contract(), **kwargs)


def _refusal(c=None, **overrides) -> tuple[str, ...]:
    with pytest.raises(LaunchRefused) as e:
        _plan(c, **overrides)
    return e.value.problems


# --- the plan ---------------------------------------------------------------------

def test_the_binary_form_starts_codex_in_the_runs_workspace():
    plan = _plan()
    assert plan.account_sid == RUNNER
    assert plan.executable == "C:\\zf\\codex\\codex.exe"
    assert plan.command_line == (
        '"C:\\zf\\codex\\codex.exe" exec --json --cd C:\\zr\\codex\\ws '
        "--skip-git-repo-check --sandbox workspace-write "
        '-c "windows.sandbox=\\"elevated\\"" --color never "Do the bounded goal."')
    assert plan.working_directory == "C:\\zr\\codex\\ws"
    assert plan.arguments[plan.arguments.index("--cd") + 1] == plan.working_directory


def test_the_node_form_reads_the_bootstrap_script_first():
    plan = _plan(image="node", bootstrap="bootstrap")
    assert plan.executable == "C:\\zf\\node\\node.exe"
    assert plan.arguments[:2] == ("C:\\zf\\node\\codex\\bin\\codex.js", "exec")
    assert plan.arguments[1:] == _plan().arguments


def test_codex_home_is_the_contracts_run_home_and_the_key_stays_withheld():
    plan = _plan()
    env = dict(plan.environment)
    assert env["CODEX_HOME"] == "C:\\zr\\codex\\run"
    assert isinstance(env["PROVIDER_KEY"], Secret)
    assert KEY not in repr(plan.as_document())
    assert {n for n, _ in plan.environment} == {*ENV, "CODEX_HOME", "PROVIDER_KEY"}


def test_the_arguments_name_the_elevated_sandbox_and_end_with_the_prompt():
    args = codex_arguments(workspace_path="C:\\w", sandbox="read-only", prompt="p q")
    assert args[args.index("-c") + 1] == ELEVATED_SANDBOX_OVERRIDE == 'windows.sandbox="elevated"'
    assert args[-1] == "p q"
    assert SANDBOX_MODES == ("read-only", "workspace-write")
    assert "CODEX_HOME" in CODEX_ENVIRONMENT_NAMES


# --- refusals ---------------------------------------------------------------------

@pytest.mark.parametrize("backend", ["gate_principal_only", "codex_unelevated_sandbox"])
def test_a_contract_under_another_backend_is_refused(backend):
    doc = gate_only_document()
    doc["backend"] = backend
    problems = _refusal(_contract(doc))
    assert problems[0] == (
        f"the contract's backend is {backend}, not codex_elevated_sandbox: a Codex run "
        "is planned only under Codex's elevated sandbox")


@pytest.mark.parametrize(("bootstrap", "reason"), [
    ("absent", "bootstrap 'absent' is not an object of the contract"),
    ("run_home", "bootstrap 'run_home' is a run directory, not a provisioned file"),
    ("gate", "bootstrap 'gate' has no rule requiring that 'runner' read it"),
    ("provider", "bootstrap 'provider' is one of the contract's images, not a script "
                 "the image reads"),
])
def test_a_bootstrap_that_is_not_a_script_the_runner_reads_is_refused(bootstrap, reason):
    assert reason in _refusal(image="node", bootstrap=bootstrap)


@pytest.mark.parametrize(("field", "value", "reason"), [
    ("workspace", "absent", "workspace 'absent' is not an object of the contract"),
    ("workspace", "tools", "workspace 'tools' is a provisioned directory, not a run directory"),
    ("home", "absent", "home 'absent' is not an object of the contract"),
    ("home", "seed_config", "home 'seed_config' is a sealed file, not a run directory"),
])
def test_the_workspace_and_the_home_are_run_directories(field, value, reason):
    assert reason in _refusal(**{field: value})


@pytest.mark.parametrize(("workspace", "home"), [
    ("workspace", "workspace"),
    ("workspace", "home_in_workspace"),
    ("home_in_workspace", "workspace"),
])
def test_the_workspace_and_the_home_are_two_directories_neither_inside_the_other(
        workspace, home):
    assert (f"the workspace {workspace!r} and the home {home!r} are one directory or "
            "one holds the other") in _refusal(workspace=workspace, home=home)


def test_nesting_is_judged_without_letter_case():
    doc = _codex_document()
    next(o for o in doc["objects"] if o["id"] == "home_in_workspace")["path"] = (
        "C:\\ZR\\Codex\\WS\\home")
    assert ("the workspace 'workspace' and the home 'home_in_workspace' are one "
            "directory or one holds the other") in _refusal(
        load_contract(doc), home="home_in_workspace")


@pytest.mark.parametrize("sandbox", ["danger-full-access", "", "Read-Only"])
def test_no_sandbox_mode_but_the_two_is_spelled(sandbox):
    assert (f"sandbox {sandbox!r} is not one of read-only, workspace-write"
            in _refusal(sandbox=sandbox))


@pytest.mark.parametrize(("prompt", "reason"), [
    ("", "the prompt is empty"),
    ("-", "the prompt begins with a dash, which Codex reads as an option or as standard input"),
    ("--help me", "the prompt begins with a dash, which Codex reads as an option or as "
                  "standard input"),
])
def test_a_prompt_codex_would_not_read_as_the_prompt_is_refused(prompt, reason):
    assert reason in _refusal(prompt=prompt)


@pytest.mark.parametrize("name", CODEX_ENVIRONMENT_NAMES)
def test_the_contract_names_every_variable_a_codex_run_needs(name):
    doc = _codex_document()
    doc["environment"]["names"].remove(name)
    environment = {n: v for n, v in {**ENV, "PROVIDER_KEY": "k"}.items() if n != name}
    assert (f"the contract's environment does not name {name!r}, which a Codex run needs"
            in _refusal(load_contract(doc), environment=environment))


def test_the_run_does_not_supply_codex_home():
    problems = _refusal(environment={**ENV, "PROVIDER_KEY": "k", "CODEX_HOME": "C:\\elsewhere"})
    assert problems == ("the run supplies CODEX_HOME; it is set from the contract's home",)


def test_a_prompt_past_the_token_starts_limit_is_refused_not_shortened():
    base = command_line_units(_plan(prompt="x").command_line)
    fits = "x" * (1_023 - base + 1)
    assert command_line_units(_plan(prompt=fits).command_line) == 1_023
    problems = _refusal(prompt=fits + "x")
    assert problems == ("the command line is 1024 UTF-16 code units; "
                        "CreateProcessWithTokenW takes at most 1023",)


def test_every_reason_is_reported_once():
    doc = gate_only_document()
    problems = _refusal(_contract(doc), bootstrap="gate", image="node", sandbox="off",
                        prompt="-", environment={**ENV, "PROVIDER_KEY": "k",
                                                 "CODEX_HOME": "C:\\x"})
    assert len(problems) == len(set(problems)) >= 5
    assert problems[0].startswith("the contract's backend is gate_principal_only")


def test_the_command_line_is_the_windows_rule_applied_to_the_vector():
    plan = _plan(image="node", bootstrap="bootstrap", sandbox="read-only")
    assert plan.command_line == windows_command_line((plan.executable, *plan.arguments))
