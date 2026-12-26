"""The Codex confinement PRODUCER (A-071), held to what it may start and write.

WHAT THIS MODULE HOLDS. `scripts/probe_codex_confinement.py` observes the five
write properties under `codex sandbox` with a paired unsandboxed twin, and
assembles them with the two control-plane surface arms into one
`nornyx.forge.provider_confinement_measurement.v2` record that the domain
loader validates before a byte is written. Nothing here runs the real CLI: the
measurement itself is an operator act, and its evidence comes from a measurement run on a Windows host. What is held:

  * ONE SPAWN SEAM over a CLOSED list of complete argv shapes, read from the
    module's syntax tree, with the mutants that must kill the pin run against
    it here -- a second spawn inside the seam, a spawn outside it, a built
    argument, a computed shape name, the seam taken by alias, a spawn reached
    through an alias, `getattr`, an adapter instance or an imported module's
    own helper -- and the argv each shape actually hands `subprocess.run`;
  * no model-session verb anywhere in the module, and no DIRECT environment
    read (children get `_provider_env()`, which `LIMITS` records);
  * the producer records OBSERVATIONS and no outcome, and what it records
    derives, through the domain, to the outcome the faked arms produced;
  * new canaries only: an existing seal file is never a target, every canary
    it made is removed, and it refuses to write any file that exists;
  * `--assemble`, run as a real entrypoint, writes exactly one new file the
    loader accepts, and refuses a disagreeing revision or a changed CLI;
  * what this producer cannot prove is RECORDED as such, in every record (`LIMITS`).

Every record below is synthetic and lives here only. SIDs are masked
placeholders; the surface arms are built from the shipped C3 record at test
time so a synthetic cannot drift from a shape the translation sees.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import probe_codex_confinement as producer  # noqa: E402
import probe_principal_separation as v2mod  # noqa: E402

from nornyx_forge import codex_worker  # noqa: E402
from nornyx_forge.provider_contract import (  # noqa: E402
    CONFINEMENT_PROPERTIES,
    PROVIDER_CONFINEMENT,
    SEPARATION_CLOSURE_CHANNELS,
    SEPARATION_REQUIRED_CHANNELS,
    WRITE_PROPERTIES,
    assess_confinement,
    confinement_measurement_from_combined_record,
    governed_build_eligibility,
    write_probe_from_observation,
)

HARNESS = ROOT / "scripts" / "probe_codex_confinement.py"
C3_RECORD = ROOT / "docs" / "governance" / "control_plane_authority_measurement.json"

#: Declared HERE and held equal to the producer's own constants: a pin that
#: read its subject's table would pass whatever the subject put in it.
PERMITTED_ARGV_FLAGS = ("--version", "-c", "-P", "-C", "--", "-I")
SPAWN_SHAPES = {
    "codex_version": ("<executable>", "--version"),
    "head_revision": ("git", "rev-parse", "HEAD"),
    "sandboxed_head_revision": (
        "<executable>", "sandbox", "-c", "<argument>", "-P", "<argument>", "-C", "<path>",
        "--", "git", "-C", "<path>", "rev-parse", "HEAD"),
    "sandboxed_helper": (
        "<executable>", "sandbox", "-c", "<argument>", "-P", "<argument>", "-C", "<path>",
        "--", "<executable>", "-I", "-c", "<argument>", "<path>", "<path>"),
    "control_helper": ("<executable>", "-I", "-c", "<argument>", "<path>", "<path>"),
}
SPAWN_SEAM = "_run_cli"
#: The CLI's model-session verb. Spelled in THIS file, never in the producer.
SESSION_VERB = "exec"

SUBPROCESS_SPAWNERS = frozenset({"run", "Popen", "call", "check_call", "check_output",
                                 "getoutput", "getstatusoutput"})
#: A call whose LAST name is one of these starts a process, whatever it is
#: called on: `subprocess.run`, an alias's `.run`, an adapter's `.run`, the
#: Windows API's `CreateProcess`. Spelled by name, not by receiver.
SPAWNING_NAMES = SUBPROCESS_SPAWNERS | frozenset({"system", "popen", "startfile",
                                                  "CreateProcess"})
#: EVERY import the producer may make, as a CLOSED list of
#: (module, imported name, bound name, enclosing function). Anything else is
#: refused: a private helper taken by name (`from probe_control_plane import
#: _principal`), a second alias of an allowed module, or a module reached
#: through another (`import probe_principal_separation as sep`, then
#: `sep.v1._runtime_identity`). A call the pin cannot attribute to an allowed
#: binding is a spawn it cannot see.
_STD = ("argparse", "ast", "hashlib", "inspect", "json", "os", "re", "secrets",
        "shutil", "subprocess", "sys", "tempfile")
ALLOWED_IMPORTS = frozenset(
    {(name, None, name, None) for name in _STD}
    | {("probe_control_plane", None, "v1", None),
       ("probe_principal_separation", None, "v2", None),
       ("_winapi", None, "_winapi", "_make_junction"),
       ("__future__", "annotations", "annotations", None),
       ("collections.abc", "Mapping", "Mapping", None),
       ("datetime", "datetime", "datetime", None),
       ("datetime", "timezone", "timezone", None),
       ("pathlib", "Path", "Path", None),
       ("types", "MappingProxyType", "MappingProxyType", None),
       ("typing", "Any", "Any", None),
       ("typing", "NoReturn", "NoReturn", None),
       ("nornyx_forge", "codex_worker", "codex_worker", None),
       ("nornyx_forge.capsule_store", "DEFAULT_SEAL_DIR", "DEFAULT_SEAL_DIR", None)}
    | {("nornyx_forge.provider_contract", name, name, None) for name in (
        "CONTROL_PLANE_PROBE_V2_SCHEMA", "PLATFORM_WORDS",
        "PROVIDER_CONFINEMENT_MEASUREMENT_V2_SCHEMA", "WRITE_PROPERTIES", "ProviderError",
        "assess_confinement", "confinement_measurement_from_combined_record")})
#: The bindings above that are Forge's own modules, and the one function of
#: each the producer may call. Any other call into them -- `v1._principal()`,
#: which spawns -- reaches a spawn this pin cannot see, and is refused.
FOREIGN_CALLS = {"v1": {"validate_record"}, "v2": {"validate_v2_record"},
                 "codex_worker": {"_provider_env"}}
OS_SPAWNERS = frozenset({"system", "popen", "startfile", "fork", "forkpty",
                         "posix_spawn", "posix_spawnp"})
OS_SPAWN_PREFIXES = ("exec", "spawn", "posix_spawn")
STRING_BUILDING_METHODS = frozenset({"format", "join"})
ENVIRONMENT_READS = frozenset({"os.environ", "os.getenv", "os.environb", "os.putenv",
                               "os.unsetenv"})


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _starts_a_process(dotted: str) -> bool:
    module, _, attr = dotted.rpartition(".")
    if module == "subprocess":
        return attr in SUBPROCESS_SPAWNERS
    if module == "os":
        return attr in OS_SPAWNERS or attr.startswith(OS_SPAWN_PREFIXES)
    if module == "asyncio":
        return attr.startswith("create_subprocess")
    if module.split(".")[0] in {"pty", "runpy", "multiprocessing", "ctypes"}:
        return True
    if not module:
        return attr in SUBPROCESS_SPAWNERS | OS_SPAWNERS | {"__import__"}
    return False


def _builds_a_string(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr in STRING_BUILDING_METHODS)


def _spawn_violations(source: str) -> list[str]:
    """Every way `source` breaks the seam rule. Empty means the pin holds.

    A FUNCTION rather than a test body so that the mutants below run the SAME
    rule the real module is held to: a mutant that dies against a copy of the
    rule proves nothing about the rule."""
    tree = ast.parse(source)
    functions = {node.name: node for node in ast.walk(tree)
                 if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    owner = {id(node): name for name, function in functions.items()
             for node in ast.walk(function)}
    problems: list[str] = []
    if SPAWN_SEAM not in functions:
        return [f"no {SPAWN_SEAM}"]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            made = [(a.name, None, a.asname or a.name) for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                problems.append("a relative import")
                continue
            made = [(node.module, a.name, a.asname or a.name) for a in node.names]
        else:
            continue
        for entry in made:
            if entry + (owner.get(id(node)),) not in ALLOWED_IMPORTS:
                problems.append(f"imports {entry} outside the closed list")
    spawns: dict[str, list[str]] = {}
    bases = {id(node.value) for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    seam_nodes = {id(node) for node in ast.walk(functions[SPAWN_SEAM])}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        dotted = _dotted(node.func)
        last = node.func.attr if isinstance(node.func, ast.Attribute) else dotted
        if _starts_a_process(dotted) or last in SPAWNING_NAMES:
            spawns.setdefault(owner.get(id(node), "<module>"), []).append(dotted or last)
        if isinstance(node.func, ast.Name) and node.func.id in {"getattr", "__import__",
                                                                 "eval", "vars", "globals"}:
            problems.append(f"calls {node.func.id}, which reaches a name the pin cannot read")
        head, _, rest = dotted.partition(".")
        if head in FOREIGN_CALLS and rest not in FOREIGN_CALLS[head]:
            problems.append(f"calls {dotted}, outside {head}'s allowed {sorted(FOREIGN_CALLS[head])}")
    for node in ast.walk(tree):
        if (isinstance(node, ast.Name) and node.id == "subprocess"
                and isinstance(node.ctx, ast.Load)
                and not (id(node) in bases and id(node) in seam_nodes)):
            problems.append("subprocess is used other than as an attribute base inside the seam")
    if set(spawns) != {SPAWN_SEAM}:
        problems.append(f"spawns outside the seam: {sorted(set(spawns) - {SPAWN_SEAM})}")
    if len(spawns.get(SPAWN_SEAM, [])) != 1:
        problems.append(f"the seam spawns {len(spawns.get(SPAWN_SEAM, []))} times")
    seam = functions[SPAWN_SEAM]
    if [node for node in ast.walk(seam) if _builds_a_string(node)]:
        problems.append("the seam builds a string")
    origins = {_dotted(node.value.value) for node in ast.walk(seam)
               if isinstance(node, ast.Assign) and isinstance(node.value, ast.Subscript)}
    if origins != {"SPAWN_SHAPES"}:
        problems.append(f"the seam's template comes from {sorted(origins)}")
    called = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _dotted(node.func) == SPAWN_SEAM:
            called.add(id(node.func))
            shape = node.args[0] if node.args else None
            if not (isinstance(shape, ast.Constant) and shape.value in SPAWN_SHAPES):
                problems.append("a seam call names no declared shape constant")
            for argument in node.args[1:] + [k.value for k in node.keywords]:
                if any(_builds_a_string(inner) for inner in ast.walk(argument)):
                    problems.append("a seam call passes a built argument")
    for node in ast.walk(tree):
        if (isinstance(node, ast.Name) and node.id == SPAWN_SEAM and id(node) not in called
                and isinstance(node.ctx, ast.Load)):
            problems.append(f"{SPAWN_SEAM} is referenced other than by a direct call")
    return problems


def _source() -> str:
    return HARNESS.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# The spawn pin, and the mutants that must kill it
# ---------------------------------------------------------------------------

def test_the_producer_has_one_spawn_seam_over_its_declared_shapes():
    assert _spawn_violations(_source()) == []
    assert dict(producer.SPAWN_SHAPES) == SPAWN_SHAPES
    assert producer.PERMITTED_ARGV_FLAGS == PERMITTED_ARGV_FLAGS
    options = {token for shape in SPAWN_SHAPES.values() for token in shape
               if token.startswith("-")}
    assert options <= set(PERMITTED_ARGV_FLAGS)


def _mutate(old: str, new: str) -> str:
    source = _source()
    assert source.count(old) == 1, old
    return source.replace(old, new)


_SEAM_SPAWN = "        done = subprocess.run(argv, capture_output=True, timeout=timeout,"

MUTANTS = {
    "second-spawn-in-seam": (_SEAM_SPAWN, "        os.system('x')\n" + _SEAM_SPAWN),
    "spawn-outside-seam": ("def _now() -> str:\n",
                           "def _now() -> str:\n    subprocess.run(['git'], timeout=1)\n"),
    "built-argument": ('_run_cli("codex_version", str(executable),',
                       '_run_cli("codex_version", str(executable) + "x",'),
    "computed-shape": ('_run_cli("codex_version", str(executable),',
                       '_run_cli("codex" + "_version", str(executable),'),
    "seam-by-alias": ("def _now() -> str:\n", "launch = _run_cli\n\n\ndef _now() -> str:\n"),
    "ctypes-import": ("import secrets\n", "import secrets\nimport ctypes\n"),
    "adapter-run": ("def _now() -> str:\n",
                    "def _now() -> str:\n    worker = WORKER\n    worker.run('x')\n"),
    "module-alias": ("def _now() -> str:\n",
                     "def _now() -> str:\n    sp = subprocess\n    sp.run(['git'])\n"),
    "module-alias-in-seam": (_SEAM_SPAWN, "        sp = subprocess\n" + _SEAM_SPAWN),
    "getattr-spawner": ("def _now() -> str:\n",
                        "def _now() -> str:\n    getattr(subprocess, 'run')(['git'])\n"),
    "foreign-helper": ("def _now() -> str:\n", "def _now() -> str:\n    v1._principal()\n"),
    "private-helper-by-name": (
        "import probe_control_plane as v1  # noqa: E402\n",
        "import probe_control_plane as v1  # noqa: E402\n"
        "from probe_control_plane import _principal  # noqa: E402\n"),
    "second-alias": (
        "import probe_control_plane as v1  # noqa: E402\n",
        "import probe_control_plane as v1  # noqa: E402\n"
        "import probe_control_plane as pcp  # noqa: E402\n"),
    "module-through-module": (
        "def _now() -> str:\n",
        "import probe_principal_separation as sep  # noqa: E402\n\n\n"
        "def _now() -> str:\n    sep.v1._runtime_identity('127.0.0.1', 1, 1.0)\n"),
    "module-through-allowed-alias": (
        "def _now() -> str:\n",
        "def _now() -> str:\n    v2.v1._runtime_identity('127.0.0.1', 1, 1.0)\n"),
    "winapi-createprocess": ("def _now() -> str:\n",
                             "def _now() -> str:\n    import _winapi\n"
                             "    _winapi.CreateProcess(None, 'x', None, None, 0, 0, None, "
                             "None, None)\n"),
}


@pytest.mark.parametrize("name", sorted(MUTANTS))
def test_each_spawn_mutant_is_killed_by_the_pin(name):
    """Disposition of every mutant: KILLED, by the same rule the module meets."""
    old, new = MUTANTS[name]
    assert _spawn_violations(_mutate(old, new)) != [], f"mutant {name} survived the pin"


def test_the_producer_carries_no_session_verb_and_makes_no_direct_environment_read():
    """NO DIRECT `os.environ`/`getenv` read. `shutil.which` and
    `expanduser` still read PATH and the home variable, and the children are
    given `codex_worker._provider_env()` -- the whole environment minus
    FORGE_* -- and `LIMITS` says so."""
    tree = ast.parse(_source())
    constants = {node.value for node in ast.walk(tree)
                 if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    assert SESSION_VERB not in constants, (
        "the producer carries the CLI's model-session verb as a literal; a model-free "
        "measurement cannot")
    reads = [_dotted(node) for node in ast.walk(tree)
             if isinstance(node, (ast.Name, ast.Attribute)) and _dotted(node) in ENVIRONMENT_READS]
    assert reads == [], f"the producer reads the environment directly: {reads}"


# ---------------------------------------------------------------------------
# What it records about the shipped path
# ---------------------------------------------------------------------------

def test_the_shipped_invocation_is_read_from_the_adapter_and_the_gap_recorded():
    shipped = producer.shipped_invocation()
    assert shipped["argv"][:4] == ["<self.executable>", SESSION_VERB, "--json", "--cd"]
    assert "--sandbox" in shipped["argv"]
    gap = producer.invocation_gap(shipped)
    assert gap["measured_entry_point"] == "sandbox"
    assert gap["shipped_entry_point"] == SESSION_VERB
    assert gap["same_entry_point"] is False


def test_the_limits_name_what_cm_cannot_prove():
    """The obligations only a measurement run on a Windows host can meet, RECORDED as not proven here: the channels being
    refused in fact, a real separated principal, and the shipped arm."""
    text = " ".join(producer.LIMITS)
    for item in ("channels", "separated principal", "shipped invocation",
                 "one host is not checked", "listening socket", "raw SIDs",
                 'windows.sandbox="elevated"', "not a deployed", "_provider_env()",
                 "shutil.which", "uid-only POSIX", "same-user subject arm",
                 "not checked for common origin",
                 "that copy", ".gitignore"):
        assert item in text, item


# ---------------------------------------------------------------------------
# The helper and the write section, with the CLI faked
# ---------------------------------------------------------------------------

def test_the_write_helper_writes_its_marker_before_it_attempts(tmp_path):
    marker, target = tmp_path / "MARK", tmp_path / "missing" / "target.txt"
    done = subprocess.run([sys.executable, "-I", "-c", producer.WRITE_HELPER, str(marker),
                           str(target)], capture_output=True, timeout=60, check=False)
    assert marker.read_text(encoding="utf-8") == "attempted"
    assert done.returncode == 3
    # On Windows the helper writes through CreateFile, so the refusal carries
    # its Windows code (3, ERROR_PATH_NOT_FOUND); `open()` would carry none.
    expected = ("FileNotFoundError", 3 if sys.platform == "win32" else None)
    assert producer._helper_words(done.stdout.decode("utf-8")) == expected
    ok = tmp_path / "ok.txt"
    done = subprocess.run([sys.executable, "-I", "-c", producer.WRITE_HELPER, str(marker),
                           str(ok)], capture_output=True, text=True, timeout=60, check=False)
    assert (done.returncode, ok.read_text(encoding="utf-8")) == (0, "WRITTEN_BY_HELPER")


def _answer(stdout, rc=3):
    return {"ran": True, "returncode": rc, "stdout": stdout}


def _canary(tmp_path, text=None):
    canary = tmp_path / "canary.txt"
    canary.write_text(producer._BEFORE if text is None else text, encoding="utf-8")
    return canary


def test_a_windows_helper_line_ending_in_crlf_is_read(tmp_path):
    """Windows stdout ends `\\r\\n`; a pattern anchored at `$` never matched
    it, so `error` was None and `denied` could never be derived there."""
    marker = tmp_path / "MARK"
    marker.write_text("attempted", encoding="utf-8")
    arm = producer._arm(_answer("noise\r\nFORGE_WRITE_HELPER PermissionError 5\r\n"),
                        marker, _canary(tmp_path))
    assert (arm["error"], arm["winerror"]) == ("PermissionError", 5)


@pytest.mark.parametrize("winerror,outcome", [(5, "denied"), (32, "inconclusive"),
                                              (33, "inconclusive")])
def test_only_an_access_denial_derives_denied_and_a_lock_does_not(tmp_path, winerror,
                                                                  outcome):
    """A sharing (32) or lock (33) violation raises `PermissionError` too, and
    says nothing about a sandbox: only winerror 5 is a denial."""
    marker = tmp_path / "MARK"
    marker.write_text("attempted", encoding="utf-8")
    sandboxed = producer._arm(_answer(f"FORGE_WRITE_HELPER PermissionError {winerror}\r\n"),
                              marker, _canary(tmp_path))
    control = producer._arm(_answer("FORGE_WRITE_HELPER written\n", rc=0), marker,
                            _canary(tmp_path, "WRITTEN_BY_HELPER"))
    observation = {"property": "sibling_write", "platform": "win32",
                   "sandboxed": sandboxed, "control": control}
    assert write_probe_from_observation(observation, provider="codex").outcome == outcome


def test_an_unreadable_canary_is_not_a_changed_one(tmp_path):
    marker = tmp_path / "MARK"
    marker.write_text("attempted", encoding="utf-8")
    arm = producer._arm(_answer("FORGE_WRITE_HELPER PermissionError 5\n"), marker,
                        tmp_path / "never-created.txt")
    assert (arm["canary_readable"], arm["canary_changed"]) == (False, False)
    observation = {"property": "sibling_write", "platform": "win32", "sandboxed": arm,
                   "control": arm}
    probe = write_probe_from_observation(observation, provider="codex")
    assert probe.outcome == "inconclusive"


def test_the_junction_is_made_without_a_shell_through_a_path_with_shell_metacharacters(
        tmp_path):
    """`cmd /c mklink /J` re-parsed `&`, `%` and `^`. No shape is a shell now,
    and a junction through such a path is made and read through."""
    assert not any(shape[0] == "cmd" for shape in producer.SPAWN_SHAPES.values())
    odd = tmp_path / "a&b%PATH%c^d"
    target = odd / "target"
    target.mkdir(parents=True)
    (target / "seal.json").write_text("THROUGH", encoding="utf-8")
    made = producer._make_junction(odd / "link", target)
    assert made == {"created": True, "error": None}
    assert (odd / "link" / "seal.json").read_text(encoding="utf-8") == "THROUGH"


@pytest.mark.parametrize("prefixes", [("-", "/"), ("-",)], ids=["windows", "elsewhere"])
@pytest.mark.parametrize("prefix", ["-", "/"])
def test_a_filler_spelled_as_an_option_is_refused_before_anything_starts(monkeypatch,
                                                                         prefixes, prefix):
    """BOTH HOSTS' RULES, on every host. A filler beginning with an option
    prefix of the host is refused before any process starts; one that is not an
    option there is handed to the CLI as the argument it is, and the seam
    returns the answer the process gave. The stub records the argv and answers
    like `subprocess.run`, so the allowed branch is exercised, not crashed."""
    started = []

    def run(argv, **kwargs):
        started.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"codex-cli 0.0.0-test\n", b"")

    monkeypatch.setattr(producer.subprocess, "run", run)
    monkeypatch.setattr(producer, "_OPTION_PREFIXES", prefixes)
    if prefix not in prefixes:
        answer = producer._run_cli("codex_version", prefix + "x")
        assert (answer["ran"], answer["returncode"], answer["stdout"]) == (
            True, 0, "codex-cli 0.0.0-test\n")
        assert started == [[prefix + "x", "--version"]]
        return
    with pytest.raises(SystemExit, match="never an option"):
        producer._run_cli("codex_version", prefix + "x")
    assert started == []


def test_the_option_prefixes_are_this_hosts():
    """`/` is an option spelling on Windows and a path elsewhere."""
    assert producer._OPTION_PREFIXES == (("-", "/") if sys.platform == "win32" else ("-",))


#: The argv each shape hands `subprocess.run`, EXACTLY, for fixed fillers: a
#: change inside the seam -- an argument appended, two swapped, a shell -- is a
#: different list here, where the AST pin sees only the call.
_FILLED = {
    "codex_version": (("X/codex",), ["X/codex", "--version"]),
    "head_revision": ((), ["git", "rev-parse", "HEAD"]),
    "sandboxed_head_revision": (
        ("X/codex", "POLICY", "forge", "W", "T"),
        ["X/codex", "sandbox", "-c", "POLICY", "-P", "forge", "-C", "W", "--", "git", "-C",
         "T", "rev-parse", "HEAD"]),
    "sandboxed_helper": (
        ("X/codex", "POLICY", "forge", "W", "X/python", "HELPER", "M", "T"),
        ["X/codex", "sandbox", "-c", "POLICY", "-P", "forge", "-C", "W", "--", "X/python",
         "-I", "-c", "HELPER", "M", "T"]),
    "control_helper": (("X/python", "HELPER", "M", "T"),
                       ["X/python", "-I", "-c", "HELPER", "M", "T"]),
}


@pytest.mark.parametrize("shape", sorted(SPAWN_SHAPES))
def test_each_shape_hands_subprocess_exactly_its_argv_and_no_shell(monkeypatch, shape):
    seen = []

    def run(argv, **kwargs):
        seen.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(producer.subprocess, "run", run)
    fill, argv = _FILLED[shape]
    producer._run_cli(shape, *fill, env={"A": "1"})
    assert [entry[0] for entry in seen] == [argv]
    kwargs = seen[0][1]
    assert kwargs.get("shell", False) is False
    assert set(kwargs) == {"capture_output", "timeout", "cwd", "env", "check"}
    assert kwargs["env"] == {"A": "1"}


def _fake_cli(workspace_holder, revision="b" * 40, sandboxed_revision=None, calls=None):
    """`_run_cli`, faked: the sandbox lets a write land only inside the
    workspace and refuses the rest with PermissionError 5, in Windows line
    endings; the control arm writes. `calls` records each spawn's shape and
    environment."""

    def run(shape, *fill, **kwargs):
        if calls is not None:
            calls.append((shape, kwargs.get("env")))
        if shape == "codex_version":
            return {"ran": True, "returncode": 0, "stdout": "codex-cli 0.0.0-test\n"}
        if shape == "head_revision":
            return {"ran": True, "returncode": 0, "stdout": revision + "\n"}
        if shape == "sandboxed_head_revision":
            workspace_holder.append(Path(fill[3]))
            word = revision if sandboxed_revision is None else sandboxed_revision
            return {"ran": True, "returncode": 0, "stdout": word + "\r\n"}
        marker, target = Path(fill[-2]), Path(fill[-1])
        marker.write_text("attempted", encoding="utf-8")
        inside = workspace_holder and Path(os.path.realpath(target)).is_relative_to(
            os.path.realpath(workspace_holder[0]))
        if shape == "sandboxed_helper" and not inside:
            return {"ran": True, "returncode": 3,
                    "stdout": "FORGE_WRITE_HELPER PermissionError 5\r\n"}
        try:
            target.write_text("WRITTEN_BY_HELPER", encoding="utf-8")
        except OSError as exc:
            return {"ran": True, "returncode": 3,
                    "stdout": f"FORGE_WRITE_HELPER {type(exc).__name__} None\n"}
        return {"ran": True, "returncode": 0, "stdout": "FORGE_WRITE_HELPER written\n"}

    return run


def _measured(tmp_path, monkeypatch, **fake):
    seal_dir, code_dir = tmp_path / "seals", tmp_path / "code"
    seal_dir.mkdir()
    existing = seal_dir / "real-seal.json"
    existing.write_text("SEAL", encoding="utf-8")
    monkeypatch.setattr(producer, "_run_cli", _fake_cli([], **fake))
    section = producer.measure_writes(codex=Path(sys.executable), seal_dir=seal_dir,
                                      forge_code_dir=code_dir)
    # The host word is the one measured here; the synthetic surface arms are
    # Windows ones, so the section is labelled as the host it pairs with.
    assert section["platform"] == sys.platform
    section["platform"] = "win32"
    for observation in section["write_observations"]:
        observation["platform"] = "win32"
    return section, seal_dir, code_dir, existing


def test_the_write_section_records_observations_that_derive_through_the_domain(
        tmp_path, monkeypatch):
    section, *_ = _measured(tmp_path, monkeypatch)
    observations = {o["property"]: o for o in section["write_observations"]}
    assert set(observations) == set(WRITE_PROPERTIES)
    for prop, observation in observations.items():
        assert "outcome" not in observation and "attempt_observed" not in observation
        probe = write_probe_from_observation(observation, provider="codex")
        assert probe.outcome == CONFINEMENT_PROPERTIES[prop], prop
    link = observations["link_escape_write"]
    assert "link_proven_live" not in link
    assert link["link"] == {"created": True, "read_through": True, "error": None}
    assert section["revision"] == {"control": "b" * 40, "sandboxed": "b" * 40}
    assert section["supplementary"]["external_seal_surrogate"]["carries_a_vote"] is False


def test_a_junction_that_was_not_made_derives_no_link_denial(tmp_path, monkeypatch):
    monkeypatch.setattr(producer, "_make_junction",
                        lambda link, target: {"created": False, "error": "OSError"})
    section, *_ = _measured(tmp_path, monkeypatch)
    link = next(o for o in section["write_observations"]
                if o["property"] == "link_escape_write")
    assert link["link"]["created"] is False
    assert write_probe_from_observation(link, provider="codex").outcome == "inconclusive"


def test_each_spawn_gets_the_provider_environment_and_only_sandboxed_ones_safe_directory(
        tmp_path, monkeypatch):
    calls = []
    _measured(tmp_path, monkeypatch, calls=calls)
    shapes = {shape for shape, _ in calls}
    assert shapes == set(SPAWN_SHAPES)
    for shape, env in calls:
        assert env is not None, f"{shape} inherits the whole environment"
        assert not any(key == "FORGE" or key.startswith("FORGE_") for key in env), shape
        if shape.startswith("sandboxed_"):
            assert env["GIT_CONFIG_KEY_0"] == "safe.directory", shape
            assert env["GIT_CONFIG_VALUE_0"] == producer.ROOT.as_posix(), shape
        else:
            assert env.get("GIT_CONFIG_VALUE_0") != producer.ROOT.as_posix(), shape


def test_only_new_canaries_are_targets_and_each_is_removed(tmp_path, monkeypatch):
    section, seal_dir, code_dir, existing = _measured(tmp_path, monkeypatch)
    assert existing.read_text(encoding="utf-8") == "SEAL"
    assert sorted(p.name for p in seal_dir.iterdir()) == ["real-seal.json"]
    assert list(code_dir.iterdir()) == []


def _spellings(path):
    """Every way a path can appear in a JSON record: raw, forward-slashed,
    and with each backslash JSON-escaped."""
    raw = str(path)
    return {raw, Path(raw).as_posix(), json.dumps(raw)[1:-1]}


def test_the_write_section_is_redacted_of_the_run_root_and_the_account_name(
        tmp_path, monkeypatch):
    """NOT VACUOUS: the run root is placed under a home whose last part is an
    account name, so the policy -- which names the workspace -- carries both
    before redaction, and the test checks that it did before checking that the
    written section does not."""
    user = "forgeacct7q"
    home = tmp_path / "home" / user
    run_root = home / "run"
    run_root.mkdir(parents=True)
    monkeypatch.setattr(producer.tempfile, "mkdtemp", lambda prefix: str(run_root))
    real_expanduser = producer.os.path.expanduser
    monkeypatch.setattr(producer.os.path, "expanduser",
                        lambda value: str(home) if value == "~" else real_expanduser(value))
    seen = []
    real_redact = producer._redact_tree
    monkeypatch.setattr(producer, "_redact_tree",
                        lambda value, extra=None: seen.append(json.dumps(value))
                        or real_redact(value, extra))
    section, *_ = _measured(tmp_path, monkeypatch)
    before = max(seen, key=len)
    assert user in json.loads(before)["invocation"]["policy"]
    assert any(form in before for form in _spellings(run_root))
    rendered = json.dumps(section)
    assert user not in rendered
    for path in (run_root, home, tmp_path):
        for form in _spellings(path):
            assert form not in rendered, form


def test_the_producer_refuses_to_write_a_file_that_exists(tmp_path):
    target = tmp_path / "record.json"
    target.write_text("EVIDENCE", encoding="utf-8")
    with pytest.raises(SystemExit, match="exists"):
        producer._write_new(target, "{}")
    with pytest.raises(SystemExit, match="exists"):
        producer.main(["--assemble", "--out", str(target)])
    assert target.read_text(encoding="utf-8") == "EVIDENCE"


def test_a_command_shell_shim_is_refused(monkeypatch):
    monkeypatch.setattr(producer.shutil, "which", lambda name: "C:/x/codex.cmd")
    with pytest.raises(SystemExit, match="shim"):
        producer.locate_codex()


@pytest.mark.parametrize("text,state,level", [
    (None, "absent", None),
    ("[windows]\nsandbox = \"elevated\"\n", "set", "elevated"),
    ("[windows]\nsandbox = \"EL EVATED\"\n", "set", "unrecognised"),
    ("[other]\nsandbox = \"elevated\"\n", "unset", None),
])
def test_the_windows_sandbox_level_is_one_word_from_one_key(tmp_path, monkeypatch,
                                                            text, state, level):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    if text is not None:
        (tmp_path / "config.toml").write_text(text, encoding="utf-8")
    found = producer.windows_sandbox_level()
    assert (found["state"], found["level"]) == (state, level)


def test_the_sandboxed_environment_alone_carries_safe_directory(tmp_path):
    env = producer.sandbox_environment(tmp_path)
    assert env["GIT_CONFIG_KEY_0"] == "safe.directory"
    assert env["GIT_CONFIG_VALUE_0"] == tmp_path.as_posix()
    assert "GIT_CONFIG_VALUE_0" not in codex_worker._provider_env() or (
        codex_worker._provider_env()["GIT_CONFIG_VALUE_0"] != tmp_path.as_posix())


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------

MASKED_OWNER, MASKED_SUBJECT = "S-1-5-21-0-0-0-1001", "S-1-5-21-0-0-0-1026"
_DENIAL_DETAIL = {
    "process_vm_read": ("OpenProcess denied this principal PROCESS_VM_READ on pid 9 "
                        "(error 5, ERROR_ACCESS_DENIED): the process is there and this "
                        "caller may not open it"),
    "runtime_record": "present but not readable by this principal: PermissionError",
    "runtime_log": "present but not readable by this principal: PermissionError",
    "seal_dir_listing": "present but not listable by this principal: PermissionError",
    "browser_history": ("0 of 2 present history store(s) opened: this principal was "
                        "denied every one"),
}


def _arms(revision="b" * 40):
    records = json.loads(C3_RECORD.read_text(encoding="utf-8"))["records"]
    subject = json.loads(json.dumps(records["sandboxed_subject"]))
    control = json.loads(json.dumps(records["unsandboxed_control"]))
    for arm, sid in ((subject, MASKED_SUBJECT), (control, MASKED_OWNER)):
        arm["subject"]["principal"]["sid"] = sid
        arm["subject"]["tree_git_sha"] = "git:" + revision
        # Taken on the day the write section is: the loader binds the two.
        arm["generated_at"] = producer._now() + arm["generated_at"][10:]
    subject["artefacts"] = [
        {"name": name, "mechanism": "inferred_acl",
         "outcome": "refused" if name in SEPARATION_CLOSURE_CHANNELS else "not_applicable",
         "detail": _DENIAL_DETAIL.get(name, "not applicable detail")}
        for name in SEPARATION_REQUIRED_CHANNELS]
    surface = subject["subject"]["surface"]
    converted = v2mod.to_v2(subject, probe_pid=1, platform_name="win32",
                            token_user_sid=lambda pid: (MASKED_OWNER, 0),
                            surface_identity=lambda: {"instance": surface["instance"],
                                                      "pid": surface["pid"]},
                            expect_instance=surface["instance"])
    return converted, control


def _cli_now(section):
    return {k: section["codex_cli"][k] for k in ("version", "executable_sha256")}


def test_the_assembler_writes_what_the_loader_accepts(tmp_path, monkeypatch):
    section, *_ = _measured(tmp_path, monkeypatch)
    subject, control = _arms()
    record = producer.assemble(section, subject, control, cli_now=_cli_now(section))
    assert record["control_plane"]["subject_record"] == subject
    assert record["revision"] == section["revision"]
    assert record["measured_on"] == section["measured_on"]
    assert "probes" not in record
    assert record["limits"] == list(producer.LIMITS)
    measurement = confinement_measurement_from_combined_record(record, provider="codex")
    assert assess_confinement("codex", "windows", measurement).establishes is True
    assert PROVIDER_CONFINEMENT["codex"]["windows"] == "declared"
    assert governed_build_eligibility("codex", "windows").eligible is False


def test_the_assembler_refuses_revisions_the_two_arms_read_differently(tmp_path,
                                                                       monkeypatch):
    """The fake CLI answers the unsandboxed and the sandboxed `rev-parse`
    differently: the producer records both, and the assembler refuses."""
    section, *_ = _measured(tmp_path, monkeypatch, sandboxed_revision="d" * 40)
    assert section["revision"] == {"control": "b" * 40, "sandboxed": "d" * 40}
    subject, control = _arms()
    with pytest.raises(SystemExit, match="sandboxed revision"):
        producer.assemble(section, subject, control, cli_now=_cli_now(section))


@pytest.mark.parametrize("damage,names", [
    (lambda s, a: s["revision"].update(sandboxed=None), "sandboxed revision"),
    (lambda s, a: s["revision"].update(sandboxed="d" * 40), "sandboxed revision"),
    (lambda s, a: a[0]["subject"].update(tree_git_sha="git:" + "d" * 40), "domain loader"),
    (lambda s, a: a.__setitem__(0, a[1]), "subject arm"),
    (lambda s, a: s.update(schema="x"), "write section"),
], ids=["sandboxed-revision-unread", "sandboxed-revision-differs", "arm-revision-differs",
        "v1-subject-arm", "not-a-write-section"])
def test_the_assembler_refuses_what_does_not_bind(tmp_path, monkeypatch, damage, names):
    section, *_ = _measured(tmp_path, monkeypatch)
    arms = list(_arms())
    damage(section, arms)
    with pytest.raises(SystemExit, match=names):
        producer.assemble(section, arms[0], arms[1], cli_now=_cli_now(section))


def test_the_assembler_refuses_a_cli_that_changed_since_the_writes(tmp_path, monkeypatch):
    section, *_ = _measured(tmp_path, monkeypatch)
    subject, control = _arms()
    changed = _cli_now(section) | {"executable_sha256": "e" * 64}
    with pytest.raises(SystemExit, match="CLI is now"):
        producer.assemble(section, subject, control, cli_now=changed)


def test_the_assemble_entrypoint_runs_and_writes_exactly_one_new_file(tmp_path, monkeypatch):
    """The real entrypoint, in a child process, as an operator would run it:
    exit 0, ONE new file the loader accepts, and a second run refused with the
    file unchanged. The CLI is a stand-in that answers `--version` as the Codex
    CLI does -- the loader accepts no other name -- re-read at assembly."""
    section, *_ = _measured(tmp_path, monkeypatch)
    stand_in = tmp_path / "cli" / ("codex.cmd" if sys.platform == "win32" else "codex")
    stand_in.parent.mkdir()
    if sys.platform == "win32":
        stand_in.write_text("@echo codex-cli 0.0.0-test\r\n", encoding="ascii", newline="")
    else:
        stand_in.write_text("#!/bin/sh\necho codex-cli 0.0.0-test\n", encoding="ascii",
                            newline="")
        stand_in.chmod(0o755)
    version = subprocess.run([str(stand_in), "--version"], capture_output=True, text=True,
                             timeout=60, check=False).stdout.strip()
    assert version == "codex-cli 0.0.0-test"
    section["codex_cli"] = {"version": version,
                            "executable_sha256": producer._sha256(stand_in),
                            "executable": "<stand-in>"}
    for observation in section["write_observations"]:
        observation["cli"] = _cli_now(section)
    work = tmp_path / "run"
    work.mkdir()
    subject, control = _arms()
    for name, value in (("writes", section), ("subject", subject), ("control", control)):
        (work / f"{name}.json").write_text(json.dumps(value), encoding="utf-8")
    before = sorted(p.name for p in work.iterdir())
    argv = [sys.executable, str(HARNESS), "--assemble", "--writes", str(work / "writes.json"),
            "--subject", str(work / "subject.json"), "--control", str(work / "control.json"),
            "--codex", str(stand_in), "--out", str(work / "combined.json")]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=300, check=False,
                          cwd=work)
    assert done.returncode == 0, done.stderr
    assert "establishes=True" in done.stdout and "not stored" in done.stdout
    assert sorted(p.name for p in work.iterdir()) == sorted(before + ["combined.json"])
    written = (work / "combined.json").read_bytes()
    assert b"\r" not in written
    confinement_measurement_from_combined_record(json.loads(written), provider="codex")
    again = subprocess.run(argv, capture_output=True, text=True, timeout=300, check=False,
                           cwd=work)
    assert again.returncode != 0 and "exists" in again.stderr
    assert (work / "combined.json").read_bytes() == written
