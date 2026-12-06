"""Session-wide containment for scratch directories.

WHY THIS EXISTS. Nineteen call sites across this suite build their workspaces
with `tempfile.mkdtemp()`, and `mkdtemp` never cleans up -- that is its
contract. Many of those workspaces are whole repository copies: `faithful_copy`
alone writes every tracked file plus a real `.git`.

Nothing removed them. A single full run left thousands of directories behind,
they accumulated across runs, and the disk reached zero bytes mid-suite. Three
consecutive full-suite runs died that way, each reporting a success exit code
because the failure was in `tail` and `git`, not in pytest. 8,379 abandoned
workspaces were removed by hand afterwards, holding 7.5 GB.

The fix is one place rather than nineteen: `tempfile.tempdir` is repointed at a
per-session directory, so every `mkdtemp` in the suite -- including call sites
nobody has written yet -- lands inside it, and the whole thing is removed when
the session ends.

Not left to pytest's own retention. `tmp_path_factory` keeps the last three
runs, which for a suite that copies the repository thousands of times is still
tens of gigabytes. It is deleted outright.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def introduced_paths(before: str, after: str) -> list:
    """Paths present in `after` and not in `before`.

    Module-level and public so `tests/test_probe_containment.py` can drive THIS
    function rather than a copy of it. See the note at the call site.
    """
    return sorted(set(after.splitlines()) - set(before.splitlines()))


#: Returned when git could not answer at all. NOT the same value as a clean
#: tree, which is `""`. A review measured the two being indistinguishable while
#: the call site's comment said "absence of an answer is not a pass here" -- and
#: the line it annotated returned without asserting anything, which is a pass.
UNANSWERED = None


def _worktree_state() -> "str | None":
    """What git says about the working tree, or `UNANSWERED` when it cannot say.

    A clean tree is `""`. git being unavailable is `None`. Collapsing them made
    a suite that dirties the tree pass silently whenever git could not run,
    which is precisely the environment where nobody would notice.
    """
    try:
        completed = subprocess.run(  # noqa: S603
            ["git", "status", "--porcelain"],
            cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=120, check=False,
        )
    except OSError:
        return UNANSWERED
    return completed.stdout if completed.returncode == 0 else UNANSWERED


@pytest.fixture(scope="session", autouse=True)
def _contained_scratch(tmp_path_factory: pytest.TempPathFactory):
    """Point `tempfile` at a directory this session owns, and remove it after.

    `autouse` and session-scoped because the leak is a property of the suite,
    not of any test that has to remember to opt in. A test that must keep a
    workspace beyond the session should say so explicitly rather than rely on
    the absence of cleanup.

    NOT inside `tmp_path_factory`'s numbered basetemp -- see the comment at the
    creation site. Putting it there meant a concurrently starting pytest
    session deleted this session's scratch mid-run, and 557 tests errored with
    a path that no longer existed.
    """
    # OUTSIDE THE NUMBERED BASETEMP, which is the repair.
    #
    # This was `tmp_path_factory.mktemp("scratch")`, putting the session
    # scratch inside `pytest-of-<user>/pytest-<n>/` -- the directory pytest's
    # own retention deletes when a LATER session starts. `tmp_path_retention_count`
    # is unset, so the default keep-3 applies.
    #
    # A review measured the consequence: a census run reported `GATE: FAIL`
    # with 557 errored setups, every one a FileNotFoundError on this scratch,
    # because other pytest sessions started while it was running and collected
    # the basetemp out from under it.
    #
    # THAT ATTRIBUTION WAS WRONG, and it mattered. It called the verdict "a
    # property of the machine, not of the tree", which excused a defect this
    # suite causes itself: eighteen call sites spawn `python -m pytest` as a
    # subprocess, none passed `--basetemp`, and every child shared this root.
    # Retention keeps three numbered basetemps and deletes older ones, so a
    # long parent run has its own basetemp rotated away beneath it. Measured
    # again at head d44021b: GATE: FAIL, 793 teardown errors, all
    # FileNotFoundError here. `_child_pytest_sessions_get_their_own_temp_root`
    # is the fix; this note is left as the record of a defect twice blamed on
    # the machine it ran on.
    #
    # `tmp_path_factory.getbasetemp().parent` is the `pytest-of-<user>` root,
    # which retention walks but never deletes; a unique name under it belongs
    # to this session alone and is removed below.
    original = tempfile.tempdir
    scratch = Path(tempfile.mkdtemp(
        prefix="forge-session-",
        dir=str(tmp_path_factory.getbasetemp().parent),
    ))
    tempfile.tempdir = str(scratch)
    try:
        yield scratch
    finally:
        tempfile.tempdir = original
        # `ignore_errors` because a workspace holding a still-open handle must
        # not fail the run: the point is to reclaim space, and a directory that
        # survives one session is a leak, not a broken test.
        shutil.rmtree(scratch, ignore_errors=True)


@pytest.fixture(scope="module", autouse=True)
def _reclaim_scratch_between_modules(_contained_scratch: Path):
    """Delete each module's workspaces as it finishes, not at session end.

    SESSION-END CLEANUP BOUNDS THE LEAK BUT NOT THE PEAK, and the peak is what
    exhausts a disk. Measured: a full run on this machine consumed more than
    26 GB of workspaces before the session ended, hit `No space left on device`,
    and took the suite down with `database or disk is full` and a git
    `index.lock` write error. The session scratch was then removed correctly on
    teardown -- leaving 471 MB behind and no evidence of what had happened.

    Every workspace here is a whole repository copy. Holding one module's worth
    is cheap; holding the entire suite's is not, and nothing needs them to
    outlive the module that created them.

    MODULE scope, deliberately, not function scope: several suites build a
    workspace in a module- or class-scoped fixture and share it across tests.
    Reclaiming between tests would delete a tree still in use, so this runs
    after the module's own fixtures have torn down.
    """
    before = {entry.name for entry in _contained_scratch.iterdir()}
    yield
    for entry in _contained_scratch.iterdir():
        if entry.name in before:
            continue
        # `ignore_errors`: a workspace holding an open handle must not fail the
        # run. Space is the goal; a survivor is retried at session end.
        shutil.rmtree(entry, ignore_errors=True) if entry.is_dir() else entry.unlink(
            missing_ok=True
        )


@pytest.fixture(autouse=True)
def _child_pytest_sessions_get_their_own_temp_root(tmp_path_factory, request):
    """A child pytest must not share `pytest-of-<user>` with its parent.

    THE SUITE SPAWNS ITS OWN COMPETITORS. Eighteen call sites across eight
    modules run `python -m pytest` in a subprocess, and not one passed
    `--basetemp`. Every child therefore created its basetemp in the SAME
    `pytest-of-<user>` root as the parent, and pytest's retention keeps the
    last three numbered basetemps and DELETES older ones. Over a run long
    enough to spawn four children, the parent's own basetemp is rotated away
    beneath it.

    Measured: three of these tests run together left `pytest-0, pytest-4,
    pytest-5, pytest-6` -- the parent plus one root per child. A full census
    then failed with GATE: FAIL and 793 teardown errors, every one a
    FileNotFoundError on the session scratch, because
    `_reclaim_scratch_between_modules` iterates a directory that no longer
    existed.

    The session-scratch fixture above already records this symptom and
    attributes it to "other pytest sessions started while it was running" --
    that is, to the MACHINE. It is not the machine. It is this suite, and the
    comment there is corrected to say so.

    `PYTEST_DEBUG_TEMPROOT` is the root pytest builds `pytest-of-<user>`
    under. Pointing each test's children at a directory of their own means a
    child's retention can only rotate its own basetemps. Function scope
    deliberately: a per-test root keeps the blast radius to one test, and the
    suite runs sequentially so mutating the environment here is safe.
    """
    import os  # noqa: PLC0415

    original = os.environ.get("PYTEST_DEBUG_TEMPROOT")
    root = tmp_path_factory.mktemp("child-temproot-" + request.node.name[:24])
    os.environ["PYTEST_DEBUG_TEMPROOT"] = str(root)
    try:
        yield root
    finally:
        if original is None:
            os.environ.pop("PYTEST_DEBUG_TEMPROOT", None)
        else:
            os.environ["PYTEST_DEBUG_TEMPROOT"] = original


@pytest.fixture(scope="session", autouse=True)
def _governed_tree_is_left_as_found():
    """The suite must not leave the governed tree modified.

    Several tests mutate real tracked files and restore them in `finally` --
    which holds right up until a run does not reach the restore. One did not:
    forged `authenticated_inspections` records survived an interrupted run in
    `test_artifact_authority.py` and were committed, so a governed artifact in
    this repository asserted three authenticated inspections that never
    happened, and `observe_governance_integrity` reported COMPROMISED because
    of it. Nobody noticed until the file was regenerated by accident.

    Those particular tests now work in copies. This catches the next one --
    including modules not yet written, and including the semantic-binding suite,
    which still mutates the contracts in place under a restoring fixture.

    A loud failure at session end is the point. Silent corruption of a governed
    artifact is the failure mode that actually happened, and it is the one a
    `finally` cannot prevent.
    """
    before = _worktree_state()
    yield
    after = _worktree_state()
    if before is UNANSWERED or after is UNANSWERED:
        # ABSENCE OF AN ANSWER IS NOT A PASS -- which is what the comment here
        # always said, above a line that returned without asserting anything.
        # Both states were `""`, so a clean tree and an unusable git were the
        # same value and the guard was silent in exactly the environment where
        # a dirtied tree would go unnoticed.
        raise AssertionError(
            "git could not report the working tree, so this run cannot show "
            "that the suite left the governed tree as it found it. That is an "
            "unanswered question, not a clean result."
        )

    # ONE implementation, shared with the owner. The comparison used to live
    # here and be RE-IMPLEMENTED in `test_probe_containment._introduced`, so a
    # review replaced this line with `introduced = []` and FG26's named owner
    # stayed green at 14 passed. A guard whose owner tests a copy of it is a
    # guard nobody has fired -- the defect this file already repaired for FG29.
    introduced = introduced_paths(before, after)
    assert introduced == [], (
        "the test suite left the governed tree modified:\n  "
        + "\n  ".join(introduced)
        + "\n\nA test mutated a tracked file and did not restore it. Restore it "
        "with `git checkout --` after checking the diff, and move that test's "
        "workspace into a copy: a `finally` does not run when a process dies, "
        "and this exact failure has already put forged attestation records into "
        "a commit."
    )


# ---------------------------------------------------------------------------
# Tests that write the real checkout run on their own, one at a time
# ---------------------------------------------------------------------------

#: The marker `scripts/check_test_coverage.py --workers` partitions on. Kept
#: equal to the gate's `TREE_WRITER_MARKER`; a test reads both.
TREE_WRITER_MARKER = "writes_the_checkout"

#: Modules any of whose tests write inside the checkout, measured: a full run
#: with every test followed by a walk of the checkout for anything changed
#: during it. Whole modules where the write comes from a shared fixture, a lazy
#: first use or a family of tests: the test that writes then depends on which
#: test runs first, and that differs between workers.
TREE_WRITING_MODULES = frozenset({
    # `run_case(root=ROOT)` appends to evidence/runtime/ in the checkout.
    "tests/test_approval_reachability.py",
    "tests/test_authority_config.py",
    "tests/test_execution_mode_truth.py",
    "tests/test_production_security_context.py",
    # The demo app writes .nornyx/demo-data.json on first use.
    "tests/test_approval_ledger.py",
    # Edit the governed contracts and evidence in place, restoring them after.
    "tests/test_inspection_subject_matrix.py",
    "tests/test_semantic_binding_theorem.py",
    "tests/test_subject_completeness.py",
    # Create and remove dispositions and links under .nornyx/runtime/.
    "tests/test_standing_development_obligations.py",
    # Byte-compiles the payload verifier into src/.
    "tests/test_windows_payload.py",
    # Adds and removes a linked worktree on the checkout's own repository, so
    # .git/worktrees/ changes while it runs. Removed by the end of each test,
    # which is why the first measurement did not see it; the worker guard did.
    "tests/test_claim_surface_boundary.py",
})

#: Single tests in modules that are otherwise read-only, named so the rest of
#: those modules -- six of the slowest minutes in the suite -- stay on workers.
TREE_WRITING_TESTS = {
    # The architecture and security gates write .nornyx/architecture/ and
    # .nornyx/security/ reports.
    "tests/test_architecture_security.py": frozenset({
        "test_architecture_gate", "test_security_gate"}),
    # Child pytest sessions rooted at the checkout write .pytest_cache there.
    "tests/test_false_green_audit.py": frozenset({
        "test_a_reproduced_defect_turns_its_own_marked_guard_red",
        "test_a_collection_that_failed_cannot_establish_the_guard_link",
        "test_a_module_level_marker_cannot_declare_a_class_for_every_node"}),
}


def writes_the_checkout(nodeid: str) -> bool:
    """Whether the test with this nodeid is one that writes the checkout."""
    path, _, rest = nodeid.partition("::")
    name = rest.split("::")[-1].split("[", 1)[0]
    return path in TREE_WRITING_MODULES or name in TREE_WRITING_TESTS.get(path, ())


#: The demonstration store. Importing `demo_app.main` creates it when it is
#: missing (`demo_app.main.STORE`); git ignores it.
DEMO_STORE = Path(".nornyx") / "demo-data.json"


def _runs_workers(config) -> bool:
    """Whether this process is the one that starts pytest-xdist workers."""
    return not hasattr(config, "workerinput") and bool(
        getattr(config.option, "numprocesses", None))


def _make_the_demonstration_store(root: Path) -> None:
    """Create the store as the application would; one that exists is left alone."""
    from demo_app.store import JsonStore  # noqa: PLC0415

    JsonStore(root / DEMO_STORE)


def pytest_configure(config):
    config.addinivalue_line(
        "markers", f"{TREE_WRITER_MARKER}: writes inside the checkout; never "
        "run alongside another test")
    # On a fresh checkout the first worker to import the application creates
    # the store. The worker guard then fails every test running on any worker
    # at that moment, and two workers importing at once write one temporary
    # file. Made once here, before any worker starts. A serial run is unchanged.
    if _runs_workers(config):
        _make_the_demonstration_store(ROOT)


def pytest_collection_modifyitems(config, items):
    for item in items:
        if writes_the_checkout(item.nodeid):
            item.add_marker(getattr(pytest.mark, TREE_WRITER_MARKER))


BYTE_CODE_CACHE = "__pycache__"


def _walk(root: Path):
    """The checkout as the guard reads it: each directory with the entries it
    judges. Left out: git's object store and index, which git's own locking
    serialises and which `git status` refreshes opportunistically, and
    byte-code caches, which Python writes atomically under any number of
    processes."""
    import os  # noqa: PLC0415

    for here, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != BYTE_CODE_CACHE
                   and not (here == str(root / ".git") and d == "objects")]
        if here == str(root / ".git"):
            files = [f for f in files if f not in ("index", "index.lock")]
        yield here, dirs, files


def _listings(root: Path) -> dict:
    """Each directory's judged entries, as `_walk` reads them."""
    return {here: frozenset(dirs) | frozenset(files) for here, dirs, files in _walk(root)}


def _cache_only(here: str, entries: frozenset, since_ns: int, listings) -> bool:
    """Whether a directory's new time is explained by its byte-code cache
    alone: its judged entries are the ones it had when the worker started,
    and its cache was written since. Creating `__pycache__` changes its
    parent's time, and the cache itself is left out, so without this a test
    that only imported a package would read as writing it."""
    import os  # noqa: PLC0415

    if listings is None or listings.get(here) != entries:
        return False
    try:
        return os.stat(os.path.join(here, BYTE_CODE_CACHE)).st_mtime_ns >= since_ns
    except FileNotFoundError:
        return False


def _changed_in_checkout(since_ns: int, root: Path = ROOT, listings=None) -> list:
    """Paths in the checkout changed at or after `since_ns`.

    A deletion or rename shows on its parent directory, so a directory whose
    time changed counts, unless `listings` (the directories' entries when the
    worker started) shows the same entries and the change is its byte-code
    cache's (`_cache_only`). A directory that did not exist then always counts.
    """
    import os  # noqa: PLC0415

    changed = []
    for here, dirs, files in _walk(root):
        if (here != str(root / ".git") and os.stat(here).st_mtime_ns >= since_ns
                and not _cache_only(here, frozenset(dirs) | frozenset(files),
                                    since_ns, listings)):
            changed.append(here)
        for name in files:
            path = os.path.join(here, name)
            try:
                if os.lstat(path).st_mtime_ns >= since_ns:
                    changed.append(path)
            except FileNotFoundError:
                changed.append(path)
    return changed


#: The checkout's directories and their entries when this worker began its
#: first test; `_cache_only` compares against it.
_WORKER_LISTINGS: dict = {}


@pytest.fixture(autouse=True)
def _workers_leave_the_checkout_alone(request):
    """On a worker, a test that writes the checkout fails, naming what changed.

    The parallel part of the census is sound only while nothing in it writes
    the checkout: a contract edited and restored by one test is a different
    contract to every test reading it meanwhile. The partition above was
    measured; this keeps it true for tests written after the measurement.
    Active only under pytest-xdist, so a serial run is unchanged.
    """
    import os  # noqa: PLC0415
    import time  # noqa: PLC0415

    newline = chr(10)
    if not os.environ.get("PYTEST_XDIST_WORKER"):
        yield
        return
    if not _WORKER_LISTINGS:
        _WORKER_LISTINGS.update(_listings(ROOT))
    since = time.time_ns() - 2_000_000
    yield
    changed = _changed_in_checkout(since, ROOT, _WORKER_LISTINGS)
    assert not changed, (
        "this test ran on a worker and the checkout changed while it ran:" + newline
        + newline.join("  " + str(Path(p).relative_to(ROOT)) for p in changed[:20])
        + newline + newline + "Move the test's workspace into a copy, or add it to "
        "TREE_WRITING_MODULES or TREE_WRITING_TESTS in tests/conftest.py so it "
        "runs alone."
    )

