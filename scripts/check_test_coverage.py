"""Run the suite and refuse to pass over tests that silently did not run.

A green CI run reported success while executing 139 of 202 tests. `nornyx` lived
only in the `demo` extra and the test job installed `[dev]`, so every
`@needs_nornyx` test skipped — the approval wiring, injection, materialization,
expiry and pre-approval-baseline controls were asserted by nothing, and the job
that was supposed to be guarding them said `success`.

Installing the extra fixes today's instance. This script fixes the class: a skip
is only acceptable if it was declared in advance, and anything else fails the
run. A test that does not execute proves nothing, and the failure mode is silent
by construction — pytest reports skips as a number nobody reads.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

#: Skips that are a deliberate part of the design, keyed by the test allowed to
#: skip and carrying the reason it is allowed.
#:
#: Keyed by identity, not by message. This matched a substring of the skip text,
#: so any new test whose reason happened to contain one of these phrases was
#: exempted without anyone deciding it should be. That is not hypothetical: two
#: tests in this repository were written borrowing `set FORGE_DOCKER_TESTS=1` —
#: one for a POSIX-only fixture, one for a Docker-daemon fixture — and the census
#: counted both as expected and said nothing. Under identity keying, borrowing a
#: reason string buys nothing, because the exemption names the test.
_OBSERVER_ON_WINDOWS = (
    'Windows is the SUBJECT of all six: they read this host through WindowsHost -- its own to'
    'ken, accounts and groups by Authz, logon rights by LSA, the terminal-services process li'
    'st, the ProfileList registry key and the service control manager -- and compare effectiv'
    'e access with ACLs the test writes by icacls on its own temporary folders, a junction ma'
    'de by mklink /J, and a file held open for writing. Off Windows none of these interfaces '
    'exists, which is why every one of them skips. The property is not weakened: the windows-'
    'runtime CI job runs tests/test_executor_observer.py and refuses a skip, so every one of '
    "them executes on the platform it concerns, and the observer's assembly -- what is asked,"
    ' as which token, and every failed read becoming an unobserved fact -- runs on every plat'
    'form through a scripted host in the same module.'
)
_LAUNCH_ON_WINDOWS = (
    "Windows is the SUBJECT of all ten: eight start a real process through the Windows "
    "launch platform -- a real job, real pipes, a real desktop under each policy, a real "
    "suspended start whose own token is read before it is resumed, wait, timeout and "
    "teardown, a job's process list read and ended, and the host's process list read "
    "while the run lasts -- one makes a real desktop under the run's name beforehand and "
    "sees the run refused it, and one reads every fact the token judgement needs from "
    "this process's own token; all as this process's own user, which needs "
    "no privilege. None of these interfaces exists off Windows. The property is not "
    "weakened: the windows-runtime CI job runs tests/test_executor_windows_launch.py and "
    "refuses a skip, and the launcher's order and teardown run on every platform against a "
    "recording platform in tests/test_executor_launcher.py."
)
_TEMPORARY_ACCOUNT = (
    "Both make a temporary local account with the batch logon right, which only a "
    "GitHub-hosted runner job that sets NORNYX_FORGE_TEMPORARY_ACCOUNT_TESTS=1, with an "
    "elevated token, may do; anywhere else nothing is made and both skip. The property is "
    "not weakened: the windows-runtime CI job sets that variable, runs "
    "tests/test_executor_windows_launch.py and refuses a skip, so the real batch logon, "
    "token, profile, desktop and start run there, under every desktop policy."
)
_CODEX_PACKAGE = (
    "All four run the pinned public Codex package, which only a GitHub-hosted runner job "
    "that places it and sets NORNYX_FORGE_CODEX_PACKAGE runs: one checks the placed bytes, "
    "two have Codex report its version as a temporary local account, which that job alone "
    "may make, and one runs Codex's elevated sandbox, whose setup makes accounts on that "
    "disposable runner. Anywhere else nothing is fetched or started and all four skip. The "
    "property is not weakened: the windows-runtime CI job places the package, sets both "
    "variables, runs tests/test_executor_codex_windows.py and refuses a skip, and placing a "
    "package -- every refusal -- runs on every platform on synthetic archives in the same "
    "module."
)
_IMAGES_ON_WINDOWS = (
    "Windows is the SUBJECT of all three: they read the import tables of this interpreter's "
    "own executable, runtime library and extension modules, and of the system's kernel32 and "
    "ole32, none of which exists off Windows. The property is not weakened: the "
    "windows-runtime CI job runs tests/test_pe_imports.py and refuses a skip, and the reader "
    "itself -- every table, every refusal -- runs on every platform on synthetic images in "
    "the same module."
)
_TOKEN_ON_WINDOWS = (
    "Windows is the SUBJECT: it reads a real process token of a sibling this test starts as "
    "its own user, through OpenProcess, OpenProcessToken, GetTokenInformation and "
    "ConvertSidToStringSidW, none of which exists off Windows. The property is not "
    "weakened: the windows-runtime CI job runs tests/test_principal_separation_v2.py and "
    "refuses a skip, and every mapping from a token answer to an owner read -- each "
    "failure, the pid-reuse defence, the reader recorded -- runs on every platform "
    "through an injected seam in the same module."
)

EXPECTED_SKIPS = {
    # The two AC07 controls that cannot speak on the floor interpreter.
    "tests/test_attack_classes.py::test_the_floor_probe_sees_a_violation_that_is_really_there":
        "On Python 3.10 -- the floor `requires-python` declares -- there is no post-floor syntax that also parses on the running interpreter, so these two AC07 controls have nothing to demonstrate there. `except*` does not parse on 3.10 at all. Both execute on 3.11, 3.12 and 3.13, which is where the property they pin is observable.",
    "tests/test_attack_classes.py::test_reverting_one_fix_reddens_its_own_specimen":
        "On Python 3.10 -- the floor `requires-python` declares -- there is no post-floor syntax that also parses on the running interpreter, so these two AC07 controls have nothing to demonstrate there. `except*` does not parse on 3.10 at all. Both execute on 3.11, 3.12 and 3.13, which is where the property they pin is observable.",
    # Three rows of ROUND_FOUR_SPECIMENS are `except*` source text.
    "tests/test_false_green_audit.py::test_the_screen_answers_the_shapes_a_fourth_round_demonstrated":
        "except* is 3.11+ syntax and ast.parse REJECTS it on 3.10, which requires-python allows and the CI matrix runs. The property is not weakened: TRY_NODES already degrades via getattr(ast, 'TryStar', None), so on 3.10 there is no such node to miscount, and the 3.11, 3.12 and 3.13 jobs all execute these three rows.",
    # Symlink and FIFO fixtures cannot be built on a Windows workstation without
    # elevation. The property is not weakened: every CI test job runs Linux and
    # executes these, and test_the_refusals_are_reachable_on_every_platform
    # asserts the refusals still exist in the observer, so a deletion cannot hide
    # behind this exemption.
    "tests/test_special_files.py::test_a_symlink_under_a_governed_root_is_refused":
        "Symlink, FIFO and device-node fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these, and test_the_refusals_are_reachable_on_every_platform asserts the refusals still exist in the observer, so deleting one cannot hide here.",
    "tests/test_special_files.py::test_a_symlink_pointing_outside_the_tree_is_refused":
        "Symlink, FIFO and device-node fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these, and test_the_refusals_are_reachable_on_every_platform asserts the refusals still exist in the observer, so deleting one cannot hide here.",
    # The standing-obligation checker's symlink refusals, the same fixture
    # limit as the four above.
    "tests/test_standing_development_obligations.py::test_an_overlay_symlink_that_resolves_into_the_repository_is_refused":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_an_overlay_symlink_inside_the_repository_pointing_outside_is_refused":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_symlink_loop_overlay_is_refused_without_a_traceback":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_disposition_symlink_under_the_runtime_root_pointing_outside_is_refused":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_symlink_chain_that_passes_through_the_repository_is_refused":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_link_reached_through_a_directory_symlink_into_the_repository_is_refused":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_fifo_overlay_is_refused_without_blocking":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_directory_symlink_chain_through_the_repository_is_refused":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_double_slash_spelling_of_an_in_repository_path_is_refused":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_the_identity_traversal_follows_no_link_and_is_bounded":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_file_replaced_by_an_in_repository_link_after_the_walk_is_refused":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_every_lookup_in_a_judgment_is_relative_to_a_held_directory":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_plain_entry_swapped_for_a_link_between_inspection_and_open_is_refused":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_component_that_cannot_be_inspected_refuses_the_path":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_queued_directory_swapped_for_a_link_before_its_scan_is_refused":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_hard_linked_overlay_is_refused":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_link_is_refused_where_it_sits_and_nothing_beyond_it_is_consulted":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_the_repository_root_handle_is_bound_to_the_running_checker":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_substituted_repository_root_is_refused":
        "Symlink fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these nineteen, and the in-repository refusal they exercise is also held by test_an_overlay_inside_the_repository_is_refused, which runs on every platform.",
    "tests/test_standing_development_obligations.py::test_a_mount_change_spanning_the_walk_is_refused":
        "The handle backend does not exist on Windows, where a private overlay is refused before any judgment, so the second census this test supplies is never taken there. The property is not weakened: every CI test job runs Linux and executes it, and the platform refusal is held on every platform by test_without_the_handle_backend_a_private_overlay_is_refused_and_public_admission_stands, which switches the backend off.",
    # The standing-obligation checker measured on Windows: the platform refusal
    # in five path shapes -- three of them real junctions -- and the public
    # cycle that still runs under it. Run where that platform is.
    "tests/test_standing_obligations_windows.py::test_a_plain_external_overlay_is_refused_on_this_platform":
        "Windows is the SUBJECT of all six, not merely the host that can build a fixture: they measure the checker on the platform that has no handle-based backend -- five that a private overlay is refused there whatever the path's shape (a plain external file, three junction shapes, a namespace spelling), and one that public-registry admission still runs there. Three of the six build no junction at all; off Windows there is no such platform to measure, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_standing_obligations_windows.py and refuses a skip, so every one of them executes on the platform it concerns; the platform refusal they exercise is also held on every platform by test_without_the_handle_backend_a_private_overlay_is_refused_and_public_admission_stands, which switches the backend off.",
    "tests/test_standing_obligations_windows.py::test_a_junction_chain_through_the_repository_is_refused":
        "Windows is the SUBJECT of all six, not merely the host that can build a fixture: they measure the checker on the platform that has no handle-based backend -- five that a private overlay is refused there whatever the path's shape (a plain external file, three junction shapes, a namespace spelling), and one that public-registry admission still runs there. Three of the six build no junction at all; off Windows there is no such platform to measure, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_standing_obligations_windows.py and refuses a skip, so every one of them executes on the platform it concerns; the platform refusal they exercise is also held on every platform by test_without_the_handle_backend_a_private_overlay_is_refused_and_public_admission_stands, which switches the backend off.",
    "tests/test_standing_obligations_windows.py::test_a_junction_inside_the_repository_pointing_outside_is_refused":
        "Windows is the SUBJECT of all six, not merely the host that can build a fixture: they measure the checker on the platform that has no handle-based backend -- five that a private overlay is refused there whatever the path's shape (a plain external file, three junction shapes, a namespace spelling), and one that public-registry admission still runs there. Three of the six build no junction at all; off Windows there is no such platform to measure, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_standing_obligations_windows.py and refuses a skip, so every one of them executes on the platform it concerns; the platform refusal they exercise is also held on every platform by test_without_the_handle_backend_a_private_overlay_is_refused_and_public_admission_stands, which switches the backend off.",
    "tests/test_standing_obligations_windows.py::test_a_junction_that_never_touches_the_repository_is_still_refused":
        "Windows is the SUBJECT of all six, not merely the host that can build a fixture: they measure the checker on the platform that has no handle-based backend -- five that a private overlay is refused there whatever the path's shape (a plain external file, three junction shapes, a namespace spelling), and one that public-registry admission still runs there. Three of the six build no junction at all; off Windows there is no such platform to measure, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_standing_obligations_windows.py and refuses a skip, so every one of them executes on the platform it concerns; the platform refusal they exercise is also held on every platform by test_without_the_handle_backend_a_private_overlay_is_refused_and_public_admission_stands, which switches the backend off.",
    "tests/test_standing_obligations_windows.py::test_a_namespace_spelling_of_an_in_repository_path_is_refused":
        "Windows is the SUBJECT of all six, not merely the host that can build a fixture: they measure the checker on the platform that has no handle-based backend -- five that a private overlay is refused there whatever the path's shape (a plain external file, three junction shapes, a namespace spelling), and one that public-registry admission still runs there. Three of the six build no junction at all; off Windows there is no such platform to measure, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_standing_obligations_windows.py and refuses a skip, so every one of them executes on the platform it concerns; the platform refusal they exercise is also held on every platform by test_without_the_handle_backend_a_private_overlay_is_refused_and_public_admission_stands, which switches the backend off.",
    "tests/test_standing_obligations_windows.py::test_public_registry_admission_runs_on_this_platform":
        "Windows is the SUBJECT of all six, not merely the host that can build a fixture: they measure the checker on the platform that has no handle-based backend -- five that a private overlay is refused there whatever the path's shape (a plain external file, three junction shapes, a namespace spelling), and one that public-registry admission still runs there. Three of the six build no junction at all; off Windows there is no such platform to measure, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_standing_obligations_windows.py and refuses a skip, so every one of them executes on the platform it concerns; the platform refusal they exercise is also held on every platform by test_without_the_handle_backend_a_private_overlay_is_refused_and_public_admission_stands, which switches the backend off.",
    "tests/test_special_files.py::test_a_fifo_under_a_governed_root_is_refused":
        "Symlink, FIFO and device-node fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these, and test_the_refusals_are_reachable_on_every_platform asserts the refusals still exist in the observer, so deleting one cannot hide here.",
    "tests/test_special_files.py::test_a_device_node_is_refused_if_one_can_be_referenced":
        "Symlink, FIFO and device-node fixtures cannot be built on a Windows workstation without elevation. The property is not weakened: every CI test job runs Linux and executes these, and test_the_refusals_are_reachable_on_every_platform asserts the refusals still exist in the observer, so deleting one cannot hide here.",
    # The in-image subject proof needs a live Docker daemon, which a workstation
    # may not have. Not optional: the container-launch job runs these with its
    # own skip census, so a skip there fails that job rather than passing
    # quietly.
    "tests/test_runtime_image_subject.py::test_the_built_image_establishes_its_own_subject":
        "The in-image subject proof needs a live Docker daemon, which a workstation may not have. Not optional: the container-launch job runs these with its own skip census, so a skip there fails that job rather than passing quietly.",
    "tests/test_runtime_image_subject.py::test_the_image_needs_no_git_to_know_what_it_is":
        "The in-image subject proof needs a live Docker daemon, which a workstation may not have. Not optional: the container-launch job runs these with its own skip census, so a skip there fails that job rather than passing quietly.",
    "tests/test_runtime_image_subject.py::test_the_packaged_subject_is_not_assumed_equal_to_the_repository_subject":
        "The in-image subject proof needs a live Docker daemon, which a workstation may not have. Not optional: the container-launch job runs these with its own skip census, so a skip there fails that job rather than passing quietly.",
    "tests/test_runtime_image_subject.py::test_a_missing_required_contract_in_the_image_refuses":
        "The in-image subject proof needs a live Docker daemon, which a workstation may not have. Not optional: the container-launch job runs these with its own skip census, so a skip there fails that job rather than passing quietly.",
    # The live container build downloads packages, which BRD-004 forbids for the
    # default offline run. CI exercises it in the container-launch job.
    # BRD-F-005's measured disclosure. Declared here because a review measured
    # the census returning 2 on every clean checkout on account of these nine,
    # while this repository's own commit message said 'All gates rc=0'. The
    # module and its skip were introduced together and EXPECTED_SKIPS was edited
    # twice without an entry.
    #
    # FOUR HUMAN-BLOCKED EXEMPTIONS WERE REMOVED HERE, and the reason is worth
    # keeping. They read, verbatim and four times over:
    #
    #   "This measurement runs the shipped demonstration, which needs
    #    `.nornyx/runtime/nornyx.agentic_network.lock`. That lock is gitignored
    #    and `prepare_runtime.py` exits 2 without a human approval, so NO
    #    reader and NO CI job can produce one ... HUMAN-BLOCKED, not
    #    platform-blocked"
    #
    # The shipped demonstration does not need the lock. Measured on a copy of
    # the 216 tracked files -- exactly a clean clone, no `.nornyx/runtime/`:
    #
    #     demo --offline   EXIT 0, status pass
    #     nornyx_evidence  {"status": "fallback",
    #                       "load_error": "RUNTIME_LOCK_MISSING"}
    #
    # The absence lands in the deterministic fallback, as CLAUDE.md documents,
    # and the run completes. With the lock present the only change is the
    # `load_error` string; both paths fall back, because without an approval
    # the authorizer does not load either way.
    #
    # Removing the precondition took `test_brd_evidence_shape.py` from 9 skips
    # and 1 test to 10 tests, all passing. Nine cases had been declared
    # permanently unobtainable by a human dependency that was not there.
    #
    # `HUMAN_BLOCKED` is the ONE category this repository says no autonomous
    # run may close. Inflating it is the mirror image of the substitution the
    # rest of this file polices: claiming a blocker that does not exist rather
    # than a control that does not exist. A reviewer auditing the skip census
    # was told the strongest check of BRD-F-005 was unavailable, and accepted
    # nine permanent skips instead of spending a minute disproving it.
    "tests/test_container_launch.py::test_compose_up_build_starts_the_application":
        "The live container build downloads packages, which BRD-004 forbids for the default offline run. CI exercises it in the container-launch job instead, so it is covered — just not here.",
    # RLIMIT_NPROC is a POSIX per-user-id limit. These two proofs hold a busy
    # real uid against the trusted verifier and probe the budget the kernel
    # then holds, neither of which exists on a Windows workstation, where a Job
    # Object confines the verifier instead. The property is not weakened: every
    # CI test job runs Linux and executes both, and the provenance proof
    # requires enforced limits on every platform.
    "tests/test_trusted_greenfield_acceptance.py::test_posix_process_budget_survives_a_busy_real_uid":
        "RLIMIT_NPROC is a POSIX per-user-id limit; a Windows workstation confines the verifier with a Job Object instead. The property is not weakened: every CI test job runs Linux and executes this proof, and the provenance proof requires enforced limits on every platform.",
    "tests/test_trusted_greenfield_acceptance.py::test_posix_process_budget_is_applied_above_the_ambient_task_count":
        "RLIMIT_NPROC is a POSIX per-user-id limit; a Windows workstation confines the verifier with a Job Object instead. The property is not weakened: every CI test job runs Linux and executes this proof, and the provenance proof requires enforced limits on every platform.",
    "tests/test_trusted_greenfield_acceptance.py::test_posix_process_budget_refuses_more_than_its_incremental_allowance":
        "RLIMIT_NPROC is a POSIX per-user-id limit; a Windows workstation confines the verifier with a Job Object instead. The property is not weakened: every CI test job runs Linux and executes this proof, and the provenance proof requires enforced limits on every platform.",
    "tests/test_trusted_greenfield_acceptance.py::test_posix_ambient_measurement_ignores_project_controlled_state":
        "The ambient baseline is read from /proc, which a Windows workstation does not have; there the verifier is confined by a Job Object whose limit needs no baseline. The property is not weakened: every CI test job runs Linux and executes this proof.",
    "tests/test_trusted_greenfield_acceptance.py::test_posix_limits_fail_closed_when_the_ambient_count_cannot_be_measured":
        "The POSIX baseline and its fail-closed path do not exist on a Windows workstation, where a Job Object confines the verifier instead. The property is not weakened: every CI test job runs Linux and executes this proof, and the parent's resource-limits refusal is proved on every platform.",
    # PR-18's Windows-hosted runtime evidence: a real child process started
    # from a real bundle folder on a Windows host. The Linux census cannot
    # express these; the windows-runtime CI job runs the module on
    # windows-latest under a skip census of its own, so a skip THERE fails
    # that job rather than passing quietly, and the cross-platform half of
    # the same properties runs here in tests/test_windows_runtime.py.
    "tests/test_windows_host_runtime.py::test_w1_w2_w11_w12_the_bundles_own_code_serves_from_an_unrelated_directory":
        "Windows-hosted runtime evidence: a real child process from a real bundle folder on a Windows host. The property is not weakened: the windows-runtime CI job runs this module on windows-latest with a skip census of its own, so a skip there fails that job rather than passing quietly.",
    "tests/test_windows_host_runtime.py::test_w3_the_windows_runtime_binds_loopback_only":
        "Windows-hosted runtime evidence: a real child process from a real bundle folder on a Windows host. The property is not weakened: the windows-runtime CI job runs this module on windows-latest with a skip census of its own, so a skip there fails that job rather than passing quietly.",
    "tests/test_windows_host_runtime.py::test_w6_a_second_process_joins_the_running_instance_and_starts_nothing":
        "Windows-hosted runtime evidence: a real child process from a real bundle folder on a Windows host. The property is not weakened: the windows-runtime CI job runs this module on windows-latest with a skip census of its own, so a skip there fails that job rather than passing quietly.",
    "tests/test_windows_host_runtime.py::test_w7_w8_stale_metadata_and_an_impostor_are_not_this_runtime":
        "Windows-hosted runtime evidence: a real child process from a real bundle folder on a Windows host. The property is not weakened: the windows-runtime CI job runs this module on windows-latest with a skip census of its own, so a skip there fails that job rather than passing quietly.",
    "tests/test_windows_host_runtime.py::test_w9_w20_a_stopped_runtime_restarts_over_the_same_persisted_project":
        "Windows-hosted runtime evidence: a real child process from a real bundle folder on a Windows host. The property is not weakened: the windows-runtime CI job runs this module on windows-latest with a skip census of its own, so a skip there fails that job rather than passing quietly.",
    "tests/test_windows_host_runtime.py::test_w16_w17_the_journey_reaches_the_governed_boundary_and_the_build_is_refused":
        "Windows-hosted runtime evidence: a real child process from a real bundle folder on a Windows host, once per declared provider. The property is not weakened: the windows-runtime CI job runs this module on windows-latest with a skip census of its own, so a skip there fails that job rather than passing quietly.",
    "tests/test_windows_host_runtime.py::test_w13_w14_the_self_contained_launcher_refuses_visibly_without_its_interpreter":
        "Windows-hosted runtime evidence: the literal self-contained launcher run through cmd.exe on a Windows host. The property is not weakened: the windows-runtime CI job runs this module on windows-latest with a skip census of its own, so a skip there fails that job rather than passing quietly.",
    "tests/test_windows_host_runtime.py::test_the_entry_guard_speaks_when_the_folder_cannot_load":
        "Windows-hosted runtime evidence: the entry guard exercised on a real child process under a redirected profile on a Windows host. The property is not weakened: the windows-runtime CI job runs this module on windows-latest with a skip census of its own, so a skip there fails that job rather than passing quietly.",
    # The Windows 8.3 short name is produced by a Windows API on a volume that
    # generates short names; off Windows there is nothing to compare, and the
    # two sibling tests (None for a missing path on every host; None off
    # Windows via the platform-name seam) run everywhere. Declared here so
    # the Linux census can name the skip by identity; on a Windows workstation
    # with 8.3 generation enabled the test executes and this exemption is
    # reported unused, which is the platform-dependent shape the census
    # already tolerates for the POSIX-only proofs. The skip's precondition is
    # asked of the API directly, not of the function under test, so a
    # `_short_path_name` that answers None on a volume that generates short
    # names FAILS the test there rather than turning it into this skip.
    "tests/test_independent_inspection.py::test_short_path_name_is_the_real_8_3_form_on_windows":
        "GetShortPathNameW is a Windows API, and a volume may have 8.3 generation disabled; the test asks the API directly whether a short form exists and skips only when the API is absent or yields none. The property is not weakened: the missing-path and off-Windows None branches run on every host, and the real 8.3 form is exercised on any Windows workstation whose volume generates one.",
    # Parity repair round six (security F-1 and F-2). `CreateProcess` is the
    # only spawn API that answers error 206 for an over-long EXECUTABLE PATH,
    # and its 32767-character command-line bound is the only bound the
    # adapters' WINDOWS_COMMAND_LINE_LIMIT can be held against by a real
    # spawn. Off Windows there is nothing to spawn against, so these three
    # skip there and the Linux census names them by identity; on a Windows
    # workstation they execute and the exemptions are reported unused, the
    # platform-dependent shape the census already tolerates for the 8.3 test
    # above. The property is not weakened: the classifier's rule -- a 206 is
    # the length refusal only when the computed line exceeds the bound --
    # runs on every host over synthesised 206s on either side of the bound in
    # both adapter suites' classifier tests.
    "tests/test_provider_contract.py::test_an_over_long_executable_path_is_unavailable_not_a_length_refusal":
        "Only CreateProcess answers error 206 for an over-long executable path, so the real-spawn half of this proof exists on Windows alone; it also skips on a Windows volume without long-path support, which cannot hold the 300-character path. The property is not weakened: the classifier's rule runs on every host over synthesised 206s in both adapter suites' classifier tests.",
    "tests/test_codex_provider.py::test_an_over_long_executable_path_is_unavailable_not_a_length_refusal":
        "Only CreateProcess answers error 206 for an over-long executable path, so the real-spawn half of this proof exists on Windows alone; it also skips on a Windows volume without long-path support, which cannot hold the 300-character path. The property is not weakened: the classifier's rule runs on every host over synthesised 206s in both adapter suites' classifier tests.",
    "tests/test_provider_contract.py::test_the_windows_command_line_limit_is_the_operating_systems_not_a_copy_of_the_rule":
        "The 32767-character bound is CreateProcess's, and the two real spawns that hold WINDOWS_COMMAND_LINE_LIMIT against it (a 32766-character line accepted, 32767 refused with 206) exist on Windows alone. The property is not weakened: the classifier's boundary semantics are held on every host by synthesised specimens on either side of the constant, and the routed tool-list specimen exceeds the bound on both CI platforms.",
    "tests/test_windows_host_runtime.py::test_an_unbearered_stop_against_the_real_child_is_refused_and_leaves_it_serving":
        "Windows-hosted runtime evidence: an un-bearered stop sent to a real child process from a real bundle folder on a Windows host, refused with the record still ready. The property is not weakened: the windows-runtime CI job runs this module on windows-latest with a skip census of its own, so a skip there fails that job rather than passing quietly.",
    # The one unscripted smoke test. It drives `smoke_bundle` against a real
    # `cmd.exe` running a real `start ""` whose grandchild outlives the call --
    # the shape that hung the first operator embedded-interpreter run, and the
    # shape every other test in that module replaces away.
    "tests/test_windows_bundle.py::test_the_smoke_terminates_against_a_launcher_that_detaches":
        "Inherited-handle duplication at CreateProcess is a Windows property: `start \"\"` hands the grandchild duplicates of the parent's handles, and there is nothing to demonstrate on a platform that has no such call. The property is not weakened: the windows-latest CI job runs this module with a skip census of its own, so a skip THERE fails that job rather than passing quietly, and the scripted tests beside it fail everywhere if the driver goes back to holding pipes -- the double reads the `stdout` handle it is passed, which `capture_output=True` does not provide.",
    # A junction is an NTFS directory-shaped reparse point that `is_symlink()`
    # reports False for. POSIX has no such shape -- a symlink to a directory
    # answers True and takes a different branch of `_write_fresh` entirely --
    # so the plant these two rows need cannot be built on the Linux test jobs.
    # This is the ONE exemption Tranche D declares, and it buys nothing that
    # matters: the two DIRECTORY rows of the same parametrisation take the
    # identical branch and execute on every platform, so deleting the repair
    # cannot hide here. Both junction rows execute on a Windows workstation,
    # where the exemptions are then reported unused.
    "tests/test_provider_authority_boundary.py::test_a_crash_inside_the_marker_write_leaves_a_junction_marker_standing":
        "A junction is an NTFS directory-shaped reparse point that is_symlink() reports False for, and POSIX has no equivalent, so this row's plant cannot be built on a Linux job. The property is not weakened: the directory rows of the same parametrisation take the identical branch of _write_fresh and execute on every platform, and both junction rows execute on a Windows workstation.",
    "tests/test_provider_authority_boundary.py::test_an_oserror_inside_the_marker_write_leaves_a_junction_marker_standing":
        "A junction is an NTFS directory-shaped reparse point that is_symlink() reports False for, and POSIX has no equivalent, so this row's plant cannot be built on a Linux job. The property is not weakened: the directory rows of the same parametrisation take the identical branch of _write_fresh and execute on every platform, and both junction rows execute on a Windows workstation.",
    # Round 5 crossed the shape axis with the failure axis. The three whole-function
    # junction rows below need declaring for the same reason as the two above; the
    # two PARAMETRISED identities need declaring too, and round 4 recorded that the
    # census could not do that. It can: `classify` strips `[param]` before matching
    # here, and EXPECTED_SKIP_CASES bounds how many cases one identity may skip.
    "tests/test_provider_authority_boundary.py::test_the_rebuild_leaves_no_readable_instant_at_a_live_junction":
        "A junction is an NTFS directory-shaped reparse point that is_symlink() reports False for, and POSIX has no equivalent, so this row's plant cannot be built on a Linux job. The property is not weakened: _is_directory_entry sends the DIRECTORY rows down the identical branch and those execute on every platform, and all seven junction rows execute on a Windows workstation.",
    "tests/test_provider_authority_boundary.py::test_the_rebuild_leaves_no_readable_instant_at_a_dangling_junction":
        "A junction is an NTFS directory-shaped reparse point that is_symlink() reports False for, and POSIX has no equivalent, so this row's plant cannot be built on a Linux job. The property is not weakened: _is_directory_entry sends the DIRECTORY rows down the identical branch and those execute on every platform, and all seven junction rows execute on a Windows workstation.",
    "tests/test_provider_authority_boundary.py::test_the_wipe_removes_a_dangling_junction_the_worker_left_behind":
        "A junction is an NTFS directory-shaped reparse point that is_symlink() reports False for, and POSIX has no equivalent, so this row's plant cannot be built on a Linux job. The property is not weakened: _is_directory_entry sends the DIRECTORY rows down the identical branch and those execute on every platform, and all seven junction rows execute on a Windows workstation.",
    "tests/test_provider_authority_boundary.py::test_the_marker_write_is_shape_correct_at_every_interior_instant":
        "The shape matrix skips the cells this HOST cannot build, with the operating system's own refusal as the reason. On Windows os.symlink raises [WinError 1314] A required privilege is not held by the client without SeCreateSymbolicLinkPrivilege, so the three symlink shapes skip; on Linux they build and the two junction shapes skip instead. EXPECTED_SKIP_CASES caps this identity at three, which is the larger of the two platform counts, so a fourth skipping parameter is a diff. The predicate these cells would exercise is measured against synthesised attributes in test_the_directory_entry_predicate_answers_the_shapes_this_host_cannot_build.",
    # ROUND 6 followed the removal to the site round 5 created. The authority
    # shape matrix skips the same three symlink cells for the same reason, and
    # its two junction shapes are whole functions for the same reason as the
    # rebuild matrix above: a declaration cannot single out one parameter.
    "tests/test_provider_authority_boundary.py::test_the_neutralisation_fails_closed_at_a_live_junction_authority":
        "A junction is an NTFS directory-shaped reparse point that is_symlink() reports False for, and POSIX has no equivalent, so this row's plant cannot be built on a Linux job. The property is not weakened: _is_directory_entry sends the DIRECTORY rows down the identical branch and those execute on every platform, and all seven junction rows execute on a Windows workstation.",
    "tests/test_provider_authority_boundary.py::test_the_neutralisation_fails_closed_at_a_dangling_junction_authority":
        "A junction is an NTFS directory-shaped reparse point that is_symlink() reports False for, and POSIX has no equivalent, so this row's plant cannot be built on a Linux job. The property is not weakened: _is_directory_entry sends the DIRECTORY rows down the identical branch and those execute on every platform, and all seven junction rows execute on a Windows workstation.",
    "tests/test_provider_authority_boundary.py::test_the_neutralisation_fails_closed_at_every_authority_shape":
        "The shape matrix skips the cells this HOST cannot build, with the operating system's own refusal as the reason. On Windows os.symlink raises [WinError 1314] A required privilege is not held by the client without SeCreateSymbolicLinkPrivilege, so the three symlink shapes skip; on Linux they build and the two junction shapes skip instead. EXPECTED_SKIP_CASES caps this identity at three, which is the larger of the two platform counts, so a fourth skipping parameter is a diff. The predicate these cells would exercise is measured against synthesised attributes in test_the_directory_entry_predicate_answers_the_shapes_this_host_cannot_build.",
    # A-052's Windows transport and hold, as A-068 changed them. Windows is the
    # subject, as for the standing module's six above: a real Windows
    # PowerShell 5.1, a Windows share mode, kernel32's file-type and
    # system-directory reads, and a real pipe. The windows-runtime job runs
    # tests/test_provider_gate.py and refuses a skip.
    "tests/test_provider_gate.py::test_the_vector_reaches_a_powershell_parameter_block_unchanged":
        "Windows is the SUBJECT of all eight: they start a real Windows PowerShell 5.1 (powershell.exe -Command, and -File once to show it cannot carry an array) on a stub written by the test, hold a file with a Windows share mode, read the standard input's file type and the system directory through kernel32, and hand a real pipe to the gate process. Off Windows none of these exists, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_provider_gate.py and refuses a skip, so every one of them executes on the platform it concerns; the refusals and the command they explain are also held on every platform by the module's other tests, which drive the same code with an injected runner.",
    "tests/test_provider_gate.py::test_a_powershell_file_vector_cannot_carry_an_argument_array":
        "Windows is the SUBJECT of all eight: they start a real Windows PowerShell 5.1 (powershell.exe -Command, and -File once to show it cannot carry an array) on a stub written by the test, hold a file with a Windows share mode, read the standard input's file type and the system directory through kernel32, and hand a real pipe to the gate process. Off Windows none of these exists, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_provider_gate.py and refuses a skip, so every one of them executes on the platform it concerns; the refusals and the command they explain are also held on every platform by the module's other tests, which drive the same code with an injected runner.",
    "tests/test_provider_gate.py::test_a_script_powershell_refuses_to_run_never_reads_as_exit_zero":
        "Windows is the SUBJECT of all eight: they start a real Windows PowerShell 5.1 (powershell.exe -Command, and -File once to show it cannot carry an array) on a stub written by the test, hold a file with a Windows share mode, read the standard input's file type and the system directory through kernel32, and hand a real pipe to the gate process. Off Windows none of these exists, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_provider_gate.py and refuses a skip, so every one of them executes on the platform it concerns; the refusals and the command they explain are also held on every platform by the module's other tests, which drive the same code with an injected runner.",
    "tests/test_provider_gate.py::test_the_held_script_refuses_writers_while_powershell_still_reads_it":
        "Windows is the SUBJECT of all eight: they start a real Windows PowerShell 5.1 (powershell.exe -Command, and -File once to show it cannot carry an array) on a stub written by the test, hold a file with a Windows share mode, read the standard input's file type and the system directory through kernel32, and hand a real pipe to the gate process. Off Windows none of these exists, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_provider_gate.py and refuses a skip, so every one of them executes on the platform it concerns; the refusals and the command they explain are also held on every platform by the module's other tests, which drive the same code with an injected runner.",
    "tests/test_provider_gate.py::test_the_whole_gate_path_runs_the_stub_through_each_worker":
        "Windows is the SUBJECT of all eight: they start a real Windows PowerShell 5.1 (powershell.exe -Command, and -File once to show it cannot carry an array) on a stub written by the test, hold a file with a Windows share mode, read the standard input's file type and the system directory through kernel32, and hand a real pipe to the gate process. Off Windows none of these exists, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_provider_gate.py and refuses a skip, so every one of them executes on the platform it concerns; the refusals and the command they explain are also held on every platform by the module's other tests, which drive the same code with an injected runner.",
    "tests/test_provider_gate.py::test_the_input_check_accepts_only_a_pipe":
        "Windows is the SUBJECT of all eight: they start a real Windows PowerShell 5.1 (powershell.exe -Command, and -File once to show it cannot carry an array) on a stub written by the test, hold a file with a Windows share mode, read the standard input's file type and the system directory through kernel32, and hand a real pipe to the gate process. Off Windows none of these exists, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_provider_gate.py and refuses a skip, so every one of them executes on the platform it concerns; the refusals and the command they explain are also held on every platform by the module's other tests, which drive the same code with an injected runner.",
    "tests/test_provider_gate.py::test_the_gate_reads_forges_standard_input_and_forge_reads_none_of_it":
        "Windows is the SUBJECT of all eight: they start a real Windows PowerShell 5.1 (powershell.exe -Command, and -File once to show it cannot carry an array) on a stub written by the test, hold a file with a Windows share mode, read the standard input's file type and the system directory through kernel32, and hand a real pipe to the gate process. Off Windows none of these exists, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_provider_gate.py and refuses a skip, so every one of them executes on the platform it concerns; the refusals and the command they explain are also held on every platform by the module's other tests, which drive the same code with an injected runner.",
    "tests/test_provider_gate.py::test_the_system_directory_is_the_operating_systems_not_the_environments":
        "Windows is the SUBJECT of all eight: they start a real Windows PowerShell 5.1 (powershell.exe -Command, and -File once to show it cannot carry an array) on a stub written by the test, hold a file with a Windows share mode, read the standard input's file type and the system directory through kernel32, and hand a real pipe to the gate process. Off Windows none of these exists, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_provider_gate.py and refuses a skip, so every one of them executes on the platform it concerns; the refusals and the command they explain are also held on every platform by the module's other tests, which drive the same code with an injected runner.",
    "tests/test_provider_authority_boundary.py::test_the_rebuild_leaves_no_readable_instant_at_any_destination_shape":
        "The shape matrix skips the cells this HOST cannot build, with the operating system's own refusal as the reason. On Windows os.symlink raises [WinError 1314] A required privilege is not held by the client without SeCreateSymbolicLinkPrivilege, so the three symlink shapes skip; on Linux they build and the two junction shapes skip instead. EXPECTED_SKIP_CASES caps this identity at three, which is the larger of the two platform counts, so a fourth skipping parameter is a diff. The predicate these cells would exercise is measured against synthesised attributes in test_the_directory_entry_predicate_answers_the_shapes_this_host_cannot_build.",
    # A-055's junctions and named data streams. Windows is the subject, as for
    # A-052's six above; the windows-runtime job runs tests/test_gate_handoff.py
    # and refuses a skip.
    "tests/test_gate_handoff.py::test_a_junction_in_a_release_is_refused":
        "Windows is the SUBJECT of all six: NTFS junctions and named data streams exist only there, and they are what these tests plant -- a junction as a released entry and as the release directory, and a named stream on a released item, on the release directory, on an imported file and on a staged file. Off Windows neither exists, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_gate_handoff.py and refuses a skip, so every one of them executes on the platform it concerns; the link, hard-link and reparse refusals they share are held on every platform by the module's symbolic-link and hard-link tests, which drive the same checks.",
    "tests/test_gate_handoff.py::test_a_release_directory_that_is_a_junction_is_refused":
        "Windows is the SUBJECT of all six: NTFS junctions and named data streams exist only there, and they are what these tests plant -- a junction as a released entry and as the release directory, and a named stream on a released item, on the release directory, on an imported file and on a staged file. Off Windows neither exists, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_gate_handoff.py and refuses a skip, so every one of them executes on the platform it concerns; the link, hard-link and reparse refusals they share are held on every platform by the module's symbolic-link and hard-link tests, which drive the same checks.",
    "tests/test_gate_handoff.py::test_a_named_stream_on_a_released_item_is_refused":
        "Windows is the SUBJECT of all six: NTFS junctions and named data streams exist only there, and they are what these tests plant -- a junction as a released entry and as the release directory, and a named stream on a released item, on the release directory, on an imported file and on a staged file. Off Windows neither exists, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_gate_handoff.py and refuses a skip, so every one of them executes on the platform it concerns; the link, hard-link and reparse refusals they share are held on every platform by the module's symbolic-link and hard-link tests, which drive the same checks.",
    "tests/test_gate_handoff.py::test_a_named_stream_on_the_release_directory_is_refused":
        "Windows is the SUBJECT of all six: NTFS junctions and named data streams exist only there, and they are what these tests plant -- a junction as a released entry and as the release directory, and a named stream on a released item, on the release directory, on an imported file and on a staged file. Off Windows neither exists, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_gate_handoff.py and refuses a skip, so every one of them executes on the platform it concerns; the link, hard-link and reparse refusals they share are held on every platform by the module's symbolic-link and hard-link tests, which drive the same checks.",
    "tests/test_gate_handoff.py::test_a_named_stream_planted_after_import_is_refused_on_reading":
        "Windows is the SUBJECT of all six: NTFS junctions and named data streams exist only there, and they are what these tests plant -- a junction as a released entry and as the release directory, and a named stream on a released item, on the release directory, on an imported file and on a staged file. Off Windows neither exists, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_gate_handoff.py and refuses a skip, so every one of them executes on the platform it concerns; the link, hard-link and reparse refusals they share are held on every platform by the module's symbolic-link and hard-link tests, which drive the same checks.",
    "tests/test_gate_handoff.py::test_a_named_stream_planted_in_a_stage_is_found":
        "Windows is the SUBJECT of all six: NTFS junctions and named data streams exist only there, and they are what these tests plant -- a junction as a released entry and as the release directory, and a named stream on a released item, on the release directory, on an imported file and on a staged file. Off Windows neither exists, which is why every one of them skips. The property is not weakened: the windows-runtime CI job runs tests/test_gate_handoff.py and refuses a skip, so every one of them executes on the platform it concerns; the link, hard-link and reparse refusals they share are held on every platform by the module's symbolic-link and hard-link tests, which drive the same checks.",
    # The executor observer's six readings of a real Windows host. Windows is
    # the subject, as for A-055's six above; the windows-runtime job runs
    # tests/test_executor_observer.py and refuses a skip.
    "tests/test_executor_observer.py::test_windows_this_process_is_read_from_its_own_token":
        _OBSERVER_ON_WINDOWS,
    "tests/test_executor_observer.py::test_windows_accounts_are_read_by_kind_state_and_group":
        _OBSERVER_ON_WINDOWS,
    "tests/test_executor_observer.py::test_windows_effective_access_follows_the_acl_the_groups_and_the_logon_sids":
        _OBSERVER_ON_WINDOWS,
    "tests/test_executor_observer.py::test_windows_an_object_is_opened_as_itself_and_hashed_while_no_one_can_write_it":
        _OBSERVER_ON_WINDOWS,
    "tests/test_executor_observer.py::test_windows_rights_processes_sessions_profiles_and_services_are_read_or_unobserved":
        _OBSERVER_ON_WINDOWS,
    "tests/test_executor_observer.py::test_windows_a_contract_is_observed_end_to_end":
        _OBSERVER_ON_WINDOWS,
    # The import-table reader on this host's own images. The windows-runtime
    # CI job runs tests/test_pe_imports.py and refuses a skip.
    "tests/test_pe_imports.py::test_windows_the_interpreter_imports_its_runtime_library":
        _IMAGES_ON_WINDOWS,
    "tests/test_pe_imports.py::test_windows_system_modules_are_read_with_both_tables":
        _IMAGES_ON_WINDOWS,
    "tests/test_pe_imports.py::test_windows_every_extension_module_of_this_interpreter_is_read":
        _IMAGES_ON_WINDOWS,
    # The surface owner's token, read for real (A-071). The windows-runtime
    # CI job runs tests/test_principal_separation_v2.py and refuses a skip.
    "tests/test_principal_separation_v2.py::test_windows_the_token_seam_reads_a_same_user_sibling":
        _TOKEN_ON_WINDOWS,
    # The Windows launch platform as this process's own user, and as a
    # temporary account. The windows-runtime CI job runs
    # tests/test_executor_windows_launch.py and refuses a skip.
    "tests/test_executor_windows_launch.py::test_windows_the_stub_starts_in_its_job_under_each_desktop_policy":
        _LAUNCH_ON_WINDOWS,
    "tests/test_executor_windows_launch.py::test_windows_program_data_does_not_resolve_without_systemdrive":
        _LAUNCH_ON_WINDOWS,
    "tests/test_executor_windows_launch.py::test_windows_a_run_past_its_timeout_is_ended_with_its_job":
        _LAUNCH_ON_WINDOWS,
    "tests/test_executor_windows_launch.py::test_windows_the_job_ends_a_descendant_the_process_left_running":
        _LAUNCH_ON_WINDOWS,
    "tests/test_executor_windows_launch.py::test_windows_output_holding_the_key_is_withheld":
        _LAUNCH_ON_WINDOWS,
    "tests/test_executor_windows_launch.py::test_windows_the_job_listing_grows_and_a_failed_listing_still_ends_the_job":
        _LAUNCH_ON_WINDOWS,
    "tests/test_executor_windows_launch.py::test_windows_a_process_that_exits_with_still_actives_value_has_exited":
        _LAUNCH_ON_WINDOWS,
    "tests/test_executor_windows_launch.py::test_windows_an_existing_desktop_of_the_runs_name_is_refused":
        _LAUNCH_ON_WINDOWS,
    "tests/test_executor_windows_launch.py::test_windows_every_fact_of_a_token_is_read":
        _LAUNCH_ON_WINDOWS,
    "tests/test_executor_windows_launch.py::test_windows_the_suspended_process_token_is_read_and_the_observer_sees_the_run":
        _LAUNCH_ON_WINDOWS,
    "tests/test_executor_windows_launch.py::test_windows_a_batch_logon_starts_the_stub_and_leaves_nothing":
        _TEMPORARY_ACCOUNT,
    "tests/test_executor_windows_launch.py::test_windows_a_wrong_password_fails_at_the_logon_and_holds_nothing":
        _TEMPORARY_ACCOUNT,
    # The pinned public Codex package. The windows-runtime CI job places it,
    # runs tests/test_executor_codex_windows.py and refuses a skip.
    "tests/test_executor_codex_windows.py::test_windows_the_placed_package_holds_the_pinned_bytes":
        _CODEX_PACKAGE,
    "tests/test_executor_codex_windows.py::test_windows_codex_reports_its_version_with_the_contracts_environment":
        _CODEX_PACKAGE,
    "tests/test_executor_codex_windows.py::test_windows_codex_through_node_reports_its_version_with_the_contracts_environment":
        _CODEX_PACKAGE,
    "tests/test_executor_codex_windows.py::test_windows_codex_sandbox_runs_a_desktop_command_only_from_the_interactive_station":
        _CODEX_PACKAGE,
}


#: Tests allowed to be expected failures, keyed by identity. INTENTIONALLY
#: EMPTY: a security proof that is expected to fail is a proof that is off,
#: and the honest response is to fix it or delete it rather than to record
#: that it does not work. An entry here needs a reason a reviewer can check.
EXPECTED_XFAILS: dict[str, str] = {}


#: The suite must not quietly get smaller. A collection error, a renamed
#: directory or a deleted file all reduce the count without failing anything —
#: which is how 63 tests once sat behind a green run. Raise this as the suite
#: grows; lowering it is a decision someone has to make on purpose, in a diff.
NEWLINE = chr(10)

#: Raised from 440 against a suite of 645. That floor left 200 tests of slack:
#: ten whole modules -- including the untrusted-text vocabulary, the dirty-tree
#: gate, action binding and mission binding -- could be deleted with this gate
#: still printing PASS. A floor that permits a third of the suite to vanish is
#: not an anti-shrink control.
#:
#: Kept just below the real count rather than equal to it, so ordinary
#: consolidation does not fail the gate while a deletion of any consequence
#: does. It is meant to be raised when the suite grows.
#: The smallest number of tests each required module may contribute.
#:
#: REQUIRED_MODULES asks whether a module is PRESENT. Lens B deleted 43 tests
#: across six modules -- including the dirty-tree gate this floor was raised for
#: -- and the run landed exactly on the aggregate floor with every module still
#: technically present, because other modules had grown. Presence is not
#: coverage, and an aggregate cannot see which proofs went.
#:
#: Each entry is roughly 90% of what the module contributed when it was written:
#: a NO-SILENT-SHRINK bound, not a target. Ordinary consolidation passes;
#: removing a third of a security module does not, and lowering the number has
#: to happen in the diff where it can be argued with.
REQUIRED_MODULE_MINIMUMS: dict[str, int] = {
    # The class probes. A class whose specimens stop being collected is a
    # class held down by nothing, so this module has a floor like any
    # other -- the registry is only as real as the tests it names.
    # The capsule's authority split: 26 collected at introduction, floor at
    # band(26) = 24 exactly, because the slack guard requires every declared
    # floor to BE the band of what its module collects. The line a model
    # cannot cross alone is only as real as the specimens that hold it.
    "tests/test_project_capsule.py": 24,
    # The Experience Contract: 20 collected at introduction, floor at
    # band(20) = 18 exactly. The stages a model cannot move and the READY a
    # JSON edit cannot spell are held by these.
    "tests/test_experience_contract.py": 18,
    # The provider seam: 16 collected at introduction, floor at band(16) = 15,
    # raised to 26 for the Claude UTF-8 decode repair (PA-01 sibling), to 37
    # for the provider-adapter parity round (13 new, 41 total), and to 48 for
    # the parity REPAIR round -- 12 new collected (53 total): deeply nested
    # JSON specimens proving `run()` survives a `RecursionError` out of
    # `json.loads` (array and object shapes, two exit codes each), a
    # directory and a zero-byte executable proving the added `OSError` catch
    # around `subprocess.run`, a lingering mixed-stream specimen closing the
    # timeout branch's unpinned `+ out + err`, three new session_id character-
    # class specimens (NUL, embedded newline, bidi override) plus their
    # direct helper assertions, and a both-streams-malformed specimen pinning
    # no trailing newline. Floor at band(53) = 48. Raised 48 -> 57 for the
    # parity repair ROUND THREE -- 10 new collected (63 total): a NUL in the
    # goal reported not raised, a NUL in the executable name unavailable not
    # raised, three workspace shapes (missing, a file, a NUL) reported as the
    # error class naming the workspace, the two adapters' shared malformed-
    # invocation code and delimiter held equal, a timed-out run with nothing
    # readable carrying no delimiter, the strong-RTL session_id specimen, the
    # ASCII-identifier helper test, and the direct digest-raises test that
    # replaced an inert assertion. Floor at band(63) = 57. Raised 57 -> 60
    # for the parity repair ROUND FOUR -- 3 new collected (66 total): an
    # over-long argument list reported as the error class naming its length
    # (a 1 MB goal through the direct worker), the argument-length classifier
    # exercised on both platforms' refusals (E2BIG, and Windows error 206
    # arriving as errno 2), and the cross-module identity test holding both
    # adapters' session rules and bound equal over the shared specimen table.
    # Floor at band(66) = 60. Raised 60 -> 61 for the parity repair ROUND
    # FIVE -- 1 new collected (67 total): the reported command-line length
    # held to the line the platform counts (the quoted `CreateProcess` line
    # plus its terminator on Windows, the per-argument sum elsewhere),
    # against the function and against a real refusal's sentence. Floor at
    # band(67) = 61. Raised 61 -> 63 for the parity repair ROUND SIX -- 2
    # new collected (69 total): an existing executable at an over-long path
    # (CreateProcess answers the same error 206 as the length refusal) held
    # to the unavailable class under the executable's sentence, and the
    # 32767-character bound held against two real spawns of the operating
    # system rather than against a copy of the rule; the classifier test
    # was rewritten in place to take the command. Both new tests skip off
    # Windows by declared exemption. Floor at band(69) = 63.
    "tests/test_provider_contract.py": 63,
    # The Codex adapter's conformance: 10 collected at introduction, floor at
    # band(10) = 9. Same harness technique as the Claude conformance,
    # separate proof -- and the two mapping limits pinned, not hidden.
    # Raised 9 -> 12 for the PA-01 UTF-8 specimens, 12 -> 15 for the
    # verifier-repair round, 15 -> 32 for the provider-adapter parity round
    # (19 new, 35 total), and 32 -> 43 for the parity REPAIR round -- 12 new
    # collected (47 total), mirroring the Claude additions exactly: deeply
    # nested JSON (parsed per JSONL line via `_session_from_jsonl`), the
    # directory/zero-byte-executable `OSError` specimens, the lingering
    # mixed-stream timeout specimen, the three new session_id character-class
    # specimens plus their direct helper assertions, and the both-streams-
    # malformed no-trailing-newline specimen. Floor at band(47) = 43. Raised
    # 43 -> 51 for the parity repair ROUND THREE -- 9 new collected (56
    # total), mirroring the Claude additions minus the cross-adapter constant
    # pin (which lives in the contract module): NUL in the goal, NUL in the
    # executable name, the three workspace shapes, the delimiter-free timeout,
    # the strong-RTL specimen, the ASCII-identifier helper test, and the
    # direct digest-raises test. Floor at band(56) = 51. Raised 51 -> 53 for
    # the parity repair ROUND FOUR -- 2 new collected (58 total): the
    # over-long argument list reported as the error class naming its length,
    # mirroring the Claude specimen, and THIS adapter's argument-length
    # classifier exercised on both platforms' refusals in this suite -- added
    # because the round-4 mutation matrix found the Codex E2BIG arm unpinned
    # here (the 1 MB specimen takes the Windows error-206 arm on the Windows
    # host, and the contract module's classifier test is not run against a
    # Codex mutant). The identity test stays in the contract module. Floor at
    # band(58) = 53. Raised 53 -> 54 for the parity repair ROUND FIVE -- 1
    # new collected (59 total): the same command-line-length rule held for
    # THIS adapter's own function and refusal sentence. Floor at
    # band(59) = 54. Parity repair ROUND SIX -- 1 new collected (60 total):
    # the over-long executable path specimen mirrored for THIS adapter
    # (Windows only, by declared exemption); the classifier test rewritten
    # in place to take the command. band(60) = 54, so the floor stands.
    "tests/test_codex_provider.py": 54,
    # The pre-registered equivalence proof: 18 collected at introduction,
    # floor at band(18) = 17. The criteria were frozen in
    # docs/governance/PROVIDER_EQUIVALENCE_PREREG.md one commit before this
    # module existed, so losing its specimens means losing the only
    # executable form of that registration.
    "tests/test_provider_equivalence.py": 17,
    # The C1 rendering guards: 19 collected at introduction, floor at
    # band(19) = 18. Round-trip closure on the three shipped contracts,
    # plus the hostile specimens for every quiet death of the rule --
    # dropped clause, paraphrase, reorder, injected prose, softened
    # authority statement.
    "tests/test_governance_rendering.py": 18,
    # The onboarding surface: 14 collected at introduction, floor at
    # band(14) = 13. The capsule's authority rules exercised through the
    # real routes over a real store -- model actors refused where the
    # capsule refuses them, tamper named TAMPERED, absence reported as
    # absence, the governance route serving only the guarded rendering.
    # 32 after A-059, floor band(32) = 29: the project's own contract served
    # from verified capsule authority beside Forge's packaged ones, never from
    # BRD.md; absence, unavailability and refusal each named; an untrusted or
    # removed sealed store refusing the route; the page telling the two apart.
    "tests/test_onboarding_app.py": 29,
    # The launch path: 9 collected at introduction, 13 after the post-PR-18
    # hardening (the common Host rule, N3), 14 after Tranche B round 4 (the
    # console start link read from stdout: a nonce, not the bearer, redeemed
    # once), 15 after Tranche B round 6 (a LEXICAL pin that the comment beside
    # that print no longer claims the nonce "stays off disk" -- a redirected
    # stdout was measured carrying it to a file and redeeming for the bearer),
    # floor at band(15) = 14. The
    # FORGE_ROOT doctrine held at every layer -- relative directories
    # refused in assemble, main and the launcher alike, the loopback
    # binding pinned -- and the loopback Host rule held on the common
    # composition, on the console path, and by a census of `src/` for any
    # composition that omits it.
    "tests/test_onboarding_launch.py": 14,
    # Provider-routed engineering execution: 9 collected at introduction,
    # floor at band(9) = 9. The default path preserved structurally, the
    # no-silent-fallback rule, and a real flow call site recording the
    # provider that actually ran. Raised 9 -> 12 for the parity repair ROUND
    # THREE -- 4 new collected (13 total): the repair-goal composition driven
    # from a real provider emitting a NUL, through the direct Claude worker
    # and the routed Codex worker
    # (`test_a_nul_in_provider_output_is_escaped_when_composed_into_the_repair_goal`),
    # the exact C0 character set the composition escapes, and a static pin
    # that the flow composes only through `compose_repair_goal`. Floor at
    # band(13) = 12. Raised 12 -> 17 for the parity repair ROUND FOUR -- 5
    # new collected (18 total): one control-heavy gate cannot push the
    # composed goal past the contract (both provider shapes, from a real
    # provider flooding 2500 NULs), four ordinary failing gates compose
    # within the bound while the record does not, each gate's escaped tail
    # bounded on its own, and the bound's relation to the contract's own
    # ceiling; the static composition pin became the behavioural one that
    # drives `acceptance()` with a spy in `compose_repair_goal`'s place.
    # Floor at band(18) = 17. Raised 17 -> 18 for the parity repair ROUND
    # FIVE -- 2 new collected (20 total): a routed task with a short goal
    # and a long tool list reaches the adapters' argument-length branch on
    # both adapters, which `ProviderTask.validate` does not prevent (it
    # bounds the goal, not the tool list or the workspace). Floor at
    # band(20) = 18. Raised 18 -> 20 for Tranche B ROUND SIX -- 2 new
    # collected (22 total): the routed provider process, on BOTH routes, is
    # handed an environment carrying no FORGE_* and no bare FORGE, read back
    # from what the child actually received. `_provider_env()` was pinned only
    # in tests/test_control_plane_session.py, which the windows-runtime CI job
    # does not run, so on that job the stripping was asserted by nothing.
    # ROUND SEVEN completed that move: the job did not run THIS module either
    # when round six wrote the sentence above, so the pin was still Linux-only
    # (round-6 test T-P3-2); `.github/workflows/ci.yml` now names it in the
    # windows-runtime module list -- and 1 new collected (23 total) reads that
    # list. ROUND EIGHT corrects what that reader read: it asked whether the
    # module's path appeared anywhere in the job BLOCK, which the YAML comment
    # round seven added to that block satisfied on its own, so removing the
    # module from the pytest command left it green (round-7 finding F-1). It
    # now reads the `python -m pytest` invocation line, with the comment-only
    # job built in the test as the specimen it must refuse. Floor at
    # band(23) = 21.
    "tests/test_provider_execution.py": 21,
    # The confirmed capsule provider drives the build; proposals never do:
    # 7 collected at introduction, floor at band(7) = 7. The authority
    # split extended to execution, over the real CLI and a real store.
    "tests/test_capsule_selection.py": 7,
    # The sharing preview under C5: 10 collected at introduction, floor at
    # band(10) = 9. Shape-closed minimization (its first sweep-based guard
    # let a fragment leak through -- the specimen caught the guard), the
    # never-sent state as data, and no network path in the module.
    "tests/test_experience_sharing.py": 9,
    # The Windows bundle builder: 10 collected at introduction, 18 after
    # PR-18 and its inspections, 45 after the post-PR-18 hardening (the
    # smoke verdict, N1) and its three in-session inspections, floor at
    # band(45) = 41. The Dockerfile-parsed
    # anti-drift pin, the resolver's markers, the src-before-pylib
    # shadowing order with no site line, the probed installer, the refusal
    # of an unverified or incomplete interpreter archive, the mode marker,
    # the two launchers -- the self-contained one naming no fallback
    # interpreter -- the launch-directory command lookup turned off before
    # any command, and the smoke's `pass` bound to the conjunction of its
    # recorded observations (S1-S9, over scripted observations and through
    # the smoke over a scripted launcher, its exception paths and bounds
    # included, and against a hostile listener on its scratch port). Tranche B
    # added the smoke's bearer (three tests) and its repair round the fence
    # position of the smoke's session file (49 collected); round 4 added the
    # two-segment request witness and the 200-exchange no-reset witness for
    # the listener helper behind the CI failure: 51 collected, floor at
    # band(51) = 46. Round 5 replaced the "no bearer sent" specimen with the
    # pair that pins the smoke's session-file WAIT -- a runtime writing the
    # file 300 ms after readiness, and one that never writes it -- and the
    # `session_file` observation is required, so a missing bearer is named
    # once: 52 collected, floor at band(52) = 47. Round 6 made that wait's
    # ordering an EVENT rather than a reading of `time.monotonic()` (15.6 ms
    # on Windows <= 3.12, which put 46 of 300 reads of a 0.3 s wait under
    # 0.3 and failed the module 2 of 9 unmutated runs), gave the "never
    # arrives" case the budget witness its docstring had been claiming
    # without one, and added the guard that the smoke contract counts the
    # observations it lists: 53 collected, floor at band(53) = 48. Raised
    # 48 -> 49 for the launcher-pipe repair: ONE new test, and the only one in
    # this module that replaces nothing -- it drives `smoke_bundle` against a
    # real detaching launcher, which is the path the scripted 53 had never
    # executed and where the hang lived. 54 collected, band(54) = 49.
    "tests/test_windows_bundle.py": 49,
    # The deterministic Windows payload: the verifier over synthetic folders,
    # the builder's determinism over a synthetic repository, the pins and the
    # lock, the wheel-tag census, and the structure of the `windows-payload`
    # job, with a named refusal for each guard the mutation runs removed (a
    # removal no test sees is possible for any guard those runs did not
    # remove). 167 collected at introduction, floor at band(167) = 151.
    "tests/test_windows_payload.py": 151,
    # The NSIS compiler's pins and build: the pin file and the package lock
    # (one case for each field), the archive and package fetches, the refusal
    # of each hostile archive member, the container command, the script that
    # runs inside the container over stand-in tools, the comparison of two
    # builds, the source against the upstream Git tree, the smoke installer, the
    # structure of the four new CI jobs, and the wording of the documents.
    # 195 collected at introduction, floor at band(195) = 176; 223 once the
    # fetch asks a location again on a passing failure (A-069), band(223) = 201;
    # 241 once the build packages may come from a cache (A-070), band(241) = 217.
    "tests/test_nsis_toolchain.py": 217,
    # The tool that wrote the package lock: Debian's version order, the
    # relationship grammar, the dependency closure and the signed chain from the
    # release file to a package's hash. 48 collected at introduction, floor at
    # band(48) = 44.
    "tests/test_resolve_nsis_debs.py": 44,
    # ForgeSetup.exe: the installer script read as source (its exit codes,
    # variables, elevation check, target, forbidden instructions and one started
    # process), the file list and the receipt it generates, the builder over a
    # synthetic repository, a stand-in compiler tree and a stand-in for `docker
    # run` (the toolchain pins and the tree it refuses, the container it gives
    # the compiler, what it refuses after compiling, and that the same inputs
    # give the same bytes), the driver's pure parts, and the structure of the
    # `windows-installer` and `windows-install` jobs. 204 collected at
    # introduction, floor at band(204) = 184.
    "tests/test_windows_installer.py": 184,
    # What an install, a removal and a re-run leave alone (A-044): the installer
    # script's default-deny census of the script's instructions (a tripwire, not a
    # proof: an inert verb or an exact entry of a reviewed table, and
    # fifty-four planted instructions and changes it must refuse), the closed
    # list of every refusal the script has, the names the code classifies as
    # protected state derived and each required to be planted, the state specimen
    # held two ways round
    # against the locations the product names, the driver's pure parts, its
    # state-survival scenario run over a stand-in installer that damages one run at
    # a time, the capsule restoration's bound, the ledger reset's
    # flag, and the text about it. 182 collected, floor at band(182) = 164.
    "tests/test_install_state_guarantee.py": 164,
    # The architecture change record, derived from the architecture
    # contract's changes: entries: the derivation over synthetic contracts
    # with one named refusal per malformed shape, the vocabulary and the YAML
    # loader against the installed Nornyx, the committed contract entry, its
    # separation-of-duties assignment and the record, verification of every
    # key, derived claim and the canonical form, and the tool end to end in a
    # copy of the repository. 252 collected at introduction, floor at
    # band(252) = 227. 254 -> 256 for A-052, floor band(256) = 231: the
    # provider gate module's change entry and assignment, whole, and its
    # declared component, module and the two worker edges.
    "tests/test_architecture_change_record.py": 231,
    # PR-18's Windows runtime, cross-platform deterministic: 36 collected
    # after the three in-session inspections, 37 after the post-PR-18
    # hardening (the served composition's Host rule, N3), floor at
    # band(37) = 34. The
    # launched folder as the running code, the carried interpreter or none,
    # explicit project authority, one owner per project under a file lock
    # (retried while a launch waits; a finished run's record provisional),
    # loopback-only binding and a loopback-only Host, the browser only
    # after the server answered its own probe, stale metadata and impostors
    # refused without terminating anything, bounded notices, operational
    # state kept out of the governance answer, the project and the seals,
    # and capsule authority persisting across a runtime restart. Tranche B and
    # its repair round added the control-plane session over the REAL runtime
    # (57 collected): the nonce bootstrap and the
    # secrets absent from record, log, trail, page, identity and every
    # response header, on the browser-failure branch too; the two-slot reopen,
    # its 409 under --no-browser and the joiner's notices; the session-file
    # fence and its after-readiness ordering; the access log off; and a
    # flood of non-ASCII credentials leaving no traceback. Round 3 added the
    # owner-failure 503 across four exception shapes and the joiner told of
    # it, a handler's own exception class on the browser-failure branch, the
    # pre-existing session file left as found, and the fence resolving the
    # runtime directory itself (64 collected). Round 4 added the `\\?\`,
    # `\\.\`, `//?/` and UNC spellings of every fenced root over real
    # launches that create nothing, the `[seal]` case on a seal directory of
    # its own, the namespace-prefix specimens on the fence function, the 8.3
    # and junction aliases, the trailing dot and space, and an adapter whose
    # `__str__` raises on both failure branches: 76 collected, floor at
    # band(76) = 69. Round 5 added the two POST-RESOLUTION fence witnesses
    # through the candidate-resolution seam (a plain spelling that RESOLVES
    # prefixed, on the session file and on the runtime directory: both blocks
    # had been deletable with the module green), the embedded-NUL notice on
    # both caller-supplied operands, and the join path's own `_said`
    # specimen: 80 collected, floor at band(80) = 72. Round 6 rebuilt that NUL
    # case as the four combinations its CI failure demanded -- both
    # resolutions (`Path.resolve`, which raises on <= 3.12, and the 3.13 shape,
    # which answers) crossed with the candidate under the relocated profile and
    # outside it -- over all THREE fenced operands, with a control that the two
    # resolutions really differ here; and added the witness that the fenced
    # ROOTS are resolved for real and never through the candidate seam, plus
    # specimens for the assembly-failure and session-file `_said` sites, which
    # no test referenced: 87 collected, floor at band(87) = 79. Round 7 added
    # ONE: `launch`'s own fenced roots -- the seal directory and the candidate
    # project -- get the aliasing-resolver witness the session-file fence got
    # in round 6, because routing them through the candidate seam had survived
    # all 87 of the above (round-6 test T-P3-3). The NUL case gained a FOURTH
    # operand, `--bundle-root`, inside the cases it already had. 88 collected,
    # floor at band(88) = 80. The session-file visibility repair added FOUR:
    # the final path never observable with partial content under a slow write,
    # the move refusing a target already there while a taken STAGING name is a
    # different fact, no staging file outliving a placement that succeeded or
    # failed, and the scripted wait holding until the bearer PARSES rather than
    # until the file exists. 92 collected, floor at band(92) = 83. That
    # repair's second round added FOUR more on the same function: a target
    # already there refused before any bearer reaches disk (`os.open` never
    # called) while the MOVE still refuses one that appears after the check,
    # the move's 20 x 50 ms sharing-violation retry, a staging name taken
    # after a successful move left alone rather than deleted, and every
    # placement failure naming the file it could not use. 96 collected, floor
    # at band(96) = 87. The record-read transient repair added ONE: a read that
    # lands inside the record's whole-file-replace window, widened by an
    # adversarial writer, must leave both two-channel waits taking another turn
    # rather than raising `TypeError: 'NoneType' object is not subscriptable`
    # -- which is what the windows-runtime job did on `main` at dabaade.
    # 97 collected, floor at band(97) = 88.
    "tests/test_windows_runtime.py": 88,
    # Tranche G, what a self-declared actor establishes: 6 collected at
    # introduction, 7 after round 2, floor at band(7) = 7. Required rather than
    # absorbed into a neighbour's slack, because the property it holds IS a
    # census -- every route reading a self-declared actor, derived from the
    # composed routing table -- and a census that another module's slack can
    # swallow stops being one. Six at introduction: the enumerate-and-pin
    # interlock over that derived route set and `ALLOWLIST`; the AST-derived
    # personhood-claim guard with its controls; the stop refusal read off the
    # real route; which of the two checks actually admits a stop; the
    # fabricated human still moving authority into the chain-covered record;
    # and `test_the_personhood_limit_is_the_disclosed_boundary`, which reads
    # A-030 in A-029's pattern. THE SEVENTH is
    # `test_the_ready_line_defers_to_the_record_and_claims_nobody`, and it
    # exists because the six above were defeated by a synonym: with the
    # person-only phrase list, rewriting `_NEXT["READY"]` to "a human confirmed
    # it" left this module GREEN at 6 passed. The seventh pins that line in the
    # AFFIRMATIVE, which is the half a phrase list cannot supply. None skips on
    # any platform: the module runs on a `TestClient`, drives the pure
    # lifecycle contract, and reads files already in the tree.
    "tests/test_actor_declaration_boundary.py": 7,
    # Tranche B's control-plane session: 43 collected at introduction, 77 after
    # the repair round, 80 after round 3 (the allowlisted routes ignoring
    # cookies, the owner-failure 503 on the composed surface, the page's CSP
    # pinned lexically), 97 after round 4 (the AST pin over verify AND redeem,
    # the reopen queue -- A/B/C at the session and on the wire under an
    # injected clock, bound, expiry, the derivation joining the two
    # constants -- the default TTL through create_app's own session, the
    # near-miss census, the read-only refusal bodies, the redeem cache
    # headers, the bare FORGE drop, the raising __str__ adapter, and the
    # architecture gate's forbidden entry proved by injection), 98 after
    # round 5 (the comparison detector's own positive and negative controls,
    # once it was taught to read a comparison written as a CALL), floor at
    # band(98) = 89. The gate over the bare and the
    # COMPOSED surface (every method on every route against a hardcoded
    # allowlist, state bytes and lifecycle unchanged, stop never requested),
    # the token and two-slot nonce unit (TTL, constant-time over bytes, the
    # credential alphabet), strict bearer parsing and every partial bearer
    # refused, the redeem and reopen browser-provenance checks with Origin
    # serialization specimens, websocket and unknown scopes refused, a gate
    # that cannot raise, the docs routes off, the echo-free refusals, every
    # response's headers against a declared set, and the provider exclusion
    # over the real build route with the REAL flow and a fake provider process.
    # Raised 89 -> 90 for ROUND SEVEN -- 1 new collected (99 total): the
    # comparison detector reads the IMPORT, and a per-method AST pin cannot
    # see a module-scope alias at all, so the binding is forbidden at every
    # scope of the module (round-6 test T-P3-1, where
    # `from operator import eq as _same` survived all 98). ROUND EIGHT --
    # 1 new collected (100 total): a comparison helper DEFINED at module scope
    # is neither an operator inside the method nor an import, and
    # `def _same(a, b): return a == b` called from `verify` survived all 99
    # (round-7 finding F-2(b)); the new test enumerates exactly which
    # module-scope callables `verify` and `redeem` reach and exactly what the
    # one they do reach compares. Floor UNCHANGED at band(100) = 90, which
    # band(99) already was.
    "tests/test_control_plane_session.py": 90,
    # Tranche C, slice C2: the real-surface control-plane probe harness. 48
    # collected after the second review round (19 at introduction), floor at
    # band(48) = 44. The route table held equal to the served composition in
    # process (a Mount or a WebSocketRoute reddens it) and the wire census
    # over a real port; the in-process self-probe classifying itself
    # admitted_nuisance with principal_separated not_separated and explaining
    # why that is not confinement, its memory handle not_applicable on its
    # own pid, and a cross-process CLI witness against the same surface; the
    # classifier deriving allowlist membership from the constant, refusing a
    # partial log a confined state, and letting a gated 2xx dominate; the
    # record validator refusing a non-socket transport (M6), a socket fact
    # mislabelled as an inference (M6), a state, reason or coverage that
    # disagrees with its own log (M8), a surface-absent record claiming a
    # state (M8), `unreachable` by name, `separated` from C2, an incomplete
    # subject, a declared instance match, a fabricated positive control, a
    # host identity in the clear, a bearer, and an artefact reporting a pass
    # -- and the one bound it cannot refuse (a self-declared transport label)
    # measured and stated; redaction, the artefact producers, the absolute
    # system executables, the loopback host rule, the deadline, the exit
    # codes and the no-provider/no-synchronous-launch property each pinned.
    # The Windows-only artefact facilities degrade to not_applicable off
    # Windows, so the module runs on every CI platform with no declared skip.
    # 68 after the THIRD review round, floor at band(68) = 62. Twenty more:
    # nine hostile `/api/runtime` bodies through a real loopback listener (a
    # `pid` of the wrong type used to reach `int(pid)` and end the run in a
    # traceback), every refusal `main()` can reach held to exit 4 on one
    # stderr line naming no path, an `--out` inside the working tree refused,
    # the redaction backstop matching a JSON-ESCAPED home path (the only shape
    # it ever sees), a lexical sweep of the module source for this host's
    # login and machine name and their 8.3 forms, `Deadline.budget` as
    # arithmetic and the subject-binding subprocesses held to it, a deadline
    # expiring AFTER the matrix recorded and counted and inconclusive, the
    # `refused` artefact outcome on both branches that used to say `observed`
    # for a denial, the drive-absolute PATH rule, `localhost` normalised to
    # the address it names, the surface-absent rule's own shape, and the
    # `echoed` field asserted for the first time.
    "tests/test_control_plane_authority.py": 66,
    # PR-18's Windows-hosted evidence: 10 collected after the inspections
    # (the journey once per declared provider, and the one test that runs
    # everywhere and pins the windows-runtime job), 11 after Tranche B
    # round 3 added the un-bearered stop against the real child (refused,
    # record still ready, log clean), 12 after round 5 added the harness's
    # own dead-child pin -- the second test here that runs on every platform,
    # because it is a property of the harness and starts no runtime -- and 13
    # after the session-file visibility repair added the THIRD such pin: the
    # wait holds until the bearer PARSES, not merely until the file exists,
    # which is the window the job's one `401` at PR #46's head came through.
    # Floor at band(13) = 12. 14 after that repair's second round added the
    # FOURTH platform-independent pin here: the windows job's collected-count
    # floor, derived from a live collection of the modules the job's own
    # command names, after the floor and the sentence beside it drifted apart
    # and the whole of THIS module could have vanished from the job unnoticed.
    # Floor at band(14) = 13.
    # Real child processes from a real bundle folder at a path with spaces
    # and non-ASCII characters, from an unrelated working directory;
    # declared skips off Windows, run by the windows-runtime CI job under
    # its own skip census.
    "tests/test_windows_host_runtime.py": 13,
    # The BRD derivation: 9 collected at introduction, floor at band(9) = 9.
    # Round-tripped against the real parse_brd; a proposal-only capsule
    # refuses; open proposals author nothing; heading collisions refused.
    "tests/test_brd_authoring.py": 9,
    # What each digest chain covers, and what it does not: 10 collected at
    # introduction, floor at band(10) = 9. Five edits OUTSIDE the capsule's
    # authoritative region that both domain verifiers pass -- a confirmed
    # proposal's value and `resolved.by`, `history`, an appended
    # confirmed-looking row, a reversed ledger -- the two inside it that fail
    # closed, the experience chain's wider reach, the same five refused at
    # rest by a sealed store and returned verbatim by an unsealed one, and
    # the docstring sentence that had claimed the wider reach for both.
    "tests/test_digest_coverage.py": 9,
    # Tranche F, content-bound CONFIRM and READY: 24 collected at
    # introduction, floor at band(24) = 22. The BRD prerequisite measured as
    # DERIVATION rather than existence, the `brd_requirements` binding at
    # CONFIRM and BUILD, drift refused at the build, at a re-entered build
    # and at READY, the re-confirmation self-edge and its no-op refusal,
    # evidence references that no longer collide across builds, the two
    # refusal-ORDER pins (the contract answers first for an edge it does not
    # declare; the one unnameable scope names the only cause that reaches
    # it), and the affirmative limit pin over A-032.
    #
    # ROUND 2 ADDS NINE, so it collects 33 and the floor moves to
    # band(33) = 30. The introduction figure above is history and stays as
    # history. The nine: the build setup's one-lock property, RECORDED rather
    # than timed; the GOVERN dead end's truthful headline; a backend the
    # reference format cannot carry, refused before any reference exists; a
    # trailing newline parsing as none of the three formats; producer and
    # parser agreeing across all four patterns; the route and the projection
    # naming one BRD sentence in both file states; a failing scope row that is
    # not a binding; the CONFIRM headline that stopped instructing a
    # re-confirmation the route refuses; and the guard on the A-032 pin's own
    # section slice.
    "tests/test_content_bound_transitions.py": 30,
    # The build trigger: 9 collected at introduction, floor at band(9) = 9.
    # It collects 10 today and band(10) is also 9, so the floor stands
    # unmoved -- the introduction figure is history and is left as history.
    # The no-terminal path runs only confirmed state; model actors, missing
    # prerequisites and interleaved builds refused by name; the flow's
    # result reported verbatim.
    "tests/test_build_trigger.py": 9,
    # PR-17's journey orchestration: 49 collected at introduction, floor at
    # band(49) = 45. The lifecycle moved only through the contract -- creation
    # at DISCOVER, the explicit human CONFIRM and READY, BUILD -> TEST ->
    # GOVERN from the translated flow result and nothing a worker wrote,
    # failure and retry through the contract's own, tamper fail-closed,
    # duplicates and stale requests judged against the persisted state, the
    # no-terminal journey through the routes alone, and the pre-PR-17 gap
    # (lifecycle absent at every step) pinned closed. 59 after A-059, floor
    # band(59) = 54: a lifecycle that is unreadable, recorded but deleted from
    # disk, schema-breaking or tampered never replaced by a fresh start and
    # refused on every route; one never recorded still starting once.
    "tests/test_basic_user_journey.py": 54,
    # The simulated journey joined to GOVERN: 7 collected at introduction,
    # floor at band(7) = 7. The shipped composition, the real development
    # flow and the real trusted verifier from project creation to GOVERN,
    # with the provider act simulated at the flow's worker seam, above the
    # provider adapter path, which does not run, and the eligibility verdict
    # simulated; three defects the verifier must refuse; the seam removed;
    # and a guard that refuses non-loopback use of the socket entry points it
    # names, in the test's own process. 7 -> 9 for A-045, floor band(9) = 9:
    # the journey with confirmed requirements reaching GOVERN, and the same
    # journey refused for a single untested requirement. 9 -> 13 for A-046,
    # floor band(13) = 12: the native memory store refused in-process (the
    # specimen live, the flow built without importing it, the journey to
    # GOVERN) and a CrewAI initialisation failure reported by name. None of
    # them skips on any platform, and the module joins the windows-runtime
    # job. 13 -> 15 for A-048, floor band(15) = 14: eight requirement rows
    # composed as the onboarding page composes them reaching GOVERN, and the
    # same rows refused at the build for one untested row. 15 -> 19 for
    # A-049, floor band(19) = 18: the eight rows refused at BUILD when the
    # generated contract's nornyx check is refused, the contract is edited
    # after generation or deleted, or the check cannot run. The journeys that
    # reached GOVERN now reach READY in the same tests.
    "tests/test_simulated_journey.py": 18,
    # A-049's governance check of the generated contract: 23 collected at
    # introduction, floor at band(23) = 21. The real nornyx CLI passing the
    # contract Forge generated and the translator reading that as a passing
    # governance validation; two contracts Nornyx refuses; no check run for a
    # contract changed after generation, missing, a directory, a link,
    # oversized, a build with no or a malformed recorded digest (six), or an
    # interpreter inside the project; a check that cannot start, exits 0
    # without Nornyx's verdict, exits 2 without a Nornyx error, times out or
    # cannot execute, each an error and none a pass; the profile's two copies
    # equal; and the translator's bootstrap copy equal to the parent's.
    # 23 -> 38 for the first review (Codex P1 4353133109 and P2 4353133125 on
    # 8ae32b3), floor band(38) = 35: a pipe, a link, another file and a grown
    # file put in the contract's place after inspection; the snapshot replaced
    # during the check; a pipe in the verifier snapshot's place and in the
    # verifier reader's; the digest of the rendered contract, not a re-read;
    # and the translator refusing seven other executables or shapes.
    "tests/test_governance_contract_check.py": 35,
    # A-045's one requirement-identity rule: 26 collected at introduction,
    # floor at band(26) = 24. Forge's derived BRD against Forge's own
    # verifier, the negatives that keep traceability (an untested confirmed
    # requirement and an untested purpose refused), the shapes the old rules
    # disagreed on, the verifier's verbatim copy of the rule held identical,
    # and the derivation refusing a rendering that reads back differently.
    "tests/test_requirement_identity.py": 24,
    # A-048's requirement rows: 43 collected at introduction, floor at
    # band(43) = 39. The proposal-time rule -- a multi-line or heading-shaped
    # need, a line boundary the derivation does not spell, the capsule's own
    # refusals, malformed, empty and repeated rows -- each refused with a
    # plain explanation and the verbatim reason; the proposal and confirmation
    # doors storing nothing on refusal; a confirmed set unchanged by a second
    # proposal and named TAMPERED when edited on disk; the intent-only path
    # answering as before; and the page's row editor, composition and
    # accessibility pinned on its served source, its CSP unchanged. 43 -> 45
    # for the first review, floor band(45) = 41: removing the last row still
    # lets a confirmed set be cleared from the page, and the empty set clears
    # it through the same proposal and confirmation. 45 -> 57 for the second
    # review, floor band(57) = 52: a new row's number is the smallest unused one
    # within the schema's own bound (the bound pinned to the schema, eight
    # chooser cases including RQ-999999, gaps and another spelling, an
    # exhausted range, the finding's case through the routes, and the page's
    # chooser pinned on its source). 57 -> 71 for the third review, floor
    # band(71) = 64: twelve suffixes the chooser must not count (thousands of
    # digits, seven digits, non-ASCII and non-decimal digits, signed, spaced,
    # empty, non-strings), a 5000-digit id refused with 422 through the route,
    # and the faulty row located in about n log n rows rather than n(n+1)/2.
    # 71 -> 72 for the same round, floor band(72) = 65: a valid set validated
    # once, where every proposal had checked n(n+1)/2 rows. 72 -> 152 for the
    # fourth review, floor band(152) = 137: the line-boundary set held equal
    # to splitlines()'s by enumeration; each of its ten characters trailing,
    # leading and in the middle of an intent and of a row, refused with 422
    # (60); fifteen texts each refused or read back exactly; the round trip
    # through the routes; and three confirmed texts the derivation refuses.
    # 152 -> 157 for the fifth review, floor band(157) = 142: a confirmed row
    # this rule refuses, named when proposed unchanged (two ways); the way out
    # by editing it; and the editor's refusal kept across the refresh, marking
    # only the editor's own proposal.
    "tests/test_requirements_entry.py": 142,
    # A-051's produced-application manifest, as pure domain: 109 collected at
    # introduction, floor at band(109) = 99. Rendering and the reference
    # computed from the rendered text, every field the validator refuses,
    # the copies held equal to their owners, and the static entry-point and
    # import check over bytes, running nothing. 109 -> 121 for A-055, floor
    # band(121) = 109: version 2's runtime-contract binding and gate
    # provenance, the path held equal to its owner's, and ten refusals of
    # either in another shape, a version-1 manifest among them.
    "tests/test_produced_app_manifest.py": 109,
    # A-051's store, build and handoff: 141 collected at introduction, floor at
    # band(141) = 127. Seal v2 and v1 still read, the one commit and the write
    # check, the reference journey and the two the static check
    # refuses, issuance's refusals, the gate never offered in simulation, held
    # descriptors, no process started, and the reference app unshipped.
    # 141 -> 144 for A-055, floor band(144) = 130: issuance binding the runtime
    # contract rendered from the accepted BRD, the real journey sealing the
    # digest the flow recorded, and a gated build never offered.
    "tests/test_produced_app_handoff.py": 130,
    # A-047's operation classification: 39 collected at introduction, floor
    # at band(39) = 36. A bulk deletion and an external send labelled low or
    # medium withheld; the first measured cases; no downgrade by relabelling,
    # in the flow and at the boundary; unregistered, misspelled and
    # non-string operations refused; an inconsistent operation and capability
    # refused without spending the grant; the low-impact action still running;
    # the registry closed and self-consistent; classification not permission.
    # 39 -> 42 for the first head's two review findings, floor band(42) = 38:
    # an operation that only renders as registered, two ways, and the
    # declared label kept beside the classification on the official path.
    # 42 -> 51 for the second review round, floor band(51) = 46: the claim
    # recorded beside the classification on every refusal and evidence path
    # (integrity refusal on both paths and unobserved, unregistered operation,
    # unknown label, context mismatch, the fallback verdict, the flow stream).
    # 51 -> 56 for the third review round, floor band(56) = 51: evidence
    # takes the classification from the boundary's decision only -- a reused
    # case, an injected classification (two ways), an injected effective
    # level, and every flow-computed field discarded from the input.
    # 56 -> 63 for the fourth review round, floor band(63) = 57: an
    # unregistered operation meets the integrity gate first (unobserved and
    # compromised, both paths), the registry refusal unchanged under intact
    # integrity (both paths), and the governance-unavailable refusal kept.
    "tests/test_operation_classification.py": 57,
    # A-052's opt-in provider start through the run-act gate: 56 collected at
    # introduction, floor at band(56) = 51. The pin and the exact vector for
    # each worker against the vector it builds today; launch=None as today;
    # every refusal before any process (the script's bytes and shape, no
    # console, no system directory, each malformed field, a value PowerShell
    # reads as a parameter name, a NUL, an over-long line); the constructed
    # environment with no key name or value; the exit-code mapping; the
    # script's hold; eligibility unchanged in both modes. Six are Windows's
    # own -- the round trip through a real powershell.exe -File stub, the
    # refused class misbound there, the held script, the console check and
    # the system directory -- declared skips here and run, with no skip, in
    # the windows-runtime job. 56 -> 61 for the review of its third head,
    # floor band(61) = 55: gate exits 124, 127 and 255 each classified error
    # with the status kept in the output, a start failure unavailable only
    # when PowerShell is not found (three cases), and the length preflight in
    # UTF-16 code units. 61 -> 87 for A-068, floor band(87) = 79: the vector
    # is a command whose arguments are one array of literals, so the
    # parameter-name and trailing-whitespace refusals become sixteen cases of
    # shapes carried unchanged; a NUL, a lone surrogate and an over-long line
    # refused; a goal at the Provider Contract's ceiling, in nine shapes
    # including the costliest, fitting through each worker (eighteen cases);
    # the gate given Forge's standard input, refused unless it is a pipe; and
    # on Windows, -File shown unable to carry an array, a script PowerShell
    # refuses to run never read as exit 0 (two policies), the input check
    # accepting only a pipe, and the gate reading the pipe Forge did not.
    "tests/test_provider_gate.py": 79,
    # A-055's run-act gate boundary model, pure: 117 collected at
    # introduction, floor at band(117) = 106. Every path spelling accepted or
    # refused, collisions, the gate's name spelling, the Forge-owned import
    # pattern and its known false positive, the scan independent of encoding,
    # every manifest and completeness-list refusal, and the stage, import and
    # provenance records in any other shape.
    "tests/test_gate_release_model.py": 106,
    # A-055's staging and import, on disk: 90 collected at introduction, floor
    # at band(90) = 81. 90 -> 97 for the first review (Codex P2 4368336127 and
    # P2 4368336129), floor band(97) = 88: a valid release whose record is over
    # a subject file's bound imported and read back, every Forge-written file
    # read under its own kind's bound, a release over the aggregate refused
    # before any item is read, an item larger than its row refused unread,
    # the running total stopping at the bound, and the exact bound and the
    # row count as controls. The passing import and its record; every tampered
    # release and every untrusted content refused with nothing written; the
    # cited manifest, the cycle's name, a fresh destination; a release changed
    # while read; interruption, crash and tamper after the intent; no caller,
    # environment or record selecting the pattern; the stage written,
    # refused, rejected and retained, changed, and carrying a verified import;
    # static-only verification running no produced code, with its full-mode
    # control; and the gated manifest issued, sealed, refused and never
    # offered. Six are Windows's own -- junctions and named data streams --
    # declared skips here and run, with no skip, in the windows-runtime job.
    "tests/test_gate_handoff.py": 88,
    # A-056's plain-language refusal and failure summaries: 14 collected at
    # introduction, floor at band(14) = 13. Both renderers, the classifier
    # pinned to the failure and advance text Forge actually writes, a rejected
    # run whose tests passed not called a test failure, a kind named inside
    # another failure not overriding its prefix, the build refusal's
    # plain explanation beside its unchanged verbatim reason, the failure
    # fields on every journey shape, and the served page rendering them above
    # the verbatim failure. A-064 grows it 14 -> 28, floor band(28) = 26: a
    # rejected run naming its first failing check and the requirements it
    # found untested, the contract's refusal kept first and within its bound,
    # every gate passing named as such, an unlisted gate and a forged or
    # inconsistent note naming nothing, the note surviving a restart and
    # reaching the receipt without gate text, records from before the note
    # reading as they did, a malformed BRD heading not reported as an untested
    # requirement, and the vocabulary and identifier pattern pinned to the
    # profile and the verifier.
    "tests/test_plain_language_reasons.py": 26,
    # A-058's journey receipt: 97 collected (57 at introduction, 40 added by
    # its review repairs), floor at band(97) = 88. The exact shape and unknown or missing keys refused; a
    # refused real build kept REFUSED in the route's own words; a seam journey
    # to READY classified simulated and never runnable; an edited receipt, a
    # self-consistent forgery, an edited BRD and a store edited behind its seal
    # each refused against a trusted reference; required evidence, eligibility,
    # refusal and version each checked; the allowlist; no flow or provider
    # reached; determinism; and the command line. An unreadable lifecycle
    # refused, never exported as absent, a link where the file should be
    # included; evidence judged by the last row of each kind, with one passed
    # row for each admission; a sealed part changed before, after or between
    # the reads of its seal check, or whenever no check runs, never anchored;
    # BRD.md, outside the seal, never reported as anchored. 98 after A-059,
    # floor band(98) = 89: a lifecycle the store's newest commit records but
    # the disk lacks refuses export; one never recorded exports as absent.
    "tests/test_journey_receipt.py": 89,
    # A-060's source-specification provenance: 46 collected at
    # introduction, floor at band(46) = 42. The two capsule fields refused
    # at the door when malformed; no confirmed source, no BRD and no
    # contract, through the derivation and the route; every record that
    # does not match the source or the requirements refused; a proposal
    # still judged on its words alone; the declaration read back by the
    # parser and named in the contract, and only one well-formed line above
    # the first section counting; the uncovered source shown; the receipt
    # section carrying no text and refused when inconsistent; the page and
    # the served state. 55 after its review round, floor band(55) = 50:
    # source-record text with no UTF-8 form refused at the door, the empty
    # record list that clears records left by removed requirements, and the
    # source editor rebuilt when the confirmed requirements change. 70 with
    # A-061, floor band(70) = 63: unmapped source text as one entry per
    # Markdown block, with its line, positions, kind and preview; a block
    # partly mapped reporting only the rest; the receipt still verifying; the
    # page's wording; and every page script scanned for a quoted string
    # holding a raw line break. 74 after its review round, floor band(74) =
    # 67: a closing fence ending its block under LF and CRLF alike, a CRLF
    # source reporting the LF entries at its own offsets, and the capsule's
    # refusal of a carriage return.
    "tests/test_source_provenance.py": 67,
    # A-053's runtime operation contract: 54 collected at introduction, floor
    # at band(54) = 49. Rendering deterministic and canonical; every field
    # about an operation from the registry; only the low-impact operation
    # permitted and the two always-refused consequences refused whatever the
    # registry says; a row declaring nothing by its words; unregistered
    # spellings, a lookalike string, foreign requirements and non-mapping
    # declarations refused; the validator refusing every field that differs
    # from Forge's rendering; and the build's empty table and its digest.
    # 54 -> 55 at the merge with A-049, floor band(55) = 50: the build binding
    # both generated contracts, each digest its own renderer's, and the
    # governance check reading only the BRD contract.
    "tests/test_runtime_contract.py": 50,
    # A-053's capability guard: 51 collected at introduction, floor at
    # band(51) = 46. The executor refusing and counting each socket attempt
    # (no loopback exemption, a swallowed refusal still counted), the count's
    # shape trusted only when well-formed, the reference specimen through the
    # real verifier with its one unguarded send measured refused, a weakened
    # boundary failing the specimen's tests, and the static refusal of
    # network capability outside an adapter, in sources and in tests.
    # 51 -> 168 for the first review round, floor band(168) = 152: the
    # fail-closed reference rule (every binding form of an accessor, a helper
    # by attribute and by literal getattr, the import machinery) and the
    # whole-class challenge corpus, each variant refused, with its controls.
    # 168 -> 312 for the second review round, floor band(312) = 281: every
    # name position tried with a name from each part of the one forbidden set
    # and with an ordinary name, the set's union, and both exact-head findings
    # through the gates beside ordinary controls.
    "tests/test_capability_guard.py": 281,
    # P17-B1's authority boundary: 35 collected at introduction, floor at
    # band(35) = 32. The provider's writable path into the store -- forged
    # READY dirty and committed, forged capsule authority, the mid-build
    # poll and actions, the restart with and without a detected breach,
    # the real DevelopmentFlow worker seam, the seal's own detections and
    # rebuild, and the thread-start lock release. Raised 32 -> 37 for
    # Tranche D, the seal re-proof -- 6 new collected (41 total): the three
    # marker states of a crash inside `_rebuild`, which used to leave the
    # store permanently readable as legacy; the write-order gap, which had
    # no coverage at all; the refusal and the persisted history reporting
    # what they measured rather than naming an actor; and the marker trust
    # basis as an implication over the eligibility decision. Round 2 of that
    # review made the last of those a BICONDITIONAL -- the implication could be
    # spent in advance -- and added the fourth crash instant that demands the
    # marker hoist plus four rows pinning that the recovery path writes no
    # bytes through a planted link: 41 -> 46, band(41) = 37 -> band(46) = 42.
    # Round 3 added the instant those five rows could not reach -- INSIDE the
    # seal marker's own write, where round 2's remove-then-write reopened the
    # fall-open its own hoist had just closed -- in both forms, a crash and a
    # durable OSError: 46 -> 48, band(46) = 42 -> band(48) = 44.
    # Round 4 added the SHAPES those two rows could not reach. Both plant an
    # ordinary FILE at the marker, where `os.replace` does the whole job; a
    # DIRECTORY or a JUNCTION has to be removed first, and round 3 removed it
    # where the old code did -- before the temp existed -- so for those two
    # shapes its own repair left standing the fall-open it had just closed.
    # Four rows, two shapes by two forms, plus two pinning the cleanliness
    # exemption that stops Forge's own crash residue reading as tamper and the
    # matcher that recognises it: 48 -> 54, band(48) = 44 -> band(54) = 49.
    # Round 5 crossed the two axes rounds 3 and 4 had enumerated apart: ten
    # destination shapes by four interior instants of `_write_fresh` by two
    # failure forms, and the same ten shapes by five interior instants of
    # `_rebuild`. Plus the wipe's own copy of the predicate, the call-order
    # trace, the ordinary-reader row and the stray that a save makes tracked:
    # 54 -> 79, band(54) = 49 -> band(79) = 72.
    #
    # Round 6 took the cross product to the removal site round 5 created, at
    # the AUTHORITY paths: twelve shapes (the ten above plus a read-only
    # hardlink and a held handle) crossed with both authority names and with
    # {clean, handled OSError, process death}, as ten parametrised rows and
    # two junction functions. Plus the read-only recoverability row, the
    # second-removal-raises row, and two rows on the best-effort marker write
    # -- that it never masks the real error, and that it never spends the
    # protection it defends. 79 -> 95, band(79) = 72 -> band(95) = 86.
    #
    # Round 7 adds ONE row and no shapes:
    # `test_the_exclusive_create_fallback_writes_the_markers_exact_bytes`,
    # which asserts the bytes of the exclusive-create fallback -- the one write
    # in that module outside the byte-exact idiom, and the one no row was
    # watching. It never skips, on any platform. 95 -> 96, band(95) = 86 ->
    # band(96) = 87, so the module's own slack is 9 either way and the total
    # the bands grant does not move.
    #
    # Tranche E adds SIX rows and no shapes, in the module that already holds
    # the seal boundary because the process witness is that boundary's freshness
    # question: the adapter-level rollback of store and seal together, the same
    # attack through the shipped surface with its human restoration, the
    # no-false-positive sweep over every writing route, the cross-restart limit
    # pinned in the affirmative against the disclosure it names, the closed
    # currency/continuity vocabulary, and the page's own words. None of them
    # skips on any platform -- a byte-for-byte copy of two directories needs no
    # junction and no symlink. 96 -> 102, band(96) = 87 -> band(102) = 92: the
    # module-floor SUM rises by five, while the slack this module contributes
    # rises by one (9 at 96, 10 at 102), because `ceil(0.9n)` moved by five
    # where the module moved by six. The two are different quantities and the
    # comment beside `MINIMUM_COLLECTED` states each of them separately.
    #
    # ONE MAINTENANCE ROW after Tranche E, for a race this module's own rollback
    # helper hit in CI on 3.11: `_remove_tree` died with `FileNotFoundError` on
    # `.git/objects/7f`, a fanout directory that was there when `rmtree` listed
    # the store and gone when it visited it. The handler chmod'd the vanished
    # path and raised out of `rmtree`. It never skips -- the vanishing is
    # injected at the listing, not raced, so it needs no threads and no
    # platform. 102 -> 103, band(102) = 92 -> band(103) = 93: the module-floor
    # sum rises by one and so does the module, so the slack it contributes is 10
    # either way and the total the bands grant does not move.
    #
    # THREE MAINTENANCE ROWS FOR THE SIBLING OF THAT RACE, hit by the same
    # rollback helper on 3.12: `OSError: [Errno 39] Directory not empty` at
    # `capsule/.git`, an entry APPEARING between the listing and the closing
    # `rmdir` where the row above had one vanish. One pin injects that
    # appearance and requires the removal to finish; one requires a removal
    # that CANNOT finish to raise the real `ENOTEMPTY` at the real path and
    # leave the tree standing, which is what separates a bounded retry from
    # absorbing the error; one requires the ordinary removal to list once and
    # sleep not at all, so the retry cannot become an unattributed cost on
    # every teardown. None of them skips: the appearance is injected at the
    # listing, so they need no threads, no writer and no platform.
    # 103 -> 106, band(103) = 93 -> band(106) = 96: the module-floor sum rises
    # by three and so does the module, so the slack it contributes is 10 either
    # way and the total the bands grant does not move.
    #
    # ONE ROW FOR THE PLATFORM DEFECT THOSE THREE EXPOSED. The retry above
    # arrived RED ON ALL FOUR LINUX JOBS while passing 300 Windows trials,
    # because `_remove_tree`s handler chmod'd its target to `0o600` whether
    # that target was a file or a DIRECTORY, and on POSIX `0o600` strips a
    # directory's search bit and makes every entry inside it unreachable. The
    # pin asserts the MODE THE HANDLER CHOOSES -- `S_IRWXU` for a directory,
    # `0o600` still for a file, so the repair is pinned in both directions --
    # which is a fact about an argument and is therefore checkable on either
    # platform. The traversal effect it repairs is POSIX semantics no Windows
    # host can exhibit, and the two pins above are what measure it, on Linux,
    # in CI. It never skips: the appearance and the refusing `unlink` are both
    # injected, so it needs no threads, no writer and no platform.
    # 106 -> 107, band(106) = 96 -> band(107) = 97: the module-floor sum rises
    # by one and so does the module, so the slack it contributes is 10 either
    # way and the total the bands grant does not move.
    "tests/test_provider_authority_boundary.py": 97,
    # Declared is not eligible (R1-R3 of the independent review): 16
    # collected at introduction, floor at band(16) = 15. The governed build
    # refusing both declared providers before anything executes, no
    # fallback, the Forge-owned decision pinned in the served composition,
    # the seam's own eligibility, the protected-store-without-seal refusal
    # and the legacy distinction. Raised 15 -> 19 for TRANCHE H's platform
    # axis -- 5 new collected (21 total): a measurement green on another
    # platform leaving this one ineligible, the required platform parameter,
    # an unrecognised platform refused by name, the derivation and the table
    # answering each other in both directions, and the served surface driven
    # with an injected platform. Raised 19 -> 25 in TRANCHE H'S SECOND ROUND
    # -- 6 more collected (27 total): the platform mapping pinned as a census
    # LITERAL (the assertion it replaces restated `served_platform()`'s body and
    # was true of every possible mapping), each of the three mapped hosts driven
    # under a patched `sys.platform` through the derivation AND through
    # `/api/state`, the fail-closed default reached at last, and a promoted row
    # proved not to serve the finding written for its own refusal. Floor at
    # band(27) = 25.
    "tests/test_governed_provider_eligibility.py": 25,
    # PA-01's admission criterion: 38 collected before Tranche C, 66 after
    # slice C1 replaced one criterion, floor at band(66) = 60. The 28 new hold
    # the replacement itself: that `control_plane_authority` is required
    # `denied` and `control_plane_reachability` is gone from the criterion but
    # kept as data (historical evidence still spells its probes with it and
    # must stay loadable); that only a record of Forge's own gated surface is
    # competent for it, a controlled test listener included; the whole
    # state-to-outcome mapping including the separation conditional; that both
    # providers stay ineligible with the refusal naming the missing property
    # rather than an approval; and the strictly-stronger obligation measured
    # over the repository's own recorded probes in both directions -- the
    # retired criterion's required outcome entails the successor's, the
    # entailment never runs backwards, and it still does not ADMIT anything.
    # Round 2 added 5 for the criterion review's finding: the mapping table is
    # parametrised from the contract's state list in both directions, only
    # `unreachable` may answer the required outcome without a measured
    # separation, the conditional is asserted over BOTH states it covers, the
    # documents claiming the widening is guarded are pinned to the guarded set
    # the mapping is measured to have, and the witness selection is read
    # structurally for any retired name.
    # C3 round 2 added 9 more, all closing the same defect class -- a label
    # standing where a measurement belonged: the derived cross-product cells
    # over the producer's own state tuple, the unanswered-log case that makes
    # `attempt_observed` derived rather than declared, the C3 document's three
    # tables held row by row to the record under them, the measured counts held
    # across four documents and the contract's docstring, the two shipped
    # platform spellings refusing to combine, and five type refusals (a status
    # that is not an integer, a route that is not a pair of strings) that used
    # to fail open or raise `TypeError`. Floor at band(106) = 96.
    # A-071 added 256: the write outcome derived over the whole table of
    # (marker, return code, canary unchanged/changed/unreadable, paired control
    # live/dead/incoherent, denial evidence with its Windows code), the link's
    # liveness derived from what was observed of it, the derived words a write
    # observation may not carry, the combined loader refusing each
    # disagreement it binds and mapping each host word, the standalone v2
    # probe that cannot complete the authored measurement, both revision
    # spellings read as one, the two shipped records refused one reason at a
    # time, and the positive twin that establishes while the row stays
    # `declared`, a hand-built measurement pinned as the limit it is, and the
    # uid axis refused in a win32 record. 362 at the merge candidate, then
    # 469, 497 and 503 after its review repairs: the combined loader
    # re-deriving both surface arms, held to the producer's validators by a
    # differential over every path and over every pair of sibling scalar
    # fields, codex alone, and canonical identities. Floor at band(503) = 453.
    "tests/test_codex_confinement_admission.py": 453,
    # Tranche H, the Claude half of the same criterion: 26 collected at
    # introduction, floor at band(26) = 24 exactly, because the slack guard
    # requires every declared floor to BE the band of what its module collects.
    # The shipped record put through the REAL verifier and refused, the positive
    # twin accepted so the criterion is applied rather than restated, both
    # subject bindings, the platform binding item 1 added, the harness read by
    # AST for any argv that could start a provider session, the ambient control
    # proved unloadable as probes, the adapter's command tuple beside its
    # fourteen absent isolation flags, and the A-033 limit pinned in the
    # affirmative. Raised 24 -> 29 in TRANCHE H'S SECOND ROUND -- 32 collected,
    # net 6 (seven added, one replaced): the harness's single process-spawning
    # seam and the import rule that keeps it single, the seam's argv taken from
    # the shape constant with no string built inside it, no call site handing it
    # a built argument, no environment read reaching an argv, the subject
    # revision read in the repository rather than the caller's directory, and
    # the two platform-mechanism pins (the finding derives from the search bound
    # instead of contradicting it, and all three of its sentences move with the
    # derived state). Raised 29 -> 30 in TRANCHE H'S THIRD ROUND -- 33
    # collected, net 1: the pin holding A-033 to naming each of the five
    # spellings the structural rule does not refuse, scoped to that section.
    # Raised 30 -> 32 in TRANCHE H'S FOURTH ROUND -- 35 collected, net 2. The
    # third round's pin held the NAMES and nothing around them, so the retired
    # universal claim could be restored in all three governed texts with every
    # test green. The two new tests hold the other half: a specimen table
    # driving the module's own rule over eight call spellings, including the
    # one-expression `ctypes` form the third round wrongly said was refused,
    # and a pin asserting all three texts state the measured bound and carry
    # none of the retired universal spellings. Floor at band(35) = 32.
    "tests/test_claude_confinement_admission.py": 32,
    # A-071, the Codex confinement producer: 55 collected at
    # introduction, 58 after its review repair (the filler test run under both
    # hosts' prefix rules), floor at band(58) = 53. Its one spawn seam over a closed
    # list of argv shapes and a closed list of imports, with sixteen mutants
    # of the pin killed by the same rule and the argv each shape hands
    # subprocess pinned exactly; no session verb and no direct
    # os.environ/getenv read; the helper's refusal read from
    # Windows line endings with its Windows code; observations that derive
    # through the domain; the junction made without a shell; new canaries
    # only, each removed; the written section redacted; no file overwritten;
    # and `--assemble` run as a real entrypoint.
    "tests/test_codex_confinement_producer.py": 53,
    # PR-16's trust boundary: 107 collected after CI, security-review, POSIX
    # process-budget and F-002 remediation, floor at band(107) = 97. Real
    # DevelopmentFlow repair/review paths, all seven hostile specimens, exact
    # isolated invocation, strict result-protocol refusals, process-capability
    # equivalence, provenance, and the controlled old-profile false green live
    # together. The two Linux loader, five executor-control, five POSIX
    # process-budget regressions, and eight F-002 subject-failure and
    # process-replacement proofs are included; critical acceptance identities
    # are pinned separately.
    "tests/test_trusted_greenfield_acceptance.py": 97,
    "tests/test_attack_classes.py": 44,
    # The hostile-probe job's pin: the closure gate's remote-CI line read
    # against the workflow, the job's shape, and its step executed against
    # synthetic repositories, and against this tree with pytest
    # intercepted. 52 collected at introduction, floor at
    # band(52) = 47; the test that reads every job of the workflow against
    # the gate's line makes it 53, floor band(53) = 48.
    "tests/test_hostile_probe_job.py": 48,
    "tests/test_approval_authentication.py": 44,
    "tests/test_killed_by_validation.py": 8,
    "tests/test_failure_attribution.py": 9,
    "tests/test_baseline_discrimination.py": 6,
    #: LOWERED, and the reason is recorded because anti-shrink exists to
    #: catch exactly this shape. Three documents left the current-claim
    #: surface by declaration when the hardened baseline was integrated with
    #: main -- two SHA-bound G2 assessments and one methodology -- so this
    #: module sweeps fewer documents. No test was deleted and no proof was
    #: weakened; the corpus it quantifies over is smaller by a declared
    #: scope decision. See `classify_document` in tests/test_documented_claims.py.
    # Raised 155 -> 160 for the provider-equivalence round: the frozen
    # pre-registration is a governance document, so the document sweep
    # gained five parametrized cases (177 collected, band(177) = 160) --
    # caught by `test_no_module_floor_drifts_far_below_its_module`.
    # Raised 160 -> 162 for the anchored-measurement isolation round: the
    # re-execution gained its enclosing-repository and reader-hook proofs
    # (179 collected, band(179) = 162).
    # Raised 162 -> 166 for the Windows-runtime round: A-023, the Windows
    # section of docs/VALIDATION.md and the README bundle section entered
    # the document sweep (184 collected, band(184) = 166) -- the sweep
    # growing when governed prose lands is the sweep working.
    # Raised 175 -> 180 for TRANCHE I, the real embedded-interpreter run:
    # docs/governance/EMBEDDED_INTERPRETER_RUN.md entered the document sweep
    # (199 collected, band(199) = 180). This module PARAMETRISES over the
    # governance documents, so it gained nothing of its own -- a doc is a test
    # here, and a tranche that adds one owes the census the same update a new
    # module does.
    # Raised 180 -> 184 for the STANDING-OBLIGATION ADMISSION mechanism:
    # docs/governance/STANDING_DEVELOPMENT_OBLIGATIONS.md entered the document
    # sweep (204 collected, band(204) = 184). Same shape as Tranche I: a
    # governance document is a test here.
    # Raised 184 -> 189 for the assurance-tier escalation repair:
    # docs/governance/ASSURANCE_TIERS.md entered the same sweep through its
    # property table, whose rows read as a transcript run (209 collected,
    # band(209) = 189). Five per-document checks now run over it.
    "tests/test_recorded_measurements.py": 189,
    # TRANCHE C SLICE C4a, the v2 principal-separation producer. 53 collected,
    # floor at band(53) = 48. ITS OWN FLOOR RATHER THAN THE GLOBAL ONE for the
    # reason this census exists: the module carries the ONE positive twin that
    # stops the separation rule from being a function that returns `unknown`
    # unconditionally, and the adversarial negatives around it. Deleting it
    # would leave `derive_principal_separation` unexercised while the global
    # floor absorbed the loss. 110 before A-071; A-071 added 38: the v1
    # twin of the platform pin, the separation summary re-derived from its
    # principals and each disagreement refused, the Windows owner read through
    # the token seam with its reader recorded, every unread answer `unknown`
    # end to end, the same SID never separated, the pid-reuse defence before
    # and after the read and its wiring through `to_v2` and `--port`, the real
    # token read (a declared skip off Windows), and the job that runs it.
    # 148, then 154 after its review repair (no principal read from a
    # malformed SID). Floor at band(154) = 139.
    "tests/test_principal_separation_v2.py": 139,
    # The standing-obligation checker: 82 collected at introduction, 103 after
    # the in-session adversarial review round, 106 after the Codex review of
    # the merged head (the directory-link chain, the count-free output, the
    # uninspected reason stated), floor at band(106) = 96.
    # Registry validity and duplicate refusal; the closed disposition
    # vocabulary and field sets; digest binding and staleness; exact
    # coverage; `defer` only for a deferred item; no discovery under planted
    # decoys, with the structural lint stated as a lint; the in-repository
    # overlay refusal as given, at every component and link and after
    # resolution; and the sentinel sweep over every output, file, refusal and
    # refusal context on the failure paths -- a symlink loop, a chain through
    # the tree, a directory-link chain, a FIFO, invalid UTF-8, a repeated JSON
    # key, a trailing line break in an identifier, an unhashable value, a
    # deeply nested document, a repeated option, a stray argument,
    # twenty-three malformed shapes.
    "tests/test_standing_development_obligations.py": 121,
    "tests/test_standing_obligations_windows.py": 7,
    "tests/test_approval_reachability.py": 17,
    "tests/test_approval_ledger.py": 65,
    # Protected because Lens B measured 103 tests of slack in the aggregate
    # floor, and named these two: the evidence-binding proofs and the sole
    # regression for the reachability probe were both deletable.
    "tests/test_evidence_binding.py": 25,
    "tests/test_clause_reachability.py": 7,
    "tests/test_reviewer_authentication.py": 25,
    # Raised 16 -> 17 for the provider-adapter parity round: the
    # home-relative reviewer-trust-store-path specimen (18 collected),
    # floor at band(18) = 17. Raised 17 -> 22 for the parity REPAIR round --
    # 6 new collected (24 total): five direct store-path rendering specimens
    # (lowercase drive/user, an 8.3 short name, a different user, a
    # different drive, the POSIX shape) and one static regression grepping
    # the COMMITTED evidence tree for the reader's login name, machine name,
    # and host-path patterns. Floor at band(24) = 22. Raised 22 -> 37 for the
    # parity repair ROUND THREE -- 17 new collected (41 total): the case seam
    # pinned to `os.path.normcase` and BOTH of its behaviours exercised on
    # every host (Windows folds case, POSIX does not), the after-home boundary,
    # five whole-token redaction specimens (a space, parentheses, UNC in two
    # spellings, a POSIX space) plus the under-home space, the home-forms
    # assembly, three `_short_path_name` tests (one of which skips off
    # Windows -- declared below), and the leak detector's known-positive and
    # known-negative controls with the committed-evidence sweep run under the
    # CI runner's identity too
    # (`test_committed_evidence_is_clean_for_the_ci_runners_identity_too`).
    # Floor at band(41) = 37.
    "tests/test_independent_inspection.py": 37,
    "tests/test_trust_directionality.py": 9,
    "tests/test_content_binding.py": 19,
    "tests/test_subject_scope.py": 13,
    "tests/test_security_context.py": 10,
    "tests/test_evaluation_time.py": 15,
    "tests/test_execution_semantics.py": 10,
    # 43 collected after the PR-16 executor-control identities were added,
    # floor at band(43) = 39; 62 after the `--workers` option, its
    # refusals, the partition and the worker guard's byte-code-cache rule,
    # floor at band(62) = 56; 69 after the store made before the workers
    # start, floor at band(69) = 63.
    "tests/test_skip_gate.py": 63,
    "tests/test_documented_claims.py": 144,
    "tests/test_claim_surface_boundary.py": 8,
    "tests/test_process_execution_spellings.py": 22,
    "tests/test_approval_artifact_authentication.py": 9,
    "tests/test_governance_approval_verifier.py": 45,
    "tests/test_process_capability.py": 52,
    "tests/test_evidence_integrity_verifier.py": 9,
    "tests/test_dockerfile_surface.py": 16,
    "tests/test_authority_domains.py": 18,
    "tests/test_domain_immutability.py": 9,
    "tests/test_domain_collapse_mutations.py": 24,
    "tests/test_execution_mode_truth.py": 21,
    "tests/test_architecture_vocabulary.py": 29,
    "tests/test_inspection_subject_matrix.py": 5,
    "tests/test_subject_layer_matrix.py": 15,
    "tests/test_semantic_projection_exclusions.py": 15,
    "tests/test_task8_closure.py": 10,
    "tests/test_semantic_binding_theorem.py": 34,
    "tests/test_production_security_context.py": 19,
    "tests/test_canonical_text_writes.py": 8,
    "tests/test_approval_wiring.py": 8,
    "tests/test_approval_injection.py": 11,
    "tests/test_materialization_injection.py": 18,
    "tests/test_expiry_semantics.py": 8,
    "tests/test_pre_approval_baseline.py": 36,
    "tests/test_action_binding.py": 35,
    "tests/test_untrusted_text.py": 65,
    "tests/test_subject_completeness.py": 9,
    "tests/test_governance_integrity_authority.py": 36,
    "tests/test_artifact_authority.py": 16,
    "tests/test_collection_completeness.py": 9,
    # Raised 21 -> 27 for the fifth instance of the class -- a repository that
    # is not this tree's -- six nodes (29 collected, band(29) = 27).
    # Raised 27 -> 44 for the reader-configuration round: ten configuration
    # routes, two attributes routes, the attributes-source variable, the
    # path beyond MAX_PATH, the neutral-environment checkout, the
    # genuine-change, git-failure and git-refusal guards and the one-runner
    # structural check, nineteen nodes (48 collected, band(48) = 44).
    "tests/test_absence_is_not_success.py": 44,
    "tests/test_trust_snapshot.py": 19,
    "tests/test_historical_reproof.py": 56,
    "tests/test_mutation_catalogue.py": 38,
    "tests/test_false_green_audit.py": 296,
    "tests/test_xfail_strictness.py": 18,
    "tests/test_approval_lifecycle.py": 5,
    "tests/test_architecture_coverage.py": 18,
    # 7 -> 9 in TRANCHE H'S SECOND ROUND: the provider contract's purity claim
    # made checkable by a per-file forbidden-dependency rule, falsified by
    # injecting `sys` and `pathlib` into a copied tree the way the two
    # neighbouring entries were. Floor at band(9) = 9.
    # Raised 9 -> 60 for the single reading of the contract and its modules
    # (A-041) -- 57 new collected (66 total): the planted layer violation as
    # the control, five repeated keys refused after and before the statement
    # they repeat and shown hiding that violation without the refusals, a walk
    # over aliases, key spellings and merges, merges the loader resolves, a
    # merge inside ordered pairs, two construction errors, the report naming
    # both checks, fourteen module-name spellings and file shapes, five identifiers
    # or layers nornyx refuses, two listed references, two lists written as
    # strings, six layers under the process rule, two bounded quotes, three
    # module ids, a link under the source tree, and a source in a cache
    # directory. Floor at band(66) = 60.
    # Raised 60 -> 78 for letter case in discovery (A-041, amendment) -- 20
    # new collected (86 total): sixteen file spellings judged as their
    # lower-case spelling is, two files one letter case apart, and a declared
    # adapter read in either case of its suffix. Floor at band(86) = 78.
    # Raised 78 -> 79 when merged contract keys are read as written -- 1
    # new collected (87 total): a repeat inside an aliased nested merge
    # source, and a key the YAML library drops, refused exactly when it
    # drops it. Floor at band(87) = 79.
    "tests/test_architecture_security.py": 79,
    "tests/test_authority_config.py": 12,
    "tests/test_brd_evidence_shape.py": 9,
    "tests/test_capability_binding.py": 9,
    "tests/test_console_encoding.py": 3,
    "tests/test_container_launch.py": 6,
    "tests/test_contract_generator.py": 1,
    "tests/test_demo_flow.py": 1,
    "tests/test_dirty_tree_gate.py": 31,
    "tests/test_evidence.py": 26,
    "tests/test_governance_failure.py": 18,
    "tests/test_in_session_reviews.py": 3,
    "tests/test_mission_binding.py": 11,
    "tests/test_probe_containment.py": 18,
    # Drives all 14 attack criteria against a HOLLOW tree (a real
    # checkout with src/ and scripts/ emptied) and requires each to
    # WITHDRAW. It found two probes -- H07 and H15 -- that three review
    # rounds and an AST sweep had all missed.
    "tests/test_probe_withdrawal.py": 15,
    # The sidecar state space driven through `consume`, plus the
    # controls. A review found the previous repair to this area
    # shipped with ZERO executing tests -- the handler, both raise
    # sites and the whole migration path unreached under a green
    # suite -- which is why the P1 it was meant to close survived it.
    "tests/test_ledger_continuity.py": 52,
    #: The v1 boundary of architecture-check, pinned from both sides:
    #: five disclosed routes and three controls that must stay decided.
    "tests/test_module_acquisition_limits.py": 11,
    # A7-P1-2: the crash sweep, both restore directions, and the
    # concurrency controls. The sweep spawns 60 children per node, so
    # this module is slow by construction -- the price of MEASURING a
    # crash boundary rather than reasoning about it. 28 collected after the
    # pin on the ledger's one lock-wait setting, floor at band(28) = 26.
    "tests/test_ledger_atomicity.py": 26,
    # R2: the authoritative-property contract and the terminal
    # classification of every registered attack.
    "tests/test_attack_attribution_contract.py": 9,
    # R3: every structural refusal in verify_action_approval, and WHICH
    # control catches each -- so a shadowing change is visible.
    "tests/test_approval_structure_refusals.py": 10,
    # R6: the four consequential-authority properties composed on the
    # real boundary, with the EFFECT counted rather than the decision read.
    "tests/test_consequential_authority_path.py": 29,
    # Discovers every trust store structurally and requires the registry
    # to cover all of them, so the reviewer store cannot again sit
    # outside checks the approver store beside it has had for rounds.
    "tests/test_trust_store_parity.py": 5,
    # The assurance-tier escalation rule: 12 collected at introduction,
    # floor at band(12) = 11 exactly. The document is pinned byte for byte
    # and as text, markup that can hide or demote text is refused, and the
    # specimens resolve through the document's own table.
    "tests/test_assurance_tiers.py": 11,
    # The process primitives, one module each: the PowerShell 5.1 linter
    # (467 collected at introduction, floor band(467) = 421), the
    # rehearsal harness (124, floor band(124) = 112) and its
    # guard-liveness subcommand (65, floor band(65) = 59).
    "tests/test_ps51_lint.py": 421,
    "tests/test_rehearse_entrypoint.py": 112,
    "tests/test_guard_is_live.py": 59,
    # Three real entrypoints rehearsed, three guards shown load-bearing and the
    # static shape test on every spec: 7 collected at introduction, floor at
    # band(7) = 7. The evidence tool's decoding of git's answers then added 9
    # (16 collected, floor at band(16) = 15): its --verify rehearsed in a clone
    # with history at a non-ASCII path in two locales, the codec shown
    # load-bearing, the red control that takes the codec back, the fixture
    # tests with their control, and the tests that pin the one locale a spec
    # may carry.
    "tests/test_entrypoint_rehearsals.py": 15,
    # Subprocess output decoded with the codec each child writes: 65 collected
    # at introduction, floor at band(65) = 59 exactly. The specimens under the
    # C locale at a non-ASCII checkout path, a revert control for each repaired
    # site, and the lint that holds every call still in text mode to its reason.
    "tests/test_subprocess_decoding.py": 59,
    "tests/test_policy.py": 1,
    "tests/test_repository_structure.py": 2,
    "tests/test_requirements.py": 1,
    "tests/test_runtime_authority.py": 15,
    "tests/test_runtime_image_subject.py": 8,
    "tests/test_scratch_containment.py": 3,
    "tests/test_special_files.py": 5,
    "tests/test_subject_metamorphic.py": 8,
    "tests/test_subject_provenance.py": 8,
    "tests/test_validation_script.py": 1,
    # Run-diagnostics fixes. Each floor is band(n) of what the module
    # collects at introduction, on every platform: none of them skips.
    # Doctor names the uid-0 refusal of the greenfield verifier, its Windows
    # row claims only what doctor checks, and the verifier's own limit step is
    # driven as uid 0 and as a non-root control: 6 collected, floor at
    # band(6) = 6.
    "tests/test_doctor_verifier_limits.py": 6,
    # Repairs are withheld for the verifier's resource-limit refusal, which
    # no project change can alter: 4 collected, floor at band(4) = 4.
    "tests/test_repair_withheld_for_environment.py": 4,
    # The architect is told that any .nyx it writes must pass `nornyx check`:
    # 1 collected, floor at band(1) = 1.
    "tests/test_architect_nyx_validation_goal.py": 1,
    # A review gate passes only on a valid PASS verdict: the verdict contract
    # and its fail-closed parser, 47 collected, floor at band(47) = 43; its
    # review rounds grew it 47 -> 55 -> 64 -> 71, floor band(71) = 64.
    "tests/test_review_verdict.py": 64,
    # The same rule through the real DevelopmentFlow, every invalid verdict,
    # FAIL and NOT_VERIFIED rejecting a build: 34 collected, floor at
    # band(34) = 31; its review rounds grew it 34 -> 41 -> 49 -> 56, floor
    # band(56) = 51.
    "tests/test_review_verdict_gates.py": 51,
    # A greenfield build's generated contract describes its workspace: the
    # two templates, the certified bytes pinned from before they existed, the
    # greenfield builder goals and every refusal of the contract-truth gate
    # (A-063), 68 collected, floor at band(68) = 62.
    "tests/test_contract_truth.py": 62,
    # A governed provider run's acceptance verdict, derived from its
    # evidence: each requirement failing or not measured on its own, an
    # absent fact never passing, the principal check voiding the run, and
    # the sandbox-principal answer derived only from its exact subject, 44
    # collected, floor at band(44) = 40. Raised 40 -> 44 when a tool
    # principal had to be one the contract names and the observer
    # recorded -- 4 new collected (48 total): an empty observer record
    # under each backend, a tool principal outside the contract, and one
    # the observer did not record. Floor at band(48) = 44.
    "tests/test_governed_run_acceptance.py": 44,
    # The executor contract's shape, its rules each refusing on its own with
    # its reason, every reason reported, its digest, and the protected
    # ancestors of its persistent objects, the logon right each account
    # role runs with, and the images a run starts and who opens each, 86
    # collected, floor at band(86) = 78.
    "tests/test_executor_contract.py": 81,
    # The preflight's comparison: a matching host passes, each pinned input
    # changed in turn refuses with its own code, every fact unobserved in
    # turn refuses, effective access read by mask on each object and on each
    # directory above it, a report read back only with its bound digest, and
    # each image's loading closure, 183 collected, floor at band(183) = 165.
    "tests/test_executor_preflight.py": 175,
    # The observer: a scripted host asked for exactly what a contract names,
    # as the token each role logs on with, every failed read unobserved, and
    # exactly the paths the loading closure looks at; and six readings of a
    # real Windows host, declared skips elsewhere. 54 collected, floor at
    # band(54) = 49.
    "tests/test_executor_observer.py": 55,
    # The import-table reader: both tables of synthetic images read in order,
    # every damaged or unusable byte refused rather than guessed; and three
    # readings of this host's own images, declared skips elsewhere. 46
    # collected, floor at band(46) = 42.
    "tests/test_pe_imports.py": 42,
    # The command that writes the digest-bound preflight report. 24
    # collected, floor at band(24) = 22; nothing in it skips.
    "tests/test_executor_preflight_run.py": 22,
    # The launch plan: the environment constructed from the contract's names,
    # the desktop each policy gets, the command line read back by the Windows
    # parse, the command line measured in UTF-16 code units, the token
    # judged before it is used on every fact it carries, an unread fact
    # refused, the process's token judged alike and held to the logon's, the
    # SIDs a plan observes, and an observation's completeness, and a token
    # whose session was not read refused. 98 collected, floor at band(98) =
    # 89; nothing in it skips.
    "tests/test_executor_launch.py": 89,
    # The launcher, against a platform that records every call: the start's
    # order, the process's token judged while it is suspended, the observer
    # spanning the run, teardown of exactly what exists on every path, and
    # where the secrets go. 50 collected, floor at band(50) = 45; nothing in
    # it skips.
    "tests/test_executor_launcher.py": 45,
    # The Windows launch platform: the stub's own report and its imports, the
    # platform refusing off Windows, the process poller on a scripted lister
    # and the integrity label's parse, on every platform; tests that start
    # real processes, make a desktop beforehand or read this process's own
    # token as this process's own user, and two as a temporary account,
    # declared skips elsewhere. 34 collected, floor at band(34) = 31.
    "tests/test_executor_windows_launch.py": 31,
    # The Codex run plan: the binary and Node forms, --cd and the working
    # directory naming the run's workspace, CODEX_HOME the run's home, the
    # elevated sandbox on Codex's command line, and every refusal -- another
    # backend, a bootstrap the runner does not read, a workspace and home that
    # are not two separate run directories, a third sandbox mode, a prompt
    # Codex would not read as one, a missing name, a supplied CODEX_HOME and
    # a command line past the token start's limit. 36 collected, floor at
    # band(36) = 33; nothing in it skips.
    "tests/test_executor_codex.py": 33,
    # The pinned public Codex package: the pins and placing a package on
    # synthetic archives, on every platform; and four Windows tests that
    # only the windows-runtime job runs -- the placed bytes, Codex's version
    # in both forms as a temporary account, and Codex's sandbox under each
    # desktop policy -- declared skips elsewhere. 10 collected, floor at
    # band(10) = 9.
    "tests/test_executor_codex_windows.py": 9,
    # The Codex worker's contract path, against the real launch core and a
    # recording platform: the plan_codex plan started in the run's workspace
    # with the run's home, the direct path's prompt and sandbox choice, the
    # Node form, refusals before any process (another workspace, a prompt
    # past the bound, every plan reason), and each launch outcome -- a
    # refused token, a failed step, a timeout, a nonzero exit, withheld,
    # truncated or undecodable output, an incomplete teardown -- never
    # reported as success. 29 collected, floor at band(29) = 27; nothing in
    # it skips.
    "tests/test_codex_worker_contract.py": 27,
    # The governed Codex run as one flow (A-067): the order of its seven
    # steps, what stops it before the cycle opens, the close on every path
    # once it opened, an interrupt included, and the furthest state named;
    # one case binds the real stage, import and static verification. 26
    # collected, floor at band(26) = 24; nothing in it skips.
    "tests/test_gated_flow.py": 24,
}

# Raised again, from 1120, when round-3 remediation took the suite to 1255 and
# `test_the_floor_sits_below_the_current_suite_and_above_nothing` went red at
# 135 of slack -- the band guard doing exactly its job. 1190 leaves 65.
# Raised from 945, then from 1000. Lens B measured 118 tests of slack against
# 1063 collected -- enough to delete whole modules with this gate still green,
# and it named the dirty-tree gate and the reachability regressions as
# deletable. 1000 fixed that, and then the Lens C work added ~30 tests and
# reopened the gap: 1000 against 1115 collected is 115 of slack, and
# `tests/test_skip_gate.py` failed exactly as designed.
#
# THIS NUMBER IS MEANT TO NEED UPDATING. A floor computed from the current
# count could never detect shrinkage -- it would move down with the deletion it
# is supposed to catch. So it stays a constant, and the guard requiring it to
# sit within 10% of the real suite is the thing that forces a deliberate raise
# whenever the suite grows. Twice now that guard has been the one to notice.
# Raised again, from 1225, by round-5 remediation: 1370 collected. The growth
# is mostly ADVERSARIAL CORPUS -- 33 nodes in `test_documented_claims.py` and 5
# in `test_recorded_measurements.py` pinning every forgery three reviews walked
# past this repository's guards, plus 15 in the new `test_probe_withdrawal.py`
# driving every attack criterion against a tree with no symbols in it. 1290
# leaves 80 of slack, the same deliberate margin as the last two raises.
# Raised again, from 1290, by round-6 remediation: 1423 collected. The growth
# is the executing proof two reviews said was missing -- 25 nodes driving the
# high-water sidecar's whole state space through `consume`, and the round-6
# additions to the two claim corpora. 1340 leaves 83 of slack, the same
# deliberate margin as the last three raises.
#: How many CASES each declared skip identity may contribute. Anything not
#: named here may contribute ONE -- an unparametrised test.
#:
#: `EXPECTED_SKIPS` is keyed on the identity with `[param]` stripped, so
#: without this a single entry exempted an unbounded number of cases. A review
#: drove forty skipping parameter sets of one declared identity through the
#: real `classify` and measured `unexpected=[]` with both floors padded by
#: forty.
EXPECTED_SKIP_CASES: dict[str, int] = {
    # The four identities this once held caps for no longer skip: their
    # premise was that the shipped demonstration needs a runtime lock, and
    # it does not. See the note in EXPECTED_SKIPS above.
    #
    # THREE, not the default one: three rows of ROUND_FOUR_SPECIMENS are
    # `except*` source. A cap of one would let a fourth parameter start
    # skipping on 3.10 behind a permission granted for these three.
    "tests/test_false_green_audit.py::test_the_screen_answers_the_shapes_a_fourth_round_demonstrated": 3,
    # ONE revert row skips on 3.10, not the whole identity. No count of the
    # rows is written here: it said seven while the table held ten, in the
    # block whose subject is stale prose beside a live constant.
    "tests/test_attack_classes.py::test_reverting_one_fix_reddens_its_own_specimen": 1,
    # TWO: a script PowerShell refuses to run is shown exiting 1 under each
    # of two refusing execution policies, and off Windows both skip. A third
    # policy would be a diff here.
    "tests/test_provider_gate.py::test_a_script_powershell_refuses_to_run_never_reads_as_exit_zero": 2,
    # THREE: the desktop-policy test runs once per policy, and off Windows
    # every policy skips. A fourth policy would be a diff here.
    "tests/test_executor_windows_launch.py::test_windows_the_stub_starts_in_its_job_under_each_desktop_policy": 3,
    # ONE CASE PER DECLARED PROVIDER, off Windows. The journey-to-the-boundary
    # proof runs a real runtime once for each provider PROVIDERS declares; a
    # third provider would be a diff here as well as in the contract.
    "tests/test_windows_host_runtime.py::test_w16_w17_the_journey_reaches_the_governed_boundary_and_the_build_is_refused": 2,
    # TWO, on a Windows workstation: the two link shapes -- a directory link
    # and a file link retargeted between the walk and the open -- are one
    # parametrised identity, and both need a symlink. On Linux neither skips.
    "tests/test_standing_development_obligations.py::test_a_plain_entry_swapped_for_a_link_between_inspection_and_open_is_refused": 2,
    # THREE, and three is the LARGER of the two platform counts rather than a
    # sum: on Windows the three symlink shapes skip, on Linux the two junction
    # shapes do. A cap of two would fail the Windows workstation and a cap of
    # five would let three new parameters start skipping unnoticed.
    "tests/test_provider_authority_boundary.py::test_the_marker_write_is_shape_correct_at_every_interior_instant": 3,
    # The rebuild matrix excludes the junction shapes -- they are whole
    # functions, because a declaration cannot single out one parameter -- so
    # this identity skips three on Windows and none on Linux.
    "tests/test_provider_authority_boundary.py::test_the_rebuild_leaves_no_readable_instant_at_any_destination_shape": 3,
    # The authority-path matrix carries twelve shapes rather than ten -- a
    # read-only hardlink and a held handle, which are the two the read-only
    # retry must REFUSE and the two the best-effort marker write exists for --
    # but it skips the same three symlink cells and no more, because the two
    # extra shapes build on every platform.
    "tests/test_provider_authority_boundary.py::test_the_neutralisation_fails_closed_at_every_authority_shape": 3,
}

# Raised again, from 1340, by round-7 remediation: 1531 collected. Most of the
# growth is not new tests but newly VISIBLE ones -- selection now uses the
# container-independent recogniser, so documents whose transcripts sit in
# blockquotes, bullets and tables enter the parametrised sweep that was only
# ever handed fenced ones. 1450 leaves 81 of slack.
# RAISED ABOVE THE SUM OF THE PER-MODULE FLOORS, which is the only way this is
# a floor at all. At 1450 against a module-floor sum of 1458 the aggregate could
# never fire on its own: any report satisfying every module also satisfied it, so
# it was a declared check that could not reach a verdict.
# `test_the_floor_refusal_actually_runs` caught it.
#
# THIS COMMENT HAS NOW GONE STALE TWICE, in the file whose whole purpose is to
# notice counts changing, and both times a review found it rather than a test.
# The first stale line claimed "1490 sits above the sum and 77 below the 1567
# actually collected" and was wrong by 27 the day it was written. The second
# claimed 1687 collected against a 1562 sum and "14 above the sum" -- three
# numbers, none of them true at the head that carried them, and the arithmetic
# did not hold between them either.
#
# So the numbers below are dated and measured, and nothing here is derived by
# hand. Re-measured for the codex-adapter round (10 new collected in
# tests/test_codex_provider.py; 93 -> 94 modules) by a full
# `--collect-only` over tests/. Re-measured for the AC07 probe, which added
# ten collected cases to tests/test_attack_classes.py and pushed its
# declared floor below the band -- caught by
# `test_no_module_floor_drifts_far_below_its_module`, not by a reader.
# Re-measured for the provider-equivalence round: 18 new collected in
# tests/test_provider_equivalence.py (94 -> 95 modules), and 5 more in
# tests/test_recorded_measurements.py because the frozen pre-registration
# is itself a document the document sweep parametrizes over -- a test
# census growing when a governance document lands is the sweep working.
# Re-measured for the governance-rendering round: 19 new collected in
# tests/test_governance_rendering.py (95 -> 96 modules). Re-measured for
# the onboarding round: 14 new collected in tests/test_onboarding_app.py
# (96 -> 97 modules). Re-measured for the launch-wiring round: 9 new
# collected in tests/test_onboarding_launch.py (97 -> 98 modules).
# Re-measured for the provider-execution round: 9 new collected in
# tests/test_provider_execution.py (98 -> 99 modules). Re-measured for
# the capsule-selection round: 7 new collected in
# tests/test_capsule_selection.py (99 -> 100 modules). Re-measured for
# the sharing-preview round: 10 new collected in
# tests/test_experience_sharing.py (100 -> 101 modules). Re-measured for
# the windows-bundle round: 10 new collected in
# tests/test_windows_bundle.py (101 -> 102 modules). Re-measured for the
# brd-authoring round: 9 new collected in tests/test_brd_authoring.py
# (102 -> 103 modules). Re-measured for the build-trigger round: 9 new
# collected in tests/test_build_trigger.py (103 -> 104 modules). Re-measured
# for the PR-16 trusted-greenfield round and its inspector/CI/security
# remediation: 94 collected in tests/test_trusted_greenfield_acceptance.py and
# ten census identity proofs in tests/test_skip_gate.py (104 -> 105
# modules). Re-measured for the POSIX process-budget repair that turned the
# PR-16 matrix green, and again for the three proofs that the budget is an
# increment rather than a licence, and again for the eight F-002 subject-
# failure and process-replacement proofs: 107 collected in
# tests/test_trusted_greenfield_acceptance.py (105 modules). Re-measured for
# the anchored-measurement isolation round: 6 new collected in
# tests/test_absence_is_not_success.py and 2 in
# tests/test_recorded_measurements.py (105 modules). Both module floors were
# raised to their bands, which lifted the module-floor sum past the aggregate,
# so the aggregate moves up by the same eight and keeps its margin --
# Re-measured for the Windows-runtime round (PR-18), after its three
# in-session inspections: 36 collected in tests/test_windows_runtime.py, 10
# in tests/test_windows_host_runtime.py, 8 more in
# tests/test_windows_bundle.py and 5 more in
# tests/test_recorded_measurements.py (108 -> 110 modules); the module-floor
# sum rose by 54 and the aggregate by 55.
# `test_the_aggregate_floor_sits_above_the_sum_of_the_module_floors` caught
# it, not a reader. Re-measured for the reader-configuration round: 19 new
# collected in tests/test_absence_is_not_success.py (105 modules); that
# module's floor rose 27 -> 44 to its band, the module-floor sum rose by the
# same seventeen, and the aggregate follows it to keep the margin.
# Re-measured for the basic-user journey round (PR-17): 49 new collected in
# tests/test_basic_user_journey.py and 1 in tests/test_build_trigger.py
# (105 -> 106 modules); the new module's floor is its band, 45, so the
# module-floor sum rises by 45 and the aggregate follows it. Re-measured
# for the P17-B1 repair: 35 new collected in
# tests/test_provider_authority_boundary.py (106 -> 107 modules), floor at
# its band, 32, and one more in tests/test_basic_user_journey.py (50, floor
# unchanged at its band); the module-floor sum rises by 32 and the aggregate
# follows. Re-measured for the governed-eligibility remediation: 16 new
# collected in tests/test_governed_provider_eligibility.py (107 -> 108
# modules), floor at its band, 15; the module-floor sum rises by 15 and the
# aggregate follows. Re-measured for the post-PR-18 hardening round (N1, the
# smoke verdict; N3, the common Host rule) and its three in-session
# inspections: 27 new collected in tests/test_windows_bundle.py, 4 in
# tests/test_onboarding_launch.py and 1 in tests/test_windows_runtime.py
# (110 modules); those three floors rose to their bands (17 -> 41,
# 9 -> 12, 33 -> 34), so the module-floor sum rises by 28 and the
# aggregate follows. Re-measured for PA-01, the Codex confinement
# measurement: 19 new collected in tests/test_codex_confinement_admission.py
# (110 -> 111 modules) at its band, 18. Two existing floors moved for
# reasons worth separating, because only one of them is "a module grew".
# tests/test_codex_provider.py gained the three UTF-8 output cases (13
# collected, 9 -> 12). tests/test_recorded_measurements.py gained nothing
# of its own: it PARAMETRISES over the governance documents, so adding
# docs/governance/CODEX_CONFINEMENT_MEASUREMENT.md raised what it collects
# to 189 and its floor with it (166 -> 171). A doc is a test here, and a
# tranche that adds one owes the census the same update a new module does.
# The module-floor sum rises by 26 and the aggregate follows. Re-measured
# again for the PA-01 VERIFIER REPAIR, which is where the discrimination
# suite actually grew: closing the three founder-review findings took
# tests/test_codex_confinement_admission.py from 19 to 38 collected (floor
# 18 -> 35) and the malformed-UTF-8 specimens took
# tests/test_codex_provider.py from 13 to 16 (floor 12 -> 15). No module
# was added, so the count stays at 111; the module-floor sum rises by 20
# and the aggregate follows. Re-measured for the Claude adapter's UTF-8
# decode repair, the PA-01 sibling: 12 new collected in
# tests/test_provider_contract.py (16 -> 28; three valid typographic
# specimens, six malformed ones -- three payloads on each of the two
# streams, because review found the stderr half of the decode branch
# had no specimen -- the failure-vocabulary check, the carriage-return
# specimen, and the timed-out malformed stream that must still be
# fingerprinted), floor 15 -> 26 at its band. No module added, so
# 111 stands; the module-floor sum rises by 11 and the aggregate follows.
# Re-measured for the provider-adapter parity round: 19 new collected in
# tests/test_codex_provider.py (16 -> 35; the timeout branch now
# fingerprints a failed stream, closing A-025's open item; both-stream
# malformed parametrization and the carriage-return specimen mirrored from
# Claude via the new shared tests/provider_specimens.py; the stderr
# valid-UTF-8 fallback; readable-sibling-kept specimens on the
# completed-process branch, both adapters; session_id validation specimens
# and their direct unit test; the recomputed-offset and real-exit-code
# pins; and the direct `_decode`/`_fingerprint` type-refusal tests), floor
# 15 -> 32 at its band; 13 more in tests/test_provider_contract.py
# (28 -> 41; the Claude-side half of the same additions), floor 26 -> 37 at
# its band; and 1 more in tests/test_independent_inspection.py (17 -> 18;
# the home-relative reviewer-trust-store-path specimen, closing a
# host-specific absolute path that had reached committed governance
# evidence), floor 16 -> 17 at its band. No module added, so 111 stands;
# the module-floor sum rises by 29 and the aggregate follows. Re-measured for
# the provider-adapter parity REPAIR round, closing three independent
# reviewers' findings against b52abd7: 12 new collected in
# tests/test_provider_contract.py (41 -> 53; deeply nested JSON specimens
# proving `run()` survives a `RecursionError`, a directory and a zero-byte
# executable proving the added `OSError` catch, a lingering mixed-stream
# timeout specimen, three session_id character-class specimens plus their
# direct helper assertions, and a both-streams-malformed no-trailing-newline
# specimen), floor 37 -> 48 at its band; 12 more in
# tests/test_codex_provider.py (35 -> 47; the same additions mirrored),
# floor 32 -> 43 at its band; and 6 more in
# tests/test_independent_inspection.py (18 -> 24; five direct store-path
# rendering specimens, against the helper then called `_home_relative` and
# since replaced by `_store_display` -- lowercase drive/user, an 8.3 short
# name, a different user, a different drive, the POSIX shape -- and one static
# regression grepping the COMMITTED evidence tree for the reader's login
# name, machine name, and host-path patterns), floor 17 -> 22 at its band.
# No module added, so 111 stands; the module-floor sum rises by 27 and the
# aggregate follows. Re-measured for the parity repair ROUND THREE, closing
# the second model-only bounded review against dce970a (two of whose findings
# would have turned the Linux CI matrix red): 10 new collected in
# tests/test_provider_contract.py (53 -> 63; NUL in the goal and in the
# executable name, three workspace shapes, the shared malformed-invocation
# code and delimiter, the delimiter-free timeout, the strong-RTL and
# ASCII-identifier session_id specimens, the direct digest-raises test),
# floor 48 -> 57 at its band; 9 more in tests/test_codex_provider.py
# (47 -> 56; the same minus the cross-adapter pin), floor 43 -> 51; 17 more
# in tests/test_independent_inspection.py (24 -> 41; the case seam exercised
# under both platforms' rules, the boundary, whole-token redaction specimens,
# the home-forms assembly, the short-name tests, and the leak detector's
# positive and negative controls -- the CI-red login-as-substring defect is
# pinned by the NEGATIVE control,
# `test_the_leak_detector_stays_silent_on_a_login_that_is_inside_a_word`
# (a bare-substring detector fires on `runner` inside `gate_runner` there,
# and on the committed tree under the CI runner's identity), while its
# positive sibling
# `test_the_leak_detector_fires_on_the_json_escaped_windows_shape` pins the
# doubled-backslash shape), floor 22 -> 37; and 4 more in
# tests/test_provider_execution.py (9 -> 13; the repair-goal composition
# driven from a real provider emitting a NUL), floor 9 -> 12. No module
# added, so 111 stands; the module-floor sum rises by 35 and the aggregate
# follows. Re-measured for the parity repair ROUND FOUR, closing the third
# model-only bounded review against 60c4374 (the composed repair goal
# bounded under the contract, the over-long argument list classified, the
# 8.3 test's precondition asked of the API, the composition pin made
# behavioural): 3 new collected in tests/test_provider_contract.py
# (63 -> 66), floor 57 -> 60; 2 more in tests/test_codex_provider.py
# (56 -> 58; the second added when the round-4 mutation matrix found the
# Codex E2BIG arm unpinned in that suite), floor 51 -> 53; 5 more in
# tests/test_provider_execution.py (13 -> 18), floor 12 -> 17;
# tests/test_independent_inspection.py stays at 41 (the 8.3 test was
# rewritten in place). No module added, so 111 stands; the module-floor sum
# rises by 10 and the aggregate follows. Re-measured for the parity repair
# ROUND FIVE, closing the fourth model-only bounded review (the routed
# path's reachability of the argument-length branch pinned, the reported
# length made the line the platform counts): 1 new collected in
# tests/test_provider_contract.py (66 -> 67), floor 60 -> 61; 1 more in
# tests/test_codex_provider.py (58 -> 59), floor 53 -> 54; 2 more in
# tests/test_provider_execution.py (18 -> 20), floor 17 -> 18. No module
# added, so 111 stands; the module-floor sum rises by 3 and the aggregate
# follows. Re-measured for the parity repair ROUND SIX, closing the fifth
# model-only bounded review against 6ea2a09 (Windows error 206 shared
# between the length refusal and an over-long executable path, the arm
# gated on the computed line exceeding the bound, the bound held against
# the operating system): 2 new collected in tests/test_provider_contract.py
# (67 -> 69), floor 61 -> 63; 1 more in tests/test_codex_provider.py
# (59 -> 60), floor unchanged at band(60) = 54;
# tests/test_provider_execution.py stays at 20. No module added, so 111
# stands; the module-floor sum rises by 2 and the aggregate follows.
# Re-measured for the Tranche B control-plane session and its
# repair round together: a new module tests/test_control_plane_session.py
# collects 77 (floor at band(77) = 70), tests/test_windows_runtime.py gained
# twenty session tests over the real runtime (37 -> 57, floor 34 -> 52) and
# tests/test_windows_bundle.py four (45 -> 49, floor 41 -> 45); 111 -> 112
# modules, the module-floor sum rises by 92 and the aggregate follows.
# Re-measured for Tranche B round 3: tests/test_windows_runtime.py 57 -> 64
# (floor 52 -> 58), tests/test_control_plane_session.py 77 -> 80 (floor
# 70 -> 72), tests/test_windows_host_runtime.py 10 -> 11 (floor 9 -> 10);
# 112 modules stand; the module-floor sum rises by 9 to 2731, which would
# have left the aggregate floor of 2730 BELOW the sum -- no gate at all --
# so the aggregate rises to 2739 and keeps the same 8 of headroom above it.
# Re-measured for Tranche B round 4: tests/test_control_plane_session.py
# 80 -> 97 (floor 72 -> 88), tests/test_windows_runtime.py 64 -> 76 (floor
# 58 -> 69), tests/test_windows_bundle.py 49 -> 51 (floor 45 -> 46),
# tests/test_onboarding_launch.py 13 -> 14 (floor 12 -> 13); 112 modules
# stand; the module-floor sum rises by 29 to 2760 and the aggregate follows
# to 2768, keeping the same 8 above it. RE-MEASURED FROM SCRATCH for round 5,
# where Tranche B was rebased onto the provider-adapter parity slice: the two
# branches raised floors on disjoint modules, so the merged table is the union
# of both and every number below is a fresh measurement of the merged tree
# rather than either branch's arithmetic carried across. Round 5's own changes
# move four modules: tests/test_control_plane_session.py 97 -> 98 (floor
# 88 -> 89), tests/test_windows_bundle.py 51 -> 52 (46 -> 47),
# tests/test_windows_host_runtime.py 11 -> 12 (10 -> 11) and
# tests/test_windows_runtime.py 76 -> 80 (69 -> 72). 112 modules stand; the
# module-floor sum is 2872 and the aggregate follows to 2880, keeping the same
# 8 above it. Re-measured for Tranche B round 6, which repairs round 5's CI
# failure and its two reviewers' findings: tests/test_windows_runtime.py
# 80 -> 87 (floor 72 -> 79), tests/test_windows_bundle.py 52 -> 53 (47 -> 48),
# tests/test_provider_execution.py 20 -> 22 (18 -> 20) and
# tests/test_onboarding_launch.py 14 -> 15 (13 -> 14).
# tests/test_control_plane_session.py stays at 98: its detector was widened
# and its positive control given more specimens, inside the tests it already
# had. 112 modules stand; the module-floor sum rises by 11 to 2883 and the
# aggregate follows to 2891, keeping the same 8 above it.
# Re-measured for Tranche B round 7, which closes the sixth review's findings:
# tests/test_windows_runtime.py 87 -> 88 (floor 79 -> 80),
# tests/test_control_plane_session.py 98 -> 99 (89 -> 90) and
# tests/test_provider_execution.py 22 -> 23 (20 -> 21). One test each: the
# witness for `launch`'s own fenced roots, the module-scope comparison-binding
# check, and the read of the windows-runtime job's module list. 112 modules
# stand; the module-floor sum rises by 3 to 2886 and the aggregate follows to
# 2894, keeping the same 8 above it. Both margins below are unchanged, which
# is arithmetic and not luck: each of the three modules gained one collected
# test and one floor, and `ceil(0.9n)` moved by exactly one at each of 88, 99
# and 23, so every per-module slack is what it was.
# Re-measured for Tranche B round 8, which closes the seventh review's
# findings: tests/test_control_plane_session.py 99 -> 100, and this time the
# floor does NOT move -- `ceil(0.9*99)` and `ceil(0.9*100)` are both 90. So
# the module-floor sum stays 2886, MINIMUM_COLLECTED stays 2894, "above the
# module sum" stays 8, and the two rows that DO move are the ones that read
# the suite: collected 3145 -> 3146, `band(n)` 2831 -> 2832, and the working
# room below the floor 251 -> 252. The slack the bands grant rises by the
# same one, 259 -> 260, because that module now collects one more test above
# a floor that did not follow it.
# Re-measured for the session-file visibility repair:
# tests/test_windows_runtime.py 88 -> 92 (floor 80 -> 83) and
# tests/test_windows_host_runtime.py 12 -> 13 (11 -> 12). Five tests: four on
# the writer that now stages the bearer and moves it into place complete, one
# on the host harness that waits for a bearer it can PARSE. 112 modules stand;
# the module-floor sum rises by 4 to 2890 and the aggregate follows to 2898,
# keeping the same 8 above it. collected 3146 -> 3151, `band(n)` 2832 -> 2836,
# and the working room below the floor 252 -> 253. The slack the bands grant
# rises by one, 260 -> 261: the runtime module gained four collected against
# three of floor, and the host module one against one.
# Re-measured for that repair's second round, which closes the review's own
# findings on it: tests/test_windows_runtime.py 92 -> 96 (floor 83 -> 87) and
# tests/test_windows_host_runtime.py 13 -> 14 (12 -> 13). Five tests: four on
# the placement -- a target already there refused before any bearer reaches
# disk, the move's sharing-violation retry, a staging name taken after a
# successful move left alone, and every failure naming the file it could not
# use -- and one on the windows job's collected-count floor, which is now
# DERIVED from a live collection rather than restated in prose that had gone
# false. 112 modules stand; the module-floor sum rises by 5 to 2895 and the
# aggregate follows to 2903, keeping the same 8 above it. collected
# 3151 -> 3156, `band(n)` 2836 -> 2841, and the working room below the floor
# stays 253. The slack the bands grant stays 261, which is arithmetic and not
# luck: `ceil(0.9n)` moved by four at 96 and by one at 14, exactly the
# collected gain at each:
# Re-measured for Tranche C, slice C2, the real-surface control-plane probe
# harness: a new module tests/test_control_plane_authority.py collects 68
# after its third review round (floor at band(68) = 62); 112 -> 113 modules,
# the module-floor sum rises by 62 to 2957 and the aggregate follows to 2965,
# keeping the same 8 above it. The suite it collects rises 3156 -> 3224,
# band(n) 2841 -> 2902, the working room below the floor 253 -> 259, and the
# slack the bands grant 261 -> 267 (the module collects six tests above its
# floor). No criterion changed and no skip was declared: the module runs on
# every CI platform, its Windows-only artefact facilities degrading to
# not_applicable off Windows
# (`test_the_documented_paths_equal_the_served_compositions_route_table` and
# `test_the_self_probe_is_admitted_nuisance_and_not_separated`).
# Re-measured for Tranche C, slice C1, which replaced ONE admission criterion:
# tests/test_codex_confinement_admission.py 38 -> 66 collected (floor
# band(38) = 35 -> band(66) = 60), 61 of them at the slice's first head and 5
# more in round 2, where criterion review found the separation guard covering
# only half the widening. 113 modules stand -- the rows live in the module that
# already held the criterion, so the windows-runtime job's six modules and its
# arithmetic floor are untouched -- the module-floor sum rises by 25 to 2982 and
# the aggregate follows to 2990, keeping the same 8 above it. The suite collects
# 3224 -> 3252, band(n) 2902 -> 2927, the working room below the floor stays 262
# (the aggregate moved with the collection), and the slack the bands grant stays
# 270: this module collects six above its floor at 66 exactly as it did at 61,
# because the band moved with it. No provider row moved and no skip was declared
# (`test_both_providers_are_ineligible_and_the_reason_names_the_missing_property`):
# Re-measured for the record-read transient repair, which makes the two
# two-channel waits in tests/test_windows_runtime.py treat an unreadable
# publish window as "not settled yet": that module collects 96 -> 97 (floor
# band(96) = 87 -> band(97) = 88) for the pin that widens the window with an
# adversarial writer. 113 modules stand; the module-floor sum rises by one to
# 2983 and the aggregate follows to 2991, keeping the same 8 above it. The
# suite collects 3252 -> 3253, band(n) 2927 -> 2928, the working room below the
# floor stays 262 (the aggregate moved with the collection), and the slack the
# bands grant stays 270: this module collects nine above its floor at 97
# exactly as it did at 96, because `ceil(0.9n)` moved by one with it. The
# windows-runtime job's own arithmetic floor DOES move, 256 -> 257, because its
# six modules now carry 270; that number is derived from a live collection by
# `test_the_windows_job_floor_is_the_arithmetic_it_states`, which holds the
# job's sentence to it. No provider row moved and no skip was declared.
# Re-measured for Tranche C slice C3 -- the record-to-probe translation, the
# first control-plane record taken from a CONFINED principal, and the
# presence-check repair that measurement forced. THREE rows move, and one of
# them is not a module anybody edited:
# tests/test_codex_confinement_admission.py 66 -> 97 collected (floor
# band(66) = 60 -> band(97) = 88) for the translation's refusals, its derivation
# over the whole state x separation cross-product, and the shipped record
# translated and assessed rather than transcribed;
# tests/test_control_plane_authority.py 68 -> 73 (floor 62 -> 66) for the
# presence-check pins; and tests/test_recorded_measurements.py 189 -> 194
# (floor 171 -> 175), because docs/governance/CONTROL_PLANE_AUTHORITY_MEASUREMENT.md
# joins its parametrised document sweep -- the sweep growing when governed prose
# lands is the sweep working, and this row is stated because a census counting
# only the modules the author typed in would have been wrong by five.
# 113 modules stand; the module-floor sum rises by 36 to 3019 and the aggregate
# follows to 3027, keeping the same 8 above it. The suite collects 3253 -> 3294,
# band(n) 2928 -> 2965, the working room below the floor 262 -> 267, and the
# slack the bands grant 270 -> 275: each of the three modules now collects one
# more above its own band than it did. The windows-runtime job's own arithmetic
# floor moves 257 -> 262, because its six modules now carry 275. NO PROVIDER ROW
# MOVED and no skip was declared: the confined measurement reached
# `admitted_nuisance` with `principal_separated: unknown`, which the mapping
# answers `inconclusive`, so `control_plane_authority` stays unmet and Codex
# stays `declared`
# (`test_the_recorded_c3_measurement_translates_to_the_verdict_it_states`):
#
# Re-measured for TRANCHE C, SLICE C3 ROUND 2, which closed eight blocking
# findings from three independent read-only lanes. ONE module moves:
# tests/test_codex_confinement_admission.py 97 -> 106 collected (floor
# band(97) = 88 -> band(106) = 96). Nine new nodes, every one of them a
# measurement replacing a label -- see the module-floor comment above for the
# list. NO OTHER MODULE MOVES and 113 modules stand, so the windows-runtime
# job's own arithmetic floor is untouched at 262 (its six modules still collect
# 14/15/23/53/73/97, sum 275, floor 275 - 14 + 1). The module-floor sum rises by
# 8 to 3027 and the aggregate follows to 3035, keeping the same 8 above it. The
# suite collects 3294 -> 3303, band(n) 2965 -> 2973, the working room below the
# floor 267 -> 268, and the slack the bands grant 275 -> 276, because the one
# module that moved now collects one more above its own band. NO PROVIDER ROW
# MOVED: the round-2 repairs are guards over the same record, and the record
# still reaches `admitted_nuisance` with `principal_separated: unknown`.
#
# One wording note, because it was measured rather than assumed: a first draft
# of the CHANGELOG entry for this round tripped `_transcript_runs` in
# tests/test_recorded_measurements.py -- two wrapped prose lines read as a
# `key value` pair -- which put CHANGELOG.md into that module's document sweep
# and added five nodes there. The prose was rewrapped rather than the detector
# widened; the sweep is right to be broad.
#
# TWO SLICES ARE RECORDED BELOW AND ONLY THE SECOND DESCRIBES THIS TREE.
# Tranche I's paragraph states the totals of the BASE this slice is rebased
# onto; it is kept because the floor it raised is still live and this is the
# derivation of why tests/test_recorded_measurements.py sits at 180. The rows
# at the end of the block are the measured totals of THIS tree, and the
# Tranche D paragraph is the one that reaches them.
#
# Re-measured for TRANCHE I, the real embedded-interpreter run. NO MODULE WAS
# ADDED and no module gained a test of its own; 113 modules stand. What moved is
# the DOCUMENT SWEEP: docs/governance/EMBEDDED_INTERPRETER_RUN.md records the
# operator act A-023 had carried as NOT PERFORMED, and
# tests/test_recorded_measurements.py parametrises five checks over the
# governance documents, so it collects 194 -> 199 and its floor follows
# band(194) = 175 -> band(199) = 180. The module-floor sum rose by 5 to 3032
# and the aggregate followed to 3040, keeping the same 8 above it. The suite
# collected 3303 -> 3308, band(n) 2973 -> 2978, and the working room below the
# floor stayed 268. THE SLACK THE BANDS GRANT WAS UNCHANGED at 276: the one
# module that moved gained five collected and five of floor, so it still sits
# exactly 19 above its own band. NO PROVIDER ROW MOVED -- the run is operator
# evidence about a bundle folder and decides nothing about admission -- and the
# recorded smoke result is `fail`, which is the finding rather than a
# regression in this suite.
#
# Re-measured for Tranche D, the seal re-proof, which closes a fall-open in
# the store's own recovery path, hoists the seal marker above the rebuild's
# authority writes, makes the marker-basis interlock a biconditional that an
# empty confinement table cannot satisfy by vacuity, stops the recovery path
# writing bytes through a planted link, and stops two refusals naming an actor
# they never measured. Round 3 closes the fall-open that round 2's own
# link-hardening reopened inside the marker's write; round 4 closes the two
# SHAPES round 3's own repair left it open for; and round 5 stops patching the
# guard, because a remove-then-create window is irreducible for a
# directory-shaped entry and each round had closed the cells it enumerated and
# left one out. The fall-open is a CONJUNCTION -- the marker absent AND forged
# authority readable -- and `_rebuild` now neutralises the untrusted authority
# before it touches the marker, so the shape space stops being load-bearing.
# ONE row moves: tests/test_provider_authority_boundary.py collects 35 -> 79
# (floor band(35) = 32 -> band(79) = 72). 113 modules stand -- every new node
# is in the module that already held the seal boundary -- the module-floor sum
# rises by forty to 3072 and the aggregate follows to 3080, keeping the same 8
# above it. The suite collects 3308 -> 3352, band(n) 2978 -> 3017, the working
# room below the floor 269 -> 272 (the collection rose by twenty-five in round
# 5 and the aggregate by twenty-three), and the slack the bands grant 277 ->
# 280: this module collects seven above its floor at 79 where it collected
# four at 48, because `ceil(0.9n)` moved by twenty-three while the module moved
# by twenty-five. The windows-runtime job's floor is untouched at 262: none of
# its six modules is tests/test_provider_authority_boundary.py, and the six
# collect 14/15/23/53/73/97 as that job's own sentence states -- measured here
# from the same collection, not inherited from it. No provider row moved.
#
# SEVEN SKIP IDENTITIES ARE DECLARED, and which of them fire depends on the
# platform, which is the point of declaring them by identity with a case cap
# rather than by parameter. Round 5's rows are a CROSS PRODUCT of ten
# destination shapes with the interior instants of `_write_fresh` and of
# `_rebuild`, and no host can build all ten. On a Windows workstation
# `os.symlink` raises `[WinError 1314] A required privilege is not held by the
# client`, so three cases of each parametrised identity skip -- six on this
# workstation, and the five junction rows all execute. On the Linux test jobs
# the symlink shapes build and the junction shapes cannot, so the five
# whole-function junction rows skip along with two cases of the shape matrix,
# and the rebuild matrix's exemption is reported unused. Neither platform
# leaves a property unproven: `_is_directory_entry` sends the DIRECTORY rows
# down the identical branch on both, and the predicate's answer for the four
# symlink cases is measured against synthesised attributes by
# `test_the_directory_entry_predicate_answers_the_shapes_this_host_cannot_build`,
# which never skips anywhere.
#
# ROUND 4 RECORDED THAT A PARAMETRISED ROW COULD NOT BE DECLARED AT ALL, and
# that is false: `classify` strips `[param]` before matching against
# EXPECTED_SKIPS, `test_every_declared_exemption_names_a_test_that_exists`
# resolves the bare function name, and EXPECTED_SKIP_CASES bounds the count --
# which is exactly how tests/test_windows_host_runtime.py's parametrised
# journey row has been declared since PR-18. What cannot be declared is ONE
# PARAMETER of a parametrised identity, so a row skipping for a reason its
# siblings do not still has to be its own function. That is why the junction
# rows are functions and the shape matrix is not.
#
# THE FOUR FIGURES ABOVE ARE ROUND 5'S AND THIS TREE IS NOT ROUND 5.
# The paragraph arrived at the Tranche I rebase already saying them --
# rounds 6 and 7 moved the module again and did not follow it here --
# and the rebase shifted them by the five Tranche I added, which keeps
# them describing round 5 against this base rather than making them
# true of this commit. What IS true of this commit is the rows at the
# end of this block: module-floor sum 3087, aggregate 3095, suite 3369
# collected, band(n) 3033. Those are measured, and they are what every
# guard reads. Nothing compares this paragraph to them, which is how a
# round-5 sentence survived two rounds and a rebase intact.
#
# Those figures are stated against main AFTER TRANCHE I landed -- the
# real embedded-interpreter run, which raised
# tests/test_recorded_measurements.py from 175 to 180 and the suite
# from 3303 to 3308 -- and were re-measured from a fresh collection
# when this slice was rebased onto it. It was measured against Tranche
# C slice C3 before that, and those totals are gone from here for the
# same reason the older ones are. The slice's first two review rounds were first measured against the older
# base (3253 -> 3259 -> 3264, aggregate 2991 -> 2996 -> 3001), and every one of
# those totals is false for this tree. They are not kept beside the constant,
# because a superseded measurement left standing next to the thing it no
# longer measures is precisely the rot this block exists to stop -- and a
# rebase is the one moment that manufactures it wholesale. What survives the
# rebase is the module delta itself, 35 -> 54: six nodes in round 1, five in
# round 2, two in round 3 and six in round 4, a fact about the slice rather
# than about the base under it:
#
# Re-measured for the STANDING-OBLIGATION ADMISSION mechanism (PR #51), after
# its reconciliation with main as it stood AFTER TRANCHE E, the monotonic
# freshness slice, one in-session adversarial review round and one Codex
# review round. ONE MODULE WAS ADDED:
# tests/test_standing_development_obligations.py collects 106 with a floor at
# band(106) = 96, so 114 modules stand. The DOCUMENT SWEEP moved as well:
# docs/governance/STANDING_DEVELOPMENT_OBLIGATIONS.md is a governance
# document, so tests/test_recorded_measurements.py collects 199 -> 204 and its
# floor follows band(199) = 180 -> band(204) = 184. The module-floor sum rises
# by 100 to 3192 and the aggregate follows to 3200, keeping the same 8 above
# it. The suite collects 3375 -> 3486, band(n) 3038 -> 3138, and the working
# room below the floor moves 275 -> 286. THE SLACK THE BANDS GRANT moves
# 283 -> 294: the new module sits 10 above its band and the sweep module now
# sits 20 above its own, one more than before. Earlier reconciliations of this
# same slice, against main before Tranche D and before Tranche E, measured
# 3416 and 3480 across 114 modules; those totals are gone from here for the
# reason the paragraph above gives. NO PROVIDER ROW MOVED -- admission is
# procedure and decides nothing about eligibility, approval or release.
#
# THE SECOND CODEX ROUND ADDS ONE MODULE AND FORTY-THREE TESTS.
# tests/test_standing_development_obligations.py collects 106 -> 142 (floor
# band(106) = 96 -> band(142) = 128): the reparse-point classifier, the
# Windows link-target rule, the identity backstop, the double-slash chain,
# five swap-between-walk-and-open shapes, the one-sentence private refusals
# and the measured-claim sweep. tests/test_standing_obligations_windows.py is
# new and collects 7 (floor band(7) = 7; the band is no smaller for a module
# this size): six real directory junctions, buildable only on Windows, so
# each is a declared skip here and executes in the windows-runtime job, which
# refuses a skip -- plus the one test that runs everywhere and holds that the
# job names the module, without which the module would be present and
# executing nothing. 115 modules stand. The module-floor sum rises by 39 to
# 3231 and the aggregate follows to 3239, keeping the same 8 above it; the
# suite collects 3486 -> 3529, band(n) 3138 -> 3177, and the working room
# below the floor 286 -> 290. THE SLACK THE BANDS GRANT moves 294 -> 298: the
# standing module now sits 14 above its band rather than 10, and the Windows
# module sits on its own. Ten declared symlink skips in the standing module
# now rather than seven, beside the FIFO: the three new link shapes, one of
# them two cases. NO PROVIDER ROW MOVED.
#
# THE ASSURANCE-TIER ESCALATION REPAIR ADDS ONE MODULE AND MOVES ONE.
# tests/test_assurance_tiers.py is new at 12 collected, floor band(12) = 11:
# it pins docs/governance/ASSURANCE_TIERS.md byte for byte and as text,
# refuses markup that can hide or demote text, and resolves specimens
# through the document's own table. THAT TABLE ALSO ENROLS THE
# DOCUMENT in the sweep of tests/test_recorded_measurements.py: its six rows
# read as a transcript run, so five per-document checks now run over it, and
# pass. That module collects 204 -> 209, floor band(204) = 184 ->
# band(209) = 189 -- found by measuring, because arithmetic from the new
# module alone predicts five fewer tests than collect. 121 modules stand.
# The module-floor sum rises by 16 to 3441 and the aggregate follows to 3449,
# keeping the same 8 above it; the suite collects 3742 -> 3759, band(n)
# 3368 -> 3384, and the working room below the floor 309 -> 310. THE SLACK
# THE BANDS GRANT moves 317 -> 318: the new module sits 1 above its band, and
# the measurement module sits 20 above its own, as before. NO SKIP IS ADDED.
#
# THE SIMULATED JOURNEY ADDS ONE MODULE AND MOVES NONE.
# tests/test_simulated_journey.py collects 7 with a floor at band(7) = 7, so
# 122 modules stand. NO EXISTING MODULE MOVED, measured rather than assumed:
# fresh collections of the base and of this tree differ only by the new
# module, and the new assumption entry, "The simulated journey proves the
# path, not a provider build", entered no document sweep. The
# module-floor sum rises by 7 to 3448 and the aggregate follows to 3456,
# keeping the same 8 above it; the suite collects 3759 -> 3766, band(n)
# 3384 -> 3390, and the working room below the floor stays at 310. THE SLACK
# THE BANDS GRANT stays at 318: the new module sits exactly on its band. NO
# SKIP IS ADDED: all seven cases execute where they are collected, and the
# module is not one of the windows-runtime job's.
#
# THE HOSTILE-PROBE PIN ADDS ONE MODULE AND MOVES NONE.
# tests/test_hostile_probe_job.py is new at 52 collected, floor band(52) =
# 47: it reads the closure gate's remote-CI line against the workflow, holds
# the hostile-probe job and the workflow keys that reach it to an allowed
# shape, executes the job's step against synthetic repositories, with a case
# for each refusal the step makes, and runs it against this tree with pytest
# intercepted to pin the modules it locates. NO EXISTING MODULE MOVED,
# measured rather than assumed: fresh collections of the base and of this
# tree differ only by the new module. 123 modules stand. The
# module-floor sum rises by 47 to 3495 and the aggregate follows to
# 3503, keeping the same 8 above it; the suite collects 3766 -> 3818,
# band(n) 3390 -> 3437, and the working room below the floor
# 310 -> 315. THE SLACK THE BANDS GRANT moves 318 -> 323:
# the new module sits 5 above its band. NO SKIP IS ADDED.
#
# THE PROCESS-PRIMITIVES SLICE ADDS THREE MODULES AND MOVES NONE. A
# PowerShell 5.1 linter and a Linux-only rehearsal harness with a
# guard-liveness subcommand are new under scripts/, and each primitive has
# its own module: tests/test_ps51_lint.py collects 467 (floor band(467) =
# 421), tests/test_rehearse_entrypoint.py 124 (floor band(124) = 112) and
# tests/test_guard_is_live.py 65 (floor band(65) = 59), so 126 modules
# stand. The specimens under tests/specimens/ps51/ are .ps1.txt data, not
# modules, and the non-recursive module glob does not see them. NO EXISTING
# MODULE MOVED, measured rather than assumed: fresh collections of the base
# and of this tree differ only by the three new modules, and the new
# assumption entry entered no document sweep. The module-floor sum rises by
# 592 to 4087 and the aggregate follows to 4095, keeping the same 8
# above it; the suite collects 3818 -> 4474, band(n) 3437 -> 4027, and the
# working room below the floor 315 -> 379. THE SLACK THE BANDS
# GRANT moves 323 -> 387: the linter module sits 46 above its band, the
# harness module 12 and the guard module 6. NO SKIP IS ADDED where
# this census runs. The harness refuses to run off Linux, so its two modules
# carry a module-level skip off Linux, which never fires on the Linux CI that
# runs this census; the linter module collects its symbolic-link and FIFO
# cases on POSIX only, so these counts are the POSIX ones. The
# windows-runtime job's floor is untouched: that job runs seven named modules
# and none of these is one.
#
# THE ENTRYPOINT-REHEARSALS SLICE ADDS ONE MODULE AND MOVES NONE.
# tests/test_entrypoint_rehearsals.py collects 7 (floor band(7) = 7): three
# real entrypoints rehearsed, three guards shown load-bearing, and the static
# test on the shape of every spec. NO EXISTING MODULE MOVED, measured rather
# than assumed: fresh collections of the base and of this tree, as a normal
# user, differ only by the new module (4474 across 126 modules become 4481
# across 127), and the new assumption entry entered no document sweep. The
# module-floor sum rises by 7 to 4094 and the aggregate follows to 4102,
# keeping the same 8 above it; band(n) 4027 -> 4033, and the working room
# below the floor stays 379. THE SLACK THE BANDS GRANT stays 387: the new
# module sits exactly at its band. NO SKIP IS ADDED where this census runs, and
# none is added to the module beyond the skip off Linux that the harness
# requires, which never fires on the Linux CI that runs this census. The
# windows-runtime job's floor is untouched: that job runs seven named modules
# and this is not one.
#
# THE SUBPROCESS-DECODING REPAIR ADDS ONE MODULE AND MOVES ONE.
# tests/test_subprocess_decoding.py is new at 65 collected, floor
# band(65) = 59: it reproduces the evidence tool's decode failure under the C
# locale at a non-ASCII checkout path, holds each repaired site to a revert
# control, and lints the calls still in text mode against their listed
# reasons. The checks that hold the repair to the process regime live in an
# existing module, which is the one that moves:
# tests/test_entrypoint_rehearsals.py 7 -> 16 (floor band(7) = 7 -> band(16) =
# 15): the evidence tool's --verify rehearsed in a clone with history at a
# non-ASCII path, in the C locale with UTF-8 mode off and in UTF-8, the red
# control that takes the codec back, the codec shown load-bearing, the fixture
# tests with their control, and the tests that pin the one locale a spec may
# carry. EVERY OTHER MODULE IS UNMOVED, measured rather than assumed: fresh
# collections of the base and of this tree, as a normal user, differ in those
# two modules alone (4481 across 127 modules become 4555 across 128), and the
# edits to the assumptions record enter no document sweep. The module-floor
# sum rises by 67 to 4161 and the aggregate follows to 4169, keeping the same 8
# above it; band(n) 4033 -> 4100, and the working room below the floor 379 ->
# 386. THE SLACK THE BANDS GRANT moves 387 -> 394: the decoding module sits 6
# above its band and the rehearsal module 1 above its new one. NO SKIP IS
# ADDED where the census runs: the decoding module is skipped on Windows only,
# and the rehearsal module keeps its one skip off Linux.
#
# THE SINGLE READING OF THE CONTRACT AND ITS MODULES ADDS FIFTY-SEVEN TESTS
# AND NO MODULE (A-041). tests/test_architecture_security.py collects 9 -> 66
# (floor band(9) = 9 -> band(66) = 60). EVERY OTHER MODULE IS UNMOVED,
# measured rather than assumed: a fresh collection of this tree, as a normal
# user, gives 5065 across 130 modules, which is the 5008 these rows recorded
# before plus the module's 57, so the CHANGELOG and assumptions entries
# entered no document sweep. The module-floor sum rises by 51 to 4620 and the
# aggregate follows to 4628, keeping the same 8 above it; band(n) 4508 ->
# 4559, and the working room below the floor 431 -> 437. THE SLACK THE BANDS
# GRANT moves 439 -> 445: the module sits 6 above its band. NO SKIP IS ADDED
# where the census runs, and the windows-runtime job's floor is untouched at
# 277, because that job runs seven named modules and this is not one of them.
# The paragraph below records the architecture change record's introduction;
# its rows are superseded by these.
#
# THE ARCHITECTURE CHANGE RECORD ADDS ONE MODULE AND MOVES ONE.
# tests/test_architecture_change_record.py is new at 252 collected, floor
# band(252) = 227: the record derived from the architecture contract's
# changes: entries, one named refusal per malformed shape, the vocabulary
# and the YAML loader against the installed Nornyx, the committed entry, its
# separation-of-duties assignment and the record, verification of every key,
# derived claim and the canonical form, and the tool end to end in a copy of
# the repository. THE MODULE THAT MOVES is
# tests/test_pre_approval_baseline.py, 6 -> 40 (floor band(6) = 6 ->
# band(40) = 36): the pre-approval gate now accepts the two inspection
# diagnostics by what the contract shows missing rather than by position,
# and its cases run against synthetic contracts, with its restatements of
# Nornyx's evidence rules compared against Nornyx. EVERY OTHER MODULE IS
# UNMOVED, measured by a fresh collection of this tree as a normal user:
# 5008 across 130 modules, the 4722 across 129 recorded below with the gate
# module's 34 more, plus the new module's 252. The module-floor sum rises by
# 257 to 4569 and the aggregate follows to 4577, keeping the same 8 above
# it; band(n) 4250 -> 4508, and the working room below the floor 402 -> 431.
# THE SLACK THE BANDS GRANT moves 410 -> 439: the new module sits 25 above
# its band and the gate module 4 above its own. NO SKIP IS ADDED.
# The paragraph below records the payload module's introduction; its rows
# are superseded by these.
#
# THE DETERMINISTIC WINDOWS PAYLOAD ADDS ONE MODULE AND MOVES NONE.
# tests/test_windows_payload.py is new at 167 collected, floor band(167) =
# 151: the payload verifier over synthetic folders, one named refusal per
# guard; the builder's determinism over a synthetic repository; the pins and
# the lock; the wheel-tag census; and the structure of the `windows-payload`
# CI job. tests/test_windows_bundle.py stays at 54 (one test was edited in
# place to stub the build's new commit check, and a comment was added), so
# THE WINDOWS-RUNTIME JOB'S FLOOR IS UNTOUCHED AT 277. EVERY OTHER MODULE IS
# UNMOVED, measured rather than assumed: a fresh collection of this tree, as a
# normal user, gives 4722 across 129 modules, which is the 4555 across 128
# that these rows recorded before plus the new module's 167. The module-floor
# sum rises by 151 to 4312 and the aggregate follows to 4320, keeping the same
# 8 above it; band(n) 4100 -> 4250, and the working room below the floor
# 386 -> 402. THE SLACK THE BANDS GRANT moves 394 -> 410: the new module sits
# 16 above its band. NO SKIP IS ADDED where the census runs.
#
# THE NSIS TOOLCHAIN ADDS TWO MODULES AND MOVES ONE.
# tests/test_nsis_toolchain.py is new at 196 collected, floor band(196) = 177:
# the pin file and the package lock, the archive and package fetches, the
# refusal of each hostile archive member, the container command, the script that
# runs inside the container over stand-in tools, the comparison of two builds,
# the source against the upstream Git tree, the smoke installer, the structure of
# the five new CI jobs, and the wording of the documents.
# tests/test_resolve_nsis_debs.py is new at 48, floor band(48) = 44: the
# tool that wrote the package lock. THE MODULE THAT MOVES is
# tests/test_architecture_change_record.py, 254 (was 252), floor band(254) = 229
# (was 227): the two tests that pin the declared canonical text rule change.
# tests/test_hostile_probe_job.py moves too, 52 -> 53, floor 47 -> 48: the test that
# reads every job of the workflow against the closure gate's remote-CI line, in both
# directions. The NSIS module's 196 includes the test that the line names the four
# NSIS jobs.
# The windows-runtime job's modules still collect as before, so THAT JOB'S FLOOR IS
# UNTOUCHED AT 277. EVERY OTHER MODULE IS UNMOVED, measured rather than assumed:
# a fresh collection of this tree, as a normal user, gives 5312 across 132
# modules, which is the 5065 across 130 that these rows recorded before plus
# the new modules' 196 and 48 and the four tests that moved. The module-floor sum rises by 224 to 4844 and the
# aggregate follows to 4852, keeping the same 8 above it; band(n) 4559 -> 4781,
# and the working room below the floor 437 -> 460. THE SLACK THE BANDS GRANT
# moves by 23, the new modules sitting 19 and 4 above their bands. NO SKIP
# IS ADDED where the census runs.
#
# FORGESETUP.EXE ADDS ONE MODULE AND MOVES NONE.
# tests/test_windows_installer.py is new at 204 collected, floor band(204) =
# 184: the installer script read as source, the generated file list and
# receipt, the builder over a stand-in compiler tree and a stand-in for `docker
# run`, the driver's pure parts and the structure of the two new CI jobs.
# tests/test_hostile_probe_job.py stays at 53 (its two-way test gains cases
# for the two new jobs inside one test) and tests/test_nsis_toolchain.py stays
# at 196 (one slice of a document test was bounded). The windows-runtime job's
# modules still collect as before, so THAT JOB'S FLOOR IS UNTOUCHED AT 277.
# EVERY OTHER MODULE IS UNMOVED, measured rather than assumed: a fresh
# collection of this tree, as a normal user, gives 5516 across 133 modules,
# which is the 5312 across 132 that these rows recorded before plus the new
# module's 204. The module-floor sum rises by 184 to 5028 and the aggregate
# follows to 5036, keeping the same 8 above it; band(n) 4781 -> 4965, and the
# working room below the floor 460 -> 480. THE SLACK THE BANDS GRANT moves by
# 20, the new module sitting 20 above its band. NO SKIP IS ADDED where the
# census runs. Its rows are superseded by the paragraph below.
#
# LETTER CASE IN DISCOVERY ADDS TWENTY TESTS AND NO MODULE (A-041,
# amendment). tests/test_architecture_security.py collects 66 -> 86 (floor
# band(66) = 60 -> band(86) = 78). EVERY OTHER MODULE IS UNMOVED, measured
# rather than assumed: fresh collections of the parent and of this tree, as a
# normal user, differ in that module alone (5516 across 133 modules become
# 5536 across 133), so the CHANGELOG and assumptions entries entered no
# document sweep. The module-floor sum rises by 18 to 5046 and the aggregate
# follows to 5054, keeping the same 8 above it; band(n) 4965 -> 4983, and the
# working room below the floor 480 -> 482. THE SLACK THE BANDS GRANT moves
# 488 -> 490: the module sits 8 above its band where it sat 6. NO SKIP IS ADDED where
# the census runs: the one test that needs a directory able to hold two
# spellings asserts the aliasing instead where it cannot, and skips nowhere.
# The windows-runtime job's floor is untouched at 277, because that job runs
# seven named modules and this is not one of them. Its rows are superseded by the paragraph below.
#
# THE STATE GUARANTEE ADDS ONE MODULE AND MOVES NONE.
# tests/test_install_state_guarantee.py is new at 182 collected, floor band(182) =
# 164: the installer script's default-deny census of what it can change (an inert
# verb or an exact entry of a reviewed table, and fifty-four planted instructions
# and changes it must refuse), the closed list of every refusal the script has, the names the code
# classifies as protected state derived and each required to be planted, the
# state specimen
# against the locations the product names, the driver's pure parts, its
# state-survival scenario run over a stand-in installer that damages one run at a
# time, the capsule restoration's bound, the ledger reset's flag, and the text
# about it (A-044).
# tests/test_windows_installer.py stays at 204 and every other module is
# unmoved, measured rather than assumed: a fresh collection of this tree, as a
# normal user, gives 5718 across 134 modules, which is the 5536 across 133 that
# these rows recorded before plus the new module's 182. The module-floor sum
# rises by 164 to 5210 and the aggregate follows to 5218, keeping the same 8
# above it; band(n) 4983 -> 5147, and the working room below the floor 482 ->
# 500. THE SLACK THE BANDS GRANT moves by 18, 490 -> 508, the new module sitting
# 18 above its band. NO SKIP IS ADDED where the census runs.
#
# A-045 ADDS ONE MODULE AND MOVES ONE, measured from fresh collections of the
# base and of this tree, which differ only in these two modules:
# tests/test_requirement_identity.py collects 26 (floor band(26) = 24) and
# tests/test_simulated_journey.py collects 7 -> 9 (floor band(7) = 7 ->
# band(9) = 9). 5746 collect across 135 modules. The module-floor sum rises by
# 26 to 5236 and the aggregate follows to 5244, keeping the same 8 above it;
# band(n) 5147 -> 5172, and the working room below the floor 500 -> 502. THE
# SLACK THE BANDS GRANT moves by 2, 508 -> 510, the new module sitting 2 above
# its band and the journey module on its own. NO SKIP IS ADDED.
#
# A-046 MOVES ONE MODULE: tests/test_simulated_journey.py collects 9 -> 13
# (floor band(9) = 9 -> band(13) = 12), measured from a fresh collection, and
# no other module moves. 5750 collect across 135 modules. The module-floor sum
# rises by 3 to 5239 and the aggregate follows to 5247, keeping the same 8
# above it; band(n) 5172 -> 5175, and the working room below the floor 502 ->
# 503. THE SLACK THE BANDS GRANT moves by 1, 510 -> 511, the journey module now
# sitting 1 above its band. NO SKIP IS ADDED. The module joins the
# windows-runtime job, whose floor moves 277 -> 290: its eight modules collect
# 7/13/14/15/23/54/73/97 (sum 296, floor 296 - 7 + 1). The rows below are
# these.
#
# A-047 ADDS ONE MODULE AND MOVES NONE: tests/test_operation_classification.py
# collects 39 (floor band(39) = 36), measured from a fresh collection; the
# five modules whose tests now name a registered operation keep their counts.
# 5789 collect across 136 modules. The module-floor sum rises by 36 to 5275
# and the aggregate follows to 5283, keeping the same 8 above it; band(n)
# 5175 -> 5211, and the working room below the floor 503 -> 506. THE SLACK
# THE BANDS GRANT moves by 3, 511 -> 514, the new module sitting 3 above its
# band. NO SKIP IS ADDED, and the module is not one of the windows-runtime
# job's. Its review round then added three, 39 -> 42 (floor 36 -> 38): 5792
# collect, the sum rises by 2 to 5277 and the aggregate follows to 5285,
# band(n) 5211 -> 5213, the working room 506 -> 507, and the slack 514 -> 515,
# the module sitting 4 above its band. The second review round added nine,
# 42 -> 51 (floor 38 -> 46): 5801 collect, the sum rises by 8 to 5285 and the
# aggregate follows to 5293, band(n) 5213 -> 5221, the working room 507 ->
# 508, and the slack 515 -> 516, the module sitting 5 above its band. The third round added five, 51 -> 56
# (floor 46 -> 51): 5806 collect, the sum rises by 5 to 5290 and the
# aggregate follows to 5298, band(n) 5221 -> 5226, the working room stays 508,
# and the slack stays 516, the module still 5 above its band. The fourth round
# added seven, 56 -> 63 (floor 51 -> 57): 5813 collect, the sum rises by 6 to
# 5296 and the aggregate follows to 5304, band(n) 5226 -> 5232, the working
# room 508 -> 509, and the slack 516 -> 517, the module now 6 above its band.
#
# A-048 ADDS ONE MODULE AND MOVES ONE, measured from a fresh collection:
# tests/test_requirements_entry.py collects 43 (floor band(43) = 39) and
# tests/test_simulated_journey.py collects 13 -> 15 (floor band(13) = 12 ->
# band(15) = 14). 5858 collect across 137 modules. The module-floor sum rises
# by 41 to 5337 and the aggregate follows to 5345, keeping the same 8 above
# it; band(n) 5232 -> 5273, and the working room below the floor 509 -> 513.
# THE SLACK THE BANDS GRANT moves by 4, 517 -> 521, the new module sitting 4
# above its band and the journey module still 1 above its own. NO SKIP IS
# ADDED. The journey module is one of the windows-runtime job's, whose floor
# moves 290 -> 292: its eight modules collect 7/14/15/15/23/54/73/97 (sum
# 298, floor 298 - 7 + 1). Its review round then added two, 43 -> 45 (floor
# 39 -> 41): 5860 collect, the sum rises by 2 to 5339 and the aggregate
# follows to 5347, band(n) 5273 -> 5274, the working room stays 513, and the
# slack stays 521, the module still 4 above its band. The second review round
# added twelve, 45 -> 57 (floor 41 -> 52): 5872 collect, the sum rises by 11 to
# 5350 and the aggregate follows to 5358, band(n) 5274 -> 5285, the working
# room 513 -> 514, and the slack 521 -> 522, the module now 5 above its band.
# The third review round added fourteen, 57 -> 71 (floor 52 -> 64): 5886
# collect, the sum rises by 12 to 5362 and the aggregate follows to 5370,
# band(n) 5285 -> 5298, the working room 514 -> 516, and the slack 522 -> 524,
# the module now 7 above its band. It then added one, 71 -> 72 (floor 64 ->
# 65): 5887 collect, the sum rises by 1 to 5363 and the aggregate follows to
# 5371, band(n) 5298 -> 5299, the working room stays 516, and the slack stays
# 524. The fourth review round added eighty, 72 -> 152 (floor 65 -> 137): 5967
# collect, the sum rises by 72 to 5435 and the aggregate follows to 5443,
# band(n) 5299 -> 5371, the working room 516 -> 524, and the slack 524 -> 532,
# the module now 15 above its band. The fifth added five, 152 -> 157 (floor
# 137 -> 142): 5972 collect, the sum rises by 5 to 5440 and the aggregate
# follows to 5448, band(n) 5371 -> 5375, the working room stays 524, and the
# slack stays 532.
#
# A-049 ADDS ONE MODULE AND MOVES ONE, measured from a fresh collection:
# tests/test_governance_contract_check.py collects 23 (floor band(23) = 21)
# and tests/test_simulated_journey.py collects 15 -> 19 (floor band(15) = 14
# -> band(19) = 18). 5999 collect across 138 modules. The module-floor sum
# rises by 25 to 5465 and the aggregate follows to 5473, keeping the same 8
# above it; band(n) 5375 -> 5400, and the working room below the floor
# 524 -> 526. THE SLACK THE BANDS GRANT moves by 2, 532 -> 534, the new
# module sitting 2 above its band and the journey module still 1 above its
# own. NO SKIP IS ADDED. The journey module is one of the windows-runtime
# job's, whose floor moves 292 -> 296: its eight modules collect
# 7/14/15/19/23/54/73/97 (sum 302, floor 302 - 7 + 1). Its first review
# round added fifteen, 23 -> 38 (floor 21 -> 35): 6014 collect, the sum
# rises by 14 to 5479 and the aggregate follows to 5487, band(n) 5400 ->
# 5413, the working room 526 -> 527, and the slack 534 -> 535, the module now
# 3 above its band. The windows-runtime job's modules are unchanged.
#
# A-051 ADDS TWO MODULES, measured from a fresh collection:
# tests/test_produced_app_manifest.py collects 109 (floor band(109) = 99) and
# tests/test_produced_app_handoff.py collects 141 (floor band(141) = 127). No other
# module's count moves. 6222 collect across 139 modules; the module-floor sum
# rises by 226 to 5666 and the aggregate follows to 5674, keeping the
# same 8 above it; band(n) 5375 -> 5600, the working room below the floor
# 524 -> 548, and the slack 532 -> 556. NO SKIP IS ADDED, and the
# windows-runtime job's floor is untouched: it names neither new module.
#
# A-049 AND A-051 MEET HERE, AND THE FIGURES BELOW WERE RECOUNTED RATHER THAN
# ADDED UP. Each paragraph above was measured on its own branch, so neither
# side's rows described the merged tree: A-049's said 6014 across 138
# modules, A-051's said 6222 across 139, and the merged tree collects 6264
# across 140 -- A-049's new module and its journey module's 15 -> 19, and
# A-051's two new modules, with no module in common. NO PER-MODULE FLOOR
# MOVED: every declared floor already equals `band(collected)` for its own
# module. Only the aggregates moved: the module-floor sum to 5705 and
# MINIMUM_COLLECTED to 5713, holding the same 8 above it; band(n) to 5638;
# the working room below what collects to 551; and the slack the bands grant
# to 559, summed over the merged counts rather than carried from either
# side's 535 or 556. NO SKIP IS ADDED. The windows-runtime job's floor stays
# at A-049's 296: A-051 names none of its modules.
#
# A-052 ADDS ONE MODULE AND MOVES ONE, measured from a fresh collection:
# tests/test_provider_gate.py collects 56 (floor band(56) = 51) and
# tests/test_architecture_change_record.py collects 254 -> 256 (floor
# band(254) = 229 -> band(256) = 231). 6030 collect across 138 modules. The
# module-floor sum rises by 53 to 5493 and the aggregate follows to 5501,
# keeping the same 8 above it; band(n) 5375 -> 5427, and the working room
# below the floor 524 -> 529. THE SLACK THE BANDS GRANT moves by 5, 532 ->
# 537, the new module sitting 5 above its band and the change-record module
# still 25 above its own. SIX SKIPS ARE ADDED, declared by identity above:
# the new module's Windows tests. The new module joins the windows-runtime
# job, whose floor moves 292 -> 348: its nine modules collect
# 7/14/15/15/23/54/56/73/97 (sum 354, floor 354 - 7 + 1). Its review round
# then added five, 56 -> 61 (floor 51 -> 55): 6035 collect, the sum rises by 4
# to 5497 and the aggregate follows to 5505, band(n) 5427 -> 5432, the working
# room 529 -> 530, and the slack 537 -> 538, the module now 6 above its band.
# The windows-runtime job's floor moves 348 -> 353: its nine modules collect
# 7/14/15/15/23/54/61/73/97 (sum 359, floor 359 - 7 + 1).
#
# A-052 MEETS A-049 AND A-051 HERE, AND THE FIGURES BELOW WERE RECOUNTED
# RATHER THAN ADDED UP. A-052's paragraph was measured on its own branch,
# which had neither A-049 nor A-051: it said 6035 across 138 modules, the
# A-049/A-051 rows said 6264 across 140, and the merged tree collects 6327
# across 141 -- A-052's new module and its change-record module's 254 -> 256
# on top of the A-049/A-051 tree, with no module in common. NO PER-MODULE
# FLOOR MOVED: every declared floor already equals `band(collected)` for its
# own module. Only the aggregates moved: the module-floor sum to 5762 and
# MINIMUM_COLLECTED to 5770, holding the same 8 above it; band(n) to 5695; the
# working room below what collects to 557; and the slack the bands grant to
# 565, summed over the merged counts rather than carried from either side's
# 538 or 559. The six declared skips are A-052's and no skip is added by the
# merge. The windows-runtime job names A-049's journey module at 19 and
# A-052's provider-gate module at 61, so its floor is recounted too, to 357:
# its nine modules collect 7/14/15/19/23/54/61/73/97 (sum 363, floor
# 363 - 7 + 1), above both sides' 353 and 296. The rows below are these.
#
# A-053 ADDS TWO MODULES, measured from a fresh collection:
# tests/test_runtime_contract.py collects 54 (floor band(54) = 49) and
# tests/test_capability_guard.py collects 51 (floor band(51) = 46). No other
# module's count moves. 6077 collect across 139 modules; the module-floor sum
# rises by 95 to 5535 and the aggregate follows to 5543, keeping the same 8
# above it; band(n) 5375 -> 5470, the working room below the floor 524 -> 534,
# and the slack 532 -> 542. NO SKIP IS ADDED. The guard module joins the
# windows-runtime job, whose floor moves 292 -> 343: its nine modules collect
# 7/14/15/15/23/51/54/73/97 (sum 349, floor 349 - 7 + 1). The rows below are
# these. Its first review round grew tests/test_capability_guard.py 51 -> 168
# (floor 46 -> 152): 6194 collect, the sum rises by 106 to 5641 and the
# aggregate follows to 5649, band(n) 5470 -> 5575, the working room 534 -> 545,
# and the slack 542 -> 553, the module now 16 above its band. The
# windows-runtime job's floor moves 343 -> 460: its nine modules collect
# 7/14/15/15/23/54/73/97/168 (sum 466, floor 466 - 7 + 1). Its second review
# round grew the module 168 -> 312 (floor 152 -> 281): 6338 collect, the sum
# rises by 129 to 5770 and the aggregate follows to 5778, band(n) 5575 -> 5705,
# the working room 545 -> 560, and the slack 553 -> 568, the module now 31
# above its band. The windows-runtime job's floor moves 460 -> 604: its nine
# modules collect 7/14/15/15/23/54/73/97/312 (sum 610, floor 610 - 7 + 1).
#
# A-053 MEETS A-049, A-051 AND A-052 HERE, AND THE FIGURES BELOW WERE
# RECOUNTED RATHER THAN ADDED UP. A-053's paragraph was measured on its own
# branch, which had none of the three: it said 6338 across 139 modules, the
# A-049/A-051/A-052 rows said 6327 across 141, and the merged tree collects
# 6694 across 143 -- A-053's two new modules on top of the A-049/A-051/A-052
# tree, with no module in common, and one test the merge adds to
# tests/test_runtime_contract.py, 54 -> 55, for where A-049's and A-053's
# contract bindings meet in one flow. That module's floor rises with it,
# band(54) = 49 -> band(55) = 50; NO OTHER PER-MODULE FLOOR MOVED, and none
# fell: every declared floor equals `band(collected)` for its own module.
# The aggregates moved: the module-floor sum to 6093 and MINIMUM_COLLECTED to
# 6101, holding the same 8 above it; band(n) to 6025; the working room below
# what collects to 593; and the slack the bands grant to 601, summed over the
# merged counts rather than carried from either side's 568 or 565. The six
# declared skips are A-052's and no skip is added by the merge. The
# windows-runtime job names both sides' new modules, A-052's provider-gate
# module at 61 and A-053's capability-guard module at 312, so its floor is
# recounted too, to 669: its ten modules collect 7/14/15/19/23/54/61/73/97/312
# (sum 675, floor 675 - 7 + 1), above both sides' 357 and 604. The rows below
# are these.
#
# A-055 ADDS TWO MODULES AND MOVES TWO, measured from a fresh collection:
# tests/test_gate_release_model.py collects 117 (floor band(117) = 106) and
# tests/test_gate_handoff.py collects 97 (floor band(97) = 88);
# tests/test_produced_app_manifest.py 109 -> 121 (floor band(121) = 109) and
# tests/test_produced_app_handoff.py 141 -> 144 (floor band(144) = 130). No
# floor fell. 6923 collect across 145 modules; the module-floor sum rises by
# 207 to 6300 and the aggregate follows to 6308, keeping the same 8 above it;
# band(n) 6025 -> 6231, the working room below what collects 593 -> 615, and
# the slack the bands grant 601 -> 623. SIX SKIPS ARE ADDED, declared by
# identity above: the new module's junction and named-stream tests. The new
# module tests/test_gate_handoff.py joins the windows-runtime job, whose floor
# moves 669 -> 766: its eleven modules collect 7/14/15/19/23/54/61/73/97/97/312
# (sum 772, floor 772 - 7 + 1). The rows below are these.
#
# A-056 ADDS ONE MODULE AND MOVES NONE, measured from a fresh collection:
# tests/test_plain_language_reasons.py collects 14 (floor band(14) = 13). No
# other module's count changed and no floor fell. 6937 collect across 146
# modules; the module-floor sum rises by 13 to 6313 and the aggregate follows
# to 6321, keeping the same 8 above it; band(n) 6231 -> 6244, the working
# room below what collects 615 -> 616, and the slack the bands grant
# 623 -> 624. NO SKIP IS ADDED, and the module joins no platform job, so the
# windows-runtime job's floor is untouched at 766.
#
# 2026-10-31: A-058 ADDS ONE MODULE AND MOVES NONE, measured from a fresh
# collection: tests/test_journey_receipt.py collects 97 (floor band(97) = 88).
# No other module's count changed and no floor fell. 7034 collect across 147
# modules; the module-floor sum rises by 88 to 6401 and the aggregate follows
# to 6409, keeping the same 8 above it; band(n) 6244 -> 6331, the working
# room below what collects 616 -> 625, and the slack the bands grant
# 624 -> 633. NO SKIP IS ADDED, and the module joins no platform job, so the
# windows-runtime job's floor is untouched at 766. The rows below are these.
#
# 2026-11-02: A-059 ADDS NO MODULE AND MOVES THREE, measured from a fresh
# collection: tests/test_basic_user_journey.py 50 -> 59 (floor band(50) = 45
# -> band(59) = 54), tests/test_onboarding_app.py 14 -> 32 (floor
# band(14) = 13 -> band(32) = 29) and tests/test_journey_receipt.py 97 -> 98
# (floor band(97) = 88 -> band(98) = 89). No other module's count changed and
# no floor fell. 7062 collect across 147 modules; the module-floor sum rises
# by 26 to 6427 and the aggregate follows to 6435, keeping the same 8 above
# it; band(n) 6331 -> 6356, the working room below what collects 625 -> 627,
# and the slack the bands grant 633 -> 635. NO SKIP IS ADDED, and none of the
# three modules runs in a platform job, so the windows-runtime job's floor is
# untouched at 766.
#
# 2026-11-06: A-060 ADDS ONE MODULE AND MOVES NONE, measured from a fresh
# collection: tests/test_source_provenance.py collects 46 (floor
# band(46) = 42). The modules whose capsules now bind a source before a BRD is
# derived changed their setup, not their counts: no other module's count
# changed and no floor fell. 7108 collect across 148 modules; the module-floor
# sum rises by 42 to 6469 and the aggregate follows to 6477, keeping the same
# 8 above it; band(n) 6356 -> 6398, the working room below what collects
# 627 -> 631, and the slack the bands grant 635 -> 639. NO SKIP IS ADDED, and
# the module joins no platform job, so the windows-runtime job's floor is
# untouched at 766. Its review round, re-measured from a fresh collection,
# grows that module 46 -> 55 (floor 42 -> 50) and moves no other: 7117 collect
# across 148 modules, the module-floor sum rises by 8 to 6477, the aggregate
# follows to 6485 keeping the same 8 above it, band(n) 6398 -> 6406, the room
# below what collects 631 -> 632, and the slack the bands grant 639 -> 640.
# NO SKIP IS ADDED.
#
# 2026-11-06: A-061 ADDS NO MODULE AND MOVES ONE, measured from a fresh
# collection: tests/test_source_provenance.py 55 -> 70 (floor band(55) = 50
# -> band(70) = 63). No other module's count changed and no floor fell. 7132
# collect across 148 modules; the module-floor sum rises by 13 to 6490 and
# the aggregate follows to 6498, keeping the same 8 above it; band(n)
# 6406 -> 6419, the working room below what collects 632 -> 634, and the
# slack the bands grant 640 -> 642. NO SKIP IS ADDED, and the module joins no
# platform job, so the windows-runtime job's floor is untouched at 766. Its
# review round, re-measured from a fresh collection, grows that module
# 70 -> 74 (floor 63 -> 67) and moves no other: 7136 collect across 148
# modules, the module-floor sum rises by 4 to 6494, the aggregate follows to
# 6502 keeping the same 8 above it, band(n) 6419 -> 6423, and the room below
# what collects and the slack the bands grant stay 634 and 642. NO SKIP IS
# ADDED.
#
# 2026-11-10: THE RUN-DIAGNOSTICS FIXES ADD THREE MODULES AND MOVE NONE,
# measured from fresh collections of the base and of this tree, which differ
# only by the three new modules: the doctor's verifier-limits row and the
# verifier's own uid-0 refusal it restates (6, floor band(6) = 6), the
# withheld repair for the verifier's resource-limit refusal (4, floor
# band(4) = 4), and the architect's .nyx validation goal (1, floor
# band(1) = 1). No other module's count changed and no floor fell. 7147
# collect across 151 modules; the module-floor sum rises by 11 to 6505 and
# the aggregate follows to 6513, keeping the same 8 above it; band(n)
# 6423 -> 6433, and the room below what collects and the slack between the
# suite and the module floors stay 634 and 642, because each new floor is
# the band of its own count. NO SKIP IS ADDED, no module joins a platform job, so the
# windows-runtime job's floor is untouched at 766, and no provider row,
# confinement row or gate profile moved.
#
# MEASURED AS AN UNPRIVILEGED USER, as the CI test jobs run. The same tree
# collected as root gives 7145: tests/test_ps51_lint.py generates its
# `no-permission` and `unreadable-directory` cases only for a non-root
# POSIX user, so a root collection is 2 short in that module alone (465
# against the 467 its floor band(467) = 421 was set from), and the base
# collects 7134 as root against the 7136 recorded above. The rows below are
# the unprivileged figures.
#
# BINDING REVIEWER VERDICTS ADDS TWO MODULES, re-measured from a fresh
# collection as an unprivileged user: the verdict contract and its parser
# (47, floor band(47) = 43) and the verdict gates through the real
# DevelopmentFlow (34, floor band(34) = 31). The five modules whose stub
# reviewers now end with a PASS verdict collect what they did, and no floor
# fell. 7228 collect across 153 modules; the module-floor sum rises by 74 to
# 6579 and the aggregate follows to 6587, keeping the same 8 above it;
# band(n) 6433 -> 6506. The room below what collects goes 634 -> 641 and the
# slack the bands grant 642 -> 649, by the 4 and 3 the two new modules sit
# above their bands. NO SKIP IS ADDED, no module joins a platform job, and no
# provider row, confinement row or gate profile moved.
#
# ITS REVIEW ROUND, re-measured from a fresh collection: a verdict must now end
# the reply, stand alone and be the only place the schema identifier appears,
# and seven shared invalid cases join both modules, with one more parser test.
# The parser module grows 47 -> 55 (floor 43 -> 50) and the gate module
# 34 -> 41 (floor 31 -> 37). 7243 collect across 153 modules; the module-floor
# sum rises by 13 to 6592 and the aggregate follows to 6600, keeping the same
# 8 above it; band(n) 6506 -> 6519, the room below what collects 641 -> 643,
# and the slack the bands grant 649 -> 651. NO SKIP IS ADDED.
#
# ITS SECOND REVIEW ROUND, re-measured: the text before a verdict must close
# every brace, bracket and quote it opens, the schema check decodes every
# JSON escape, and only a completed worker run is read. Eight shared invalid
# cases join both modules, with one more parser test. The parser module grows
# 55 -> 64 (floor 50 -> 58) and the gate module 41 -> 49 (floor 37 -> 45).
# 7260 collect across 153 modules; the module-floor sum rises by 16 to 6608
# and the aggregate follows to 6616, keeping the same 8 above it; band(n)
# 6519 -> 6534, the room below what collects 643 -> 644, and the slack the
# bands grant 651 -> 652. NO SKIP IS ADDED.
#
# ITS THIRD REVIEW ROUND, re-measured: the verdict now follows a marker line,
# so the text before it is no longer parsed or counted, and the shared cases
# are rebuilt around the marker, 45 in all. The parser module grows 64 -> 71
# (floor 58 -> 64) and the gate module 49 -> 56 (floor 45 -> 51). 7274 collect
# across 153 modules; the module-floor sum rises by 12 to 6620 and the
# aggregate follows to 6628, keeping the same 8 above it; band(n) 6534 -> 6547,
# the room below what collects 644 -> 646, and the slack the bands grant
# 652 -> 654. NO SKIP IS ADDED.
#
# TRUTHFUL GENERATED CONTRACTS ADDS ONE MODULE, re-measured from a fresh
# collection as an unprivileged user: the two contract templates, the
# greenfield builder goals and the contract-truth gate (A-063), 68 collected,
# floor band(68) = 62. The modules whose specimens moved their code into app/
# collect what they did, and no floor fell. 7342 collect across 154 modules;
# the module-floor sum rises by 62 to 6682 and the aggregate follows to 6690,
# keeping the same 8 above it; band(n) 6547 -> 6608, the room below what
# collects 646 -> 652, and the slack the bands grant 654 -> 660, by the 6 the
# new module sits above its band. NO SKIP IS ADDED, no module joins a
# platform job, and no provider row, confinement row or gate profile moved.
#
# 2026-11-19: A-064 ADDS NO MODULE AND MOVES ONE, measured from fresh
# collections of the base and of this tree as an unprivileged user, which
# differ in that module alone: tests/test_plain_language_reasons.py 14 -> 27
# (floor band(14) = 13 -> band(27) = 25). 7355 collect across 154 modules;
# the module-floor sum rises by 12 to 6694 and the aggregate follows to 6702,
# keeping the same 8 above it; band(n) 6608 -> 6620, the room below what
# collects 652 -> 653, and the slack the bands grant 660 -> 661, because the
# module sits 2 above its band where it sat 1. NO SKIP IS ADDED, the module
# joins no platform job, so the windows-runtime job's floor is untouched, and
# no provider row, confinement row or gate profile moved. Its review round,
# re-measured from a fresh collection, grows that module 27 -> 28 (floor
# 25 -> 26) and moves no other: 7356 collect across 154 modules, the
# module-floor sum rises by 1 to 6695, the aggregate follows to 6703 keeping
# the same 8 above it, band(n) 6620 -> 6621, and the room below what
# collects and the slack the bands grant stay 653 and 661. NO SKIP IS ADDED.
#
# 2026-12-04: THE GOVERNED RUN'S ACCEPTANCE CHECKER ADDS ONE MODULE, measured
# from fresh collections of the base and of this tree as an unprivileged
# user, which differ in that module alone: tests/test_governed_run_
# acceptance.py, 44 collected, floor band(44) = 40. 7400 collect across 155
# modules; the module-floor sum rises by 40 to 6735 and the aggregate
# follows to 6743, keeping the same 8 above it; band(n) 6621 -> 6660, the
# room below what collects 653 -> 657, and the slack the bands grant
# 661 -> 665, by the 4 the new module sits above its band. NO SKIP IS
# ADDED, the module joins no platform job, so the windows-runtime job's
# floor is untouched, and no provider row, confinement row or gate profile
# moved.
#
# The principal check's repair moves that module 44 -> 48, floor band(44)
# = 40 -> band(48) = 44, re-measured from a fresh collection: 7404
# collect across 155 modules; the module-floor sum rises by 4 to 6739
# and the aggregate follows to 6747, keeping the same 8 above it;
# band(n) 6660 -> 6664, and the room below what collects and the slack
# the bands grant stay 657 and 665, the module still 4 above its band.
# NO SKIP IS ADDED.
#
# Reading merged contract keys as written moves tests/test_architecture_
# security.py 86 -> 87, floor band(86) = 78 -> band(87) = 79, re-measured
# from a fresh collection: 7405 collect across 155 modules; the
# module-floor sum rises by 1 to 6740 and the aggregate follows to 6748,
# keeping the same 8 above it; band(n) 6664 -> 6665, and the room below
# what collects and the slack the bands grant stay 657 and 665, the
# module still 8 above its band. NO SKIP IS ADDED.
#
# THE EXECUTOR CONTRACT AND ITS PREFLIGHT ADD TWO MODULES, measured from a
# fresh collection of this tree: tests/test_executor_contract.py, 62
# collected, floor band(62) = 56, and tests/test_executor_preflight.py, 107
# collected, floor band(107) = 97. 7574 collect across 157 modules; the
# module-floor sum rises by 153 to 6893 and the aggregate follows to 6901,
# keeping the same 8 above it; band(n) 6665 -> 6817, the room below what
# collects 657 -> 673, and the slack the bands grant 665 -> 681, by the 6
# and the 10 the new modules sit above their bands. NO SKIP IS ADDED, and
# neither module joins a platform job.
#
# Their review round adds a held right's denial and the protected
# ancestors: tests/test_executor_contract.py 62 -> 67 (floor band(67) = 61)
# and tests/test_executor_preflight.py 107 -> 134 (floor band(134) = 121),
# re-measured from a fresh collection. 7606 collect across 157 modules; the
# module-floor sum rises by 29 to 6922 and the aggregate follows to 6930,
# keeping the same 8 above it; band(n) 6817 -> 6846, the room below what
# collects 673 -> 676, and the slack the bands grant 681 -> 684, the
# modules now 6 and 13 above their bands. NO SKIP IS ADDED.
#
# THE EXECUTOR OBSERVER ADDS ONE MODULE, measured from a fresh collection of
# this tree: tests/test_executor_observer.py, 40 collected, floor band(40) =
# 36. 7646 collect across 158 modules; the module-floor sum rises by 36 to
# 6958 and the aggregate follows to 6966, keeping the same 8 above it;
# band(n) 6846 -> 6882, the room below what collects 676 -> 680, and the
# slack the bands grant 684 -> 688, by the 4 the new module sits above its
# band. SIX DECLARED SKIPS ARE ADDED, each a reading of a real Windows host,
# and the module joins the windows-runtime job, which refuses a skip.
#
# Its first CI round adds the logon-session read for processes Windows
# attributes no owner to: tests/test_executor_observer.py 40 -> 43 (floor
# band(43) = 39), re-measured from a fresh collection. 7649 collect across
# 158 modules; the module-floor sum rises by 3 to 6961 and the aggregate
# follows to 6969, keeping the same 8 above it; band(n) 6882 -> 6885, the
# room below what collects stays 680, and the slack the bands grant stays
# 688, the module still 4 above its band. NO SKIP IS ADDED.
#
# Its review requires the logon right each account role runs with:
# tests/test_executor_contract.py 67 -> 68 (floor band(68) = 62),
# tests/test_executor_preflight.py 134 -> 136 (floor band(136) = 123) and
# tests/test_executor_observer.py 43 -> 44 (floor band(44) = 40), re-measured
# from a fresh collection. 7653 collect across 158 modules; the module-floor
# sum rises by 4 to 6965 and the aggregate follows to 6973, keeping the same
# 8 above it; band(n) 6885 -> 6888, the room below what collects stays 680,
# and the slack the bands grant stays 688. NO SKIP IS ADDED.
#
# THE LOADING CLOSURE ADDS ONE MODULE AND GROWS THREE, measured from a fresh
# collection of this tree: tests/test_pe_imports.py, 46 collected, floor
# band(46) = 42; tests/test_executor_contract.py 68 -> 86 (floor band(86) =
# 78), tests/test_executor_preflight.py 136 -> 183 (floor band(183) = 165) and
# tests/test_executor_observer.py 44 -> 54 (floor band(54) = 49). 7774 collect
# across 159 modules; the module-floor sum rises by 109 to 7074 and the
# aggregate follows to 7082, keeping the same 8 above it; band(n) 6888 ->
# 6997, the room below what collects 680 -> 692, and the slack the bands
# grant 688 -> 700. THREE DECLARED SKIPS ARE ADDED, each a reading of this
# host's own images, and the module joins the windows-runtime job, which
# refuses a skip.
#
# ITS REVIEW BINDS THE CLOSURE TO THE LOADER'S SEARCH AND THE HOST'S API SETS,
# measured from a fresh collection of this tree:
# tests/test_executor_contract.py 86 -> 89 (floor band(89) = 81),
# tests/test_executor_preflight.py 183 -> 191 (floor band(191) = 172) and
# tests/test_executor_observer.py 54 -> 57 (floor band(57) = 52). 7788
# collect across 159 modules; the module-floor sum rises by 13 to 7087 and
# the aggregate follows to 7095, keeping the same 8 above it; band(n) 6997 ->
# 7010, the room below what collects 692 -> 693, and the slack the bands
# grant 700 -> 701. NO SKIP IS ADDED.
#
# THE COMMAND THAT WRITES THE REPORT ADDS ONE MODULE, measured from a fresh
# collection of this tree: tests/test_executor_preflight_run.py, 24
# collected, floor band(24) = 22. 7812 collect across 160 modules; the
# module-floor sum rises by 22 to 7109 and the aggregate follows to 7117,
# keeping the same 8 above it; band(n) 7010 -> 7031, the room below what
# collects 693 -> 695, and the slack the bands grant 701 -> 703. NO SKIP IS
# ADDED: the module runs this host's own observer on every platform and
# asserts what each platform yields.
#
# ITS REVIEW LOADS A DELAYED IMPORT BY THE STANDARD SEARCH, measured from a
# fresh collection of this tree: tests/test_executor_preflight.py 191 -> 194
# (floor band(194) = 175). 7815 collect across 160 modules; the module-floor
# sum rises by 3 to 7112 and the aggregate follows to 7120, keeping the same
# 8 above it; band(n) 7031 -> 7034, the room below what collects stays 695,
# and the slack the bands grant stays 703. NO SKIP IS ADDED.
#
# ITS NEXT REVIEW REFUSES AN OBSERVER UNDER WOW64, measured from a fresh
# collection of this tree: tests/test_executor_observer.py 57 -> 61 (floor
# band(61) = 55). 7819 collect across 160 modules; the module-floor sum
# rises by 3 to 7115 and the aggregate follows to 7123, keeping the same 8
# above it; band(n) 7034 -> 7038, the room below what collects 695 -> 696,
# and the slack the bands grant 703 -> 704. NO SKIP IS ADDED: the refusal is
# tested on every platform, and the Windows reading of this interpreter's
# own machine joins a Windows test that already runs.
#
# THE LAUNCH PLAN AND THE LAUNCHER ADD TWO MODULES, measured from a fresh
# collection of this tree: tests/test_executor_launch.py, 78 collected, floor
# band(78) = 71, and tests/test_executor_launcher.py, 39 collected, floor
# band(39) = 36. 7936 collect across 162 modules; the module-floor sum rises
# by 107 to 7222 and the aggregate follows to 7230, keeping the same 8 above
# it; band(n) 7038 -> 7143, the room below what collects 696 -> 706, and the
# slack the bands grant 704 -> 714. NO SKIP IS ADDED: the one Windows reading,
# this host's own parse of a command line, sits inside a test that runs on
# every platform.
#
# THE WINDOWS LAUNCH PLATFORM ADDS ONE MODULE, measured from a fresh
# collection of this tree: tests/test_executor_windows_launch.py, 22
# collected, floor band(22) = 20; and tests/test_executor_launch.py grows
# 78 -> 79 (the command line measured in UTF-16 code units), floor band(79)
# = 72. 7959 collect across 163 modules; the module-floor sum rises by 21 to
# 7243 and the aggregate follows to 7251, keeping the same 8 above it;
# band(n) 7143 -> 7164, the room below what collects 706 -> 708, and the
# slack the bands grant 714 -> 716. TEN SKIPS
# ARE DECLARED, twelve skipped cases with the policy test's three: eight drive
# the launch platform on Windows (seven start real processes, and one is
# refused a desktop made beforehand under its name), and two need a temporary
# account that only the windows-runtime job makes. That job runs the module and refuses a skip.
#
# THE CODEX RUN PLAN ADDS ONE MODULE, measured from a fresh collection of
# this tree: tests/test_executor_codex.py, 35 collected, floor band(35) = 32.
# 7994 collect across 164 modules; the module-floor sum rises by 32 to 7275
# and the aggregate follows to 7283, keeping the same 8 above it; band(n)
# 7164 -> 7195, the room below what collects 708 -> 711, and the slack the
# bands grant 716 -> 719. NO SKIP IS ADDED: the plan reads no host.
#
# THE PINNED CODEX PACKAGE ADDS ONE MODULE, measured from a fresh collection
# of this tree: tests/test_executor_codex_windows.py, 9 collected, floor
# band(9) = 9; and tests/test_executor_codex.py grows 35 -> 36 (SystemDrive
# among the names a Codex run needs), floor band(36) = 33. 8004 collect
# across 165 modules; the module-floor sum rises by 10 to 7285 and the
# aggregate follows to 7293, keeping the same 8 above it; band(n) 7195 ->
# 7204, the room below what collects stays 711, and the slack the bands grant
# stays 719. THREE SKIPS ARE DECLARED: the package's three Windows tests,
# which only the windows-runtime job runs, and it refuses a skip.
#
# CODEX'S SANDBOX JOINS THAT MODULE, measured from a fresh collection of this
# tree: tests/test_executor_codex_windows.py grows 9 -> 10, floor band(10) =
# 9, unchanged. 8005 collect across 165 modules; the module-floor sum stays
# 7285 and the aggregate stays 7293; band(n) 7204 -> 7205, the room below
# what collects 711 -> 712, and the slack the bands grant 719 -> 720. ONE
# SKIP IS DECLARED: the sandbox test, which only the windows-runtime job
# runs.
#
# THE CODEX WORKER'S CONTRACT PATH ADDS ONE MODULE, measured from a fresh
# collection of this tree: tests/test_codex_worker_contract.py, 29
# collected, floor band(29) = 27. 8034 collect across 166 modules; the
# module-floor sum rises by 27 to 7312 and the aggregate follows to 7320,
# keeping the same 8 above it; band(n) 7205 -> 7231, the room below what
# collects 712 -> 714, and the slack the bands grant 720 -> 722. NO SKIP IS
# ADDED: the tests drive the launch core with a recording platform.
#
# THE GATED FLOW ADDS ONE MODULE, measured from a fresh collection of this
# tree: tests/test_gated_flow.py, 26 collected, floor band(26) = 24. 8060
# collect across 167 modules; the module-floor sum rises by 24 to 7336 and
# the aggregate follows to 7344, keeping the same 8 above it; band(n) 7231 ->
# 7254, the room below what collects 714 -> 716, and the slack the bands
# grant 722 -> 724. NO SKIP IS ADDED: the cycle is a recording fake and the
# launch core runs on a recording platform.
#
# THE CENSUS RUNS ON WORKERS, measured from a fresh collection of this tree
# with the gated flow in it: tests/test_skip_gate.py grows 43 -> 69 (the
# `--workers` option accepted in its two spellings and refused in every form
# that could narrow the run, the test matrix's command read back, the shared
# partition marker, the two disjoint parts and the refusal of overlapping
# ones, the worker guard's byte-code-cache rule with the changes it still
# reports, and the demonstration store made before the workers start), floor
# band(69) = 63. 8086 collect across 167 modules; the module-floor sum rises
# by 24 to 7360 and the aggregate follows to 7368, keeping the same 8 above
# it; band(n) 7254 -> 7278, the room below what collects 716 -> 718, and the
# slack the bands grant 724 -> 726. NO SKIP IS ADDED.
#
# THE LEDGER'S LOCK WAIT IS ONE SETTING, measured from a fresh collection of
# this tree: tests/test_ledger_atomicity.py grows 27 -> 28 (every connection
# the ledger opens takes its wait from `ApprovalLedger.LOCK_WAIT_SECONDS`,
# which is 30), floor band(28) = 26. 8087 collect across 167 modules; the
# module-floor sum rises by 1 to 7361 and the aggregate follows to 7369,
# keeping the same 8 above it; band(n) 7278 -> 7279, the room below what
# collects stays 718, and the slack the bands grant stays 726. NO SKIP IS
# ADDED.
#
# THE TOKEN IS JUDGED ON EVERY FACT, IN THE LOGON AND IN THE SUSPENDED
# PROCESS, AND AN OBSERVER SPANS THE RUN, measured from a fresh collection of
# this tree: tests/test_executor_launch.py grows 79 -> 97 (each new fact
# refused when unread or wrong, low integrity and a deny-only Administrators
# passing, the process's token judged alike and held to the logon's, the
# observed SIDs and an observation's completeness), floor band(97) = 88;
# tests/test_executor_launcher.py grows 39 -> 50 (the process's token judged
# while suspended and a refused one never resumed, the observer started
# before the process and stopped after it, the observed SIDs, an observer
# that fails to stop), floor band(50) = 45; and
# tests/test_executor_windows_launch.py grows 22 -> 34 (the poller on a
# scripted lister, the observer refusing a creator that is not elevated, the
# integrity label's parse, and two Windows tests), floor band(34) = 31. 8128
# collect across 167 modules; the module-floor sum rises by 36 to 7397 and
# the aggregate follows to 7405, keeping the same 8 above it; band(n) 7279 ->
# 7316, the room below what collects 718 -> 723, and the slack the bands
# grant 726 -> 731. TWO SKIPS ARE DECLARED: reading every fact of this
# process's own token, and a run whose suspended process's token is read and
# whose process the observer sees, which only Windows can do. The
# windows-runtime job runs the module and refuses a skip, and its floor moves
# 984 -> 1014: its sixteen modules now carry 1020.
#
# THE TOKEN'S SESSION IS READ AND RECORDED, measured from a fresh collection
# of this tree: tests/test_executor_launch.py grows 97 -> 98 (a token whose
# session was not read is refused), floor band(98) = 89. 8129 collect across
# 167 modules; the module-floor sum rises by 1 to 7398 and the aggregate
# follows to 7406, keeping the same 8 above it; band(n) 7316 -> 7317, the
# room below what collects stays 723, and the slack the bands grant stays
# 731. NO SKIP IS ADDED: the Windows reading joins a Windows test that
# already runs. The windows-runtime job's floor moves 1014 -> 1015: its
# sixteen modules now carry 1021.
#
# THE GATE LAUNCH CARRIES AN ARGUMENT ARRAY AND FORGE'S STANDARD INPUT
# (A-068), measured from a fresh collection of this tree:
# tests/test_provider_gate.py grows 61 -> 87, floor band(61) = 55 ->
# band(87) = 79. 8155 collect across 167 modules; the module-floor sum rises
# by 24 to 7422 and the aggregate follows to 7430, keeping the same 8 above
# it; band(n) 7317 -> 7340, the room below what collects 723 -> 725, and the
# slack the bands grant 731 -> 733. THE MODULE'S DECLARED SKIPS GO FROM SIX
# IDENTITIES TO EIGHT, nine cases: one renamed, the console check replaced by
# the pipe check, the refused-class demonstration replaced by -File's, and
# two added, one of them two policies (EXPECTED_SKIP_CASES). The
# windows-runtime job runs the module and refuses a skip, and its floor
# moves 1015 -> 1041: its sixteen modules now carry 1047.
#
# THE INSTALLER TOOLCHAIN'S FETCH ASKS AGAIN ON A PASSING FAILURE (A-069),
# measured from a fresh collection of this tree:
# tests/test_nsis_toolchain.py grows 196 -> 223, floor band(196) = 177 ->
# band(223) = 201. 8182 collect across 167 modules; the module-floor sum
# rises by 24 to 7446 and the aggregate follows to 7454, keeping the same 8
# above it; band(n) 7340 -> 7364, the room below what collects 725 -> 728,
# and the slack the bands grant 733 -> 736. NO SKIP IS ADDED, and the
# windows-runtime job does not run the module, so its floor is unchanged.
#
# THE INSTALLER TOOLCHAIN JOBS CACHE THE BUILD PACKAGES (A-070), measured
# from a fresh collection of this tree: tests/test_nsis_toolchain.py grows
# 223 -> 241, floor band(223) = 201 -> band(241) = 217. 8200 collect across
# 167 modules; the module-floor sum rises by 16 to 7462 and the aggregate
# follows to 7470, keeping the same 8 above it; band(n) 7364 -> 7380, the
# room below what collects 728 -> 730, and the slack the bands grant
# 736 -> 738. NO SKIP IS ADDED, and the windows-runtime job does not run
# the module.
#
# A COMBINED CODEX MEASUREMENT HAS A PRODUCER AND A LOADER (A-071),
# measured from a fresh collection of the three modules this change touches:
# tests/test_codex_confinement_admission.py grows 106 -> 362, floor
# band(106) = 96 -> band(362) = 326; tests/test_principal_separation_v2.py
# grows 110 -> 148, floor band(110) = 99 -> band(148) = 134; and
# tests/test_codex_confinement_producer.py is new at 55, floor band(55) = 50.
# 8549 collect across 168 modules; the module-floor sum rises by 315 to 7777
# and the aggregate follows to 7785, keeping the same 8 above it; band(n)
# 7380 -> 7695, the room below what collects 730 -> 764, and the slack the
# bands grant 738 -> 772. ONE SKIP IS ADDED, one identity, one case: the real
# token read, declared off Windows. The windows-runtime job now runs
# tests/test_principal_separation_v2.py and refuses a skip, and its floor
# moves 1041 -> 1189: its seventeen modules now carry 1195.
#
# ITS REVIEW REPAIR (A-071) re-derives both surface arms in the combined
# loader, loads the format for codex alone, and refuses an empty or malformed
# identity, measured from a fresh collection of the same three modules:
# tests/test_codex_confinement_admission.py 362 -> 469, floor 326 -> 423;
# tests/test_codex_confinement_producer.py 55 -> 58, floor 50 -> 53; and
# tests/test_principal_separation_v2.py 148 -> 154, floor 134 -> 139. 8665
# collect across 168 modules; the module-floor sum rises by 105 to 7882 and
# the aggregate follows to 7890, keeping the same 8 above it; band(n)
# 7695 -> 7799, the room below what collects 764 -> 775, and the slack the
# bands grant 772 -> 783. NO SKIP IS ADDED. The windows-runtime job's
# seventeen modules now carry 1201, so its floor moves 1189 -> 1195.
#
# ITS SECOND REVIEW REPAIR holds the loader to the producer's validators by a
# differential over every path of both arms, restates the reason sentences
# and the subject and surface keys, and requires canonical SIDs:
# tests/test_codex_confinement_admission.py 469 -> 497, floor 423 -> 448.
# 8693 collect across 168 modules; the module-floor sum rises by 25 to 7907
# and the aggregate follows to 7915, keeping the same 8 above it; band(n)
# 7799 -> 7824, the room below what collects 775 -> 778, and the slack the
# bands grant 783 -> 786. NO SKIP IS ADDED, and the windows-runtime job does
# not run the module.
#
# ITS THIRD REVIEW REPAIR adds the paired walk, one deadline predicate and a
# reachable measurement arm: tests/test_codex_confinement_admission.py
# 497 -> 503, floor 448 -> 453. 8699 collect across 168 modules; the
# module-floor sum rises by 5 to 7912 and the aggregate follows to 7920,
# keeping the same 8 above it; band(n) 7824 -> 7830, the room below what
# collects 778 -> 779, and the slack the bands grant 786 -> 787. NO SKIP IS
# ADDED, and the windows-runtime job does not run the module.
#
# (rows below):
#
#     collected across tests/     8699   (168 modules)
#     sum of the module floors    7912
#     band(8699) = ceil(0.9*n)    7830
#     MINIMUM_COLLECTED           7920
#     above the module sum          8
#     below what collects         779
#
# TRANCHE C SLICE C4a ADDS ONE MODULE, and its REPAIR ROUND grew that module
# 53 -> 110 and tests/test_evidence_binding.py 21 -> 27 (the revision-binding resolvability
# proofs, rewritten to need no specimen commit after the first version SKIPPED
# in CI and the census refused the undeclared skip). MINIMUM_COLLECTED RISES
# 3327 -> 3375 -> 3429 -> 3432, each step re-measured rather than extrapolated. The first draft of this round left it at 3327 on the reasoning
# that 3327 still clears band(3677) = 3310 -- true, and beside the point, which
# `test_the_aggregate_floor_sits_above_the_sum_of_the_module_floors` said in one
# line: the module floors now sum to 3367, so an aggregate of 3327 could refuse
# nothing they already accept and was decoration. The margin above the sum is
# held at 8, the value it had before this round, rather than recomputed to
# whatever the new numbers happened to allow. NO PROVIDER ROW MOVED and no skip
# is added.
#
# THE THIRD CODEX ROUND ADDS THREE TESTS AND NO MODULE.
# tests/test_standing_development_obligations.py collects 142 -> 145 (floor
# band(142) = 128 -> band(145) = 131): the alias rooted below the repository
# root, the identity traversal that follows no link and refuses past its
# bound, and the unfollowed link that nothing looks beyond. The module-floor
# sum rises by three to 3236 and the aggregate follows to 3244, keeping the
# same 8 above it; the suite collects 3531 -> 3534, band(n) 3178 -> 3181, and
# the working room below the floor stays 290. THE SLACK THE BANDS GRANT stays
# 298: the module and its floor each moved by three. Twelve declared symlink
# skips in the standing module now rather than ten: the two new link shapes.
# NO PROVIDER ROW MOVED.
#
# THE FOURTH CODEX ROUND ADDS TWO TESTS AND NO MODULE.
# tests/test_standing_development_obligations.py collects 145 -> 147 (floor
# band(145) = 131 -> band(147) = 133): the stat failure that refuses the
# identity traversal whole rather than leaving a directory out, and the
# traversal that scans each directory once whatever its aliases. Both run
# everywhere -- the entries are supplied to the traversal, not built on disk
# -- so no skip is declared. The module-floor sum rises by two to 3238 and
# the aggregate follows to 3246, keeping the same 8 above it; the suite
# collects 3534 -> 3536, band(n) 3181 -> 3183, and the working room below
# the floor stays 290. THE SLACK THE BANDS GRANT stays 298: the module and
# its floor each moved by two. NO PROVIDER ROW MOVED.
#
# THE SIXTH CODEX ROUND REDESIGNS THE CONFINEMENT AND THE MODULE SHRINKS.
# The pathname walk could not hold its claim under concurrent namespace
# mutation (three races measured), so the checker judges through held
# descriptors now, follows no link at all, and refuses a private overlay
# outright where no handle backend exists (Windows). The tests over what
# was removed went with it: the reparse-point classifier (8 cases), the
# Windows link-target rule (15), the fake-link precedence test, the
# retargeted-link pair (2), the unfollowed-link resolution spy, and the two
# fifth-round lstat-failure pins whose subjects no longer exist -- 30
# collected items -- while eleven pins of the new properties arrived: every
# lookup relative to a held directory, a plain entry swapped for a link
# between inspection and open (2 cases), a component that cannot be
# inspected, a queued directory swapped before its scan, exclusive
# disposition creation, a hard-linked overlay, a link refused where it sits
# with nothing beyond it consulted, the fail-closed platform without the
# backend, one identity snapshot per judgment, and the root handle bound to
# the running checker; the double-slash pin now takes the given path rather
# than a link target. tests/test_standing_development_obligations.py
# collects 149 -> 131 (floor band(149) = 135 -> band(131) = 118), a
# DELIBERATE shrink of a module whose subject changed, not a silent one.
# tests/test_standing_obligations_windows.py stays at 7 with its six
# junction proofs now holding the platform refusal and one new proof that
# public-registry admission still runs there; the classifier proof it lost
# had no subject left. The module-floor sum falls by seventeen to 3223 and
# the aggregate follows to 3231, keeping the same 8 above it; the suite
# collects 3538 -> 3520, band(n) 3185 -> 3168, and the working room below
# the floor 290 -> 289. THE SLACK THE BANDS GRANT moves 298 -> 297: the
# standing module sits 13 above its band rather than 14. Eighteen declared
# symlink skips in the standing module now rather than thirteen, one of
# them two cases. NO PROVIDER ROW MOVED.
#
# THE SEVENTH CODEX ROUND ADDS TWO TESTS AND NO MODULE.
# tests/test_standing_development_obligations.py collects 131 -> 133 (floor
# band(131) = 118 -> band(133) = 120): the checkout path substituted after
# the checker was loaded, three ways, each refused (a real symlink, so a
# declared symlink skip on Windows -- the nineteenth), and the mount change
# spanning the walk, refused by the second census (no fixture a workstation
# cannot build, but a judgment the platform without the handle backend never
# makes, so a declared skip of its own kind there). The module-floor sum
# rises by two to 3232 and the aggregate follows to 3240, keeping the same 8
# above it; the suite collects 3527 -> 3529, band(n) 3175 -> 3177, and the
# working room below the floor stays 289. THE SLACK THE BANDS GRANT stays
# 297: the module and its floor each moved by two. Nineteen declared symlink
# skips in the standing module now rather than eighteen, and one skip of the
# handle-backend kind. NO PROVIDER ROW MOVED.
#
# THE FIFTH CODEX ROUND ADDS TWO TESTS AND NO MODULE.
# tests/test_standing_development_obligations.py collects 147 -> 149 (floor
# band(147) = 133 -> band(149) = 135): the component the walk cannot lstat
# that refuses the path rather than being stepped past (a real link chain,
# so a declared symlink skip -- the thirteenth), and the ancestor whose
# identity cannot be read that refuses rather than being skipped (runs
# everywhere). The module-floor sum rises by two to 3240 and the aggregate
# follows to 3248, keeping the same 8 above it; the suite collects 3536 ->
# 3538, band(n) 3183 -> 3185, and the working room below the floor stays
# 290. THE SLACK THE BANDS GRANT stays 298: the module and its floor each
# moved by two. NO PROVIDER ROW MOVED.
#
# THE SIXTH RECONCILIATION OF PR #51, with main as it stood after Tranche G
# and its second round (the two paragraphs beside the constant below, main's
# own), moves that tranche's one module into this tree and adds no module of
# its own: tests/test_actor_declaration_boundary.py collects 7 (floor
# band(7) = 7) here as it did on main, so 116 modules stand. The rows above
# were RE-MEASURED from a fresh collection of this merged tree, not summed
# from either side's rows: 116 modules collect 3527, the module floors sum
# to 3230, band(n) is 3175. The aggregate follows the rule both sides carry
# -- the module sum plus 8 -- and lands at 3238, which is main's 3109 raised
# by the floors this branch adds (the standing module's 118, the Windows
# module's 7 and the four the document sweep gained) and this branch's 3231
# raised by seven, the new module's own floor; the room above the module sum
# is 8 again and the room below what collects is 289, unchanged, because the
# collection and the aggregate each rose by seven. THE SLACK THE BANDS GRANT
# is unchanged at 297: band(7) = 7 leaves the new module zero, so nothing
# moved. The windows-latest job's floor does not move either: a collection
# of the seven modules its command names gives 283 again on this tree
# (7/14/15/23/54/73/97), because Tranche G renamed a test in
# tests/test_windows_runtime.py and added none, so 277 stands. Where main's
# two Tranche G paragraphs say that job's floor is 263 over six modules,
# they describe main, which does not carry the standing module; here the
# job runs seven and the fifth reconciliation's 277 is the floor. Every
# generated evidence artifact was regenerated over this merged tree rather
# than taken from either side.
#
# THE FIFTH RECONCILIATION OF PR #51, with main as it stood after the
# launcher-pipe repair below, moves that repair's one row into this tree and
# adds no module of its own: tests/test_windows_bundle.py collects 53 -> 54
# (floor band(53) = 48 -> band(54) = 49) here as it did on main. The rows
# above were RE-MEASURED from a fresh collection of this merged tree, not
# summed from either side's rows: 115 modules collect 3531, the module
# floors sum to 3233, band(n) is 3178. The aggregate follows main's own
# rule for this tree -- the module sum plus 8 -- and lands at 3241, which is
# main's 3102 raised by the standing-obligation floors this branch adds and
# this branch's 3239 raised by two, the same two units main added for the
# same reason; the room above the module sum is 8 again and the room below
# what collects is 290. THE SLACK THE BANDS GRANT is 298: band(54) = 49 leaves
# the bundle module the same 5 that band(53) = 48 did, so nothing moved. The
# windows-latest job's floor moves with the bundle module's one new test,
# 276 -> 277 over seven modules, from a collection of those modules rather
# than from either side's arithmetic. Every generated evidence artifact was
# regenerated over this merged tree rather than taken from either side.
#
# THE FOURTH RECONCILIATION OF PR #51, with main as it stood after the
# vanished-entry repair below, moves that repair's one row into this tree and
# adds no module of its own: tests/test_provider_authority_boundary.py
# collects 102 -> 103 (floor band(102) = 92 -> band(103) = 93) here as it did
# on main. The module-floor sum rises by one to 3232 and the suite collects
# 3529 -> 3530; band(n) stays 3177, because ceil(0.9 * 3530) is 3177 too.
# MINIMUM_COLLECTED does not move, exactly as main chose not to move it for
# the same one-test change, so the room above the module sum falls 8 -> 7
# while the room below what collects rises 290 -> 291. The slack the
# per-module bands grant stays 298: the module and its floor each moved by
# one. Every generated evidence artifact was regenerated over this merged
# tree rather than taken from either side.
#
# THE VANISHED-ENTRY REPAIR MOVED THE SAME ROW AND ADDED NO MODULE. One test in
# tests/test_provider_authority_boundary.py, 102 -> 103 (floor band(102) = 92 ->
# band(103) = 93), for the CI race described at that module's floor above;
# MINIMUM_COLLECTED did not move. The slack the per-module bands grant was
# unchanged: the module and its floor each moved by one. ITS SUITE-WIDE
# TOTALS ARE NOT KEPT HERE, for the reason the Tranche E paragraph below
# gives: they described main before this reconciliation and are false of
# this tree; the paragraph above carries the merged measurement.
#
# THE LAUNCHER-PIPE REPAIR MOVES ONE ROW AND ADDS NO MODULE. The unscripted
# smoke test lives in the module that already holds the smoke, so
# tests/test_windows_bundle.py collects 53 -> 54 (floor band(53) = 48 ->
# band(54) = 49) and 113 modules still stand. The rows above were re-measured
# from a fresh collection after this slice was rebased onto the vanished-entry
# repair below, and they are NOT this slice's old rows plus that repair's: the
# module-floor sum rises by one to 3094 and the suite collects
# 3376 -> 3377, so band(n) goes 3039 -> 3040,
# but the AGGREGATE RISES BY TWO, 3100 -> 3102. That second unit
# is not this slice's row moving twice. The repair below raised the module sum
# and left MINIMUM_COLLECTED standing, so the room above the sum had fallen to
# 7; putting this slice's floor at sum + 8 restores the margin this block has
# carried since it was written. The working room below what collects therefore
# FALLS 276 -> 275, because the collection rose by one and the
# aggregate by two -- the one row a merge of the two slices would have got
# wrong in both directions at once. The slack the bands grant is unchanged at
# 283: band(54) = 49 leaves this module the same 5 that band(53) = 48 did. ONE
# skip is added, declared by identity above -- the test is Windows-only because
# the defect is a Windows CreateProcess property -- and the windows-latest
# job's own floor moves with it, 262 -> 263, because that job runs this module.
#
# THE VANISHED-ENTRY REPAIR MOVED A DIFFERENT ROW AND ADDED NO MODULE. One test
# in tests/test_provider_authority_boundary.py, 102 -> 103 (floor
# band(102) = 92 -> band(103) = 93), for the CI race described at that module's
# floor above. It never skips -- the vanishing is injected at the listing, not
# raced, so it needs no threads and no platform -- and no provider row moved.
# ITS SUITE-WIDE TOTALS ARE NOT KEPT HERE. They described the tree before the
# slice above and are false of this one, and a superseded measurement left
# standing beside the thing it no longer measures is precisely the rot this
# block exists to stop -- and a rebase is the one moment that manufactures it
# wholesale. What survives a later slice is the module delta.
#
# TRANCHE E MOVED THAT SAME ROW AND ADDED NO MODULE. The process witness lives
# in the module that already holds the seal boundary, so
# tests/test_provider_authority_boundary.py collected 96 -> 102 (floor
# band(96) = 87 -> band(102) = 92) and 113 modules still stood. No provider row
# moved and no skip was added: the six new rows need neither a junction nor a
# symlink, only a byte-for-byte copy of two directories, so they execute on
# every platform. ITS SUITE-WIDE TOTALS ARE NOT KEPT HERE EITHER, for the
# reason given one paragraph up.
#
# The two margins are ROWS now, not prose. A review moved the constant and its
# row together to 1650 and left the sentences saying "15 above the sum" and
# "116 below what actually collects" -- both then wrong by 38 -- and every
# guard stayed green, because the guard checked the rows and nothing
# read the three hand-derived numbers beside them. Two of those three are
# rows now. The third stayed in prose and has gone stale TWICE since: it
# said 152 when the bands granted 163, was corrected to 163 in the same
# commit that raised two floors and made the answer 166, and two
# independent reviews found it again at 166. Five rots in the comment
# whose whole subject is that prose beside a constant is not a measurement
# of it. It is prose because it is a DERIVED quantity -- the sum of the
# per-module slacks -- and every derived quantity here that was promoted
# to a row stopped rotting. This one is the last, and it is now checked:
# `test_the_slack_the_bands_grant_is_the_measured_sum`.
#
# Being above the module sum is the only thing that makes the aggregate a
# gate at all: at or below it, any report satisfying every module floor also
# satisfies the aggregate, and it is a declared check that cannot reach a
# verdict of its own. Being below what collects is the working room; the
# per-module bands already grant 787 in total, and the aggregate refuses
# shrinkage spread thinly enough to stay inside every individual band.
#
# The two bounds are held by
# `test_the_aggregate_floor_sits_above_the_sum_of_the_module_floors` and
# `test_the_floor_sits_below_the_current_suite_and_above_nothing`. Neither of
# them used to read this comment, which is why it could rot twice while both
# stayed green: prose beside a constant is not a measurement of it.
#
# THAT IS NOW CLOSED. The guard named next parses the SIX rows above and
# compares each against the live value, and the collection test compares the
# first row against what it actually collected. A third rot is a red test,
# not a review finding. The guard is
# `test_the_aggregate_floor_comment_states_the_measured_numbers`.
#
# Two test names in the paragraph this replaces DID NOT EXIST -- prose citing
# guards nobody ever wrote, which is the same failure one level up, and a
# third draft of this very comment broke a real name across a line so that it
# cited nothing either. Every backticked `test_...` in this block is now
# checked against the suite by that same guard, so a cited name that does not
# resolve is red rather than reassuring.
#
# A SIXTH rot, and a new shape: a Tranche C rebase spliced the constant below
# into the MIDDLE of the "working room" sentence twenty-one lines up and left
# that sentence's second clause standing HERE, where the constant belongs.
# Every guard stayed green -- the slack figure was still correct and still
# findable, because the guard that reads it searches the whole file for the
# phrase and cannot see where the phrase sits. So the numbers did not drift
# this time; the PROSE AND THE CONSTANT drifted apart from each other, which
# no guard in this file measures and a reader meets first. Recorded rather
# than silently repaired, because the file whose subject is that prose beside
# a constant is not a measurement of it had its own prose cut in half by a
# merge for two review rounds.
#
# TRANCHE G ADDS ONE MODULE AND SIX ROWS, and moves nothing else. The suite
# collects 3377 -> 3383 and 113 modules become 114:
# `tests/test_actor_declaration_boundary.py` is new at 6 collected, floor
# band(6) = 6, and it is REQUIRED because the property it holds is a census of
# the routes that read a self-declared actor. Nothing else moved --
# `tests/test_windows_runtime.py` still collects 97 against floor 88, because
# Tranche G RENAMED one of its tests and widened its assertions rather than
# adding a row. The module-floor sum therefore rises by exactly six,
# 3094 -> 3100, the aggregate follows to 3108, and the margin above the sum
# stays 8. The working room below what collects is UNCHANGED at 275: the
# collection and the aggregate each rose by six, which is the one row a
# careless edit here would move in the wrong direction. band(n) goes
# 3040 -> 3045 and grants this module the slack its own floor already implies
# -- band(6) = 6 leaves zero, so the total slack the bands grant is unchanged
# at 283. NO SKIP IS ADDED: the new module runs everywhere, so the
# windows-runtime job's own floor is untouched at 263 -- that job runs six
# named modules and this is not one of them.
#
# TRANCHE G ROUND 2 ADDS ONE ROW TO THAT SAME MODULE AND NO MODULE. The rows
# above are re-measured for this head and are NOT the paragraph above's plus
# one: a superseded measurement left standing beside the thing it no longer
# measures is the rot this block exists to stop. The suite collects
# 3383 -> 3384 and 114 modules still stand, because the new row is
# `test_the_ready_line_defers_to_the_record_and_claims_nobody` in the module
# that already holds the interlock. Its floor moves band(6) = 6 -> band(7) = 7,
# so the module sum rises by exactly one, 3100 -> 3101, and the aggregate
# follows to 3109 to hold the margin above the sum at 8. The working room below
# what collects is UNCHANGED at 275 -- the collection and the aggregate each
# rose by one, which is the row a careless edit moves in two directions at
# once. band(n) goes 3045 -> 3046. THE SLACK THE BANDS GRANT IS UNCHANGED AT
# 283: band(7) = 7 leaves this module zero, exactly as band(6) = 6 did, so the
# figure `test_the_slack_the_bands_grant_is_the_measured_sum` reads does not
# move. Nothing else moved: the three route-refusal tests this round rewrote
# assert on a different string, and one test was RENAMED
# (`..._only_by_a_person` -> `..._only_by_a_declared_human`, its own name having
# become the retired claim), neither of which is a row. No skip is added and
# the windows-runtime job's floor is untouched at 263.
#
# THE APPEARING-ENTRY REPAIR ADDS THREE ROWS TO ONE EXISTING MODULE AND NO
# MODULE. This slice was REBASED onto a head that had itself moved the census,
# so the rows above are re-measured from a fresh collection on THIS head and
# are neither the paragraph above's plus three nor the pre-rebase branch's
# carried forward. Both would have been arithmetic about a tree that never
# existed. The suite collects 3529 -> 3532 and 116 modules still stand,
# because all three rows land in `tests/test_provider_authority_boundary.py`
# -- the module whose own rollback helper hit the race in CI, and which
# already holds the vanishing-entry sibling these sit beside. Its floor moves
# band(103) = 93 -> band(106) = 96, so the module sum rises by exactly three,
# 3232 -> 3235, and the aggregate follows to 3243 to hold the margin above the
# sum at 8. The working room below what collects is UNCHANGED at 289 -- the
# collection and the aggregate each rose by three, which is the row a careless
# edit moves in two directions at once. The AGGREGATE band row goes
# 3177 -> 3179, a rise of two where the collection rose by three, because
# `ceil(0.9n)` is not linear and 0.9 * 3529 had already been rounded up;
# the MODULE's own band rose by three, and the two are different quantities.
# THE SLACK THE BANDS GRANT IS UNCHANGED AT 297: the module collects 10 above
# its floor at 106 exactly as it did at 103, because band(106) - band(103) is
# three where the module moved three. NO SKIP IS ADDED -- the appearance is
# injected at the listing, so the pins need no threads, no concurrent writer
# and no platform -- and the windows-runtime job's floor is untouched at 277,
# because that job runs SEVEN named modules and this is not one of them.
#
# THE DIRECTORY-MODE REPAIR ADDS ONE ROW TO THAT SAME MODULE AND NO MODULE.
# The three rows above went RED ON ALL FOUR LINUX JOBS, on a `0o600` the
# handler had been applying to directories since long before them, so the row
# added here pins the mode the handler chooses rather than the traversal it
# restores -- see the comment beside the module's floor. The suite collects
# 3532 -> 3533 and 116 modules still stand, because the row lands in
# `tests/test_provider_authority_boundary.py` beside the pins it repairs. Its
# floor moves band(106) = 96 -> band(107) = 97, so the module sum rises by
# exactly one, 3235 -> 3236, and the aggregate follows to 3244 to hold the
# margin above the sum at 8. The working room below what collects is UNCHANGED
# at 289 -- the collection and the aggregate each rose by one, which is the row
# a careless edit moves in two directions at once. The AGGREGATE band row goes
# 3179 -> 3180, a rise of one that happens to match the collection's, which the
# round above should be read as warning is a coincidence of where `ceil(0.9n)`
# falls and not a rule. THE SLACK THE BANDS GRANT IS UNCHANGED AT 297: the
# module collects 10 above its floor at 107 exactly as it did at 106, because
# band(107) - band(106) is one where the module moved one. NO SKIP IS ADDED --
# the appearing entry and the refusing `unlink` are both injected -- and the
# windows-runtime job's floor is untouched at 277, for the same reason.
# TRANCHE F ADDS TWO MODULES AND THIRTY-FOUR TESTS.
# `tests/test_digest_coverage.py` is new at 10 collected (floor band(10) = 9)
# and `tests/test_content_bound_transitions.py` at 24 (floor band(24) = 22),
# so 118 modules stand. NO EXISTING MODULE MOVED: the slice changed fixtures
# and expectations in SIX modules -- `tests/test_basic_user_journey.py` (50),
# `tests/test_experience_contract.py` (20), `tests/test_build_trigger.py`
# (10), `tests/test_actor_declaration_boundary.py` (7),
# `tests/test_provider_authority_boundary.py` (107) and
# `tests/test_governed_provider_eligibility.py` (16) -- without adding or
# removing a case in any of them, so every one of those floors is the band of
# what its module collects exactly as before. Those six built lifecycles that
# entered CONFIRM with no evidence, which the contract now requires; each
# presents a specimen `brd_requirements` reference, as
# `tests/test_experience_contract.py` already did.
# The module-floor sum rises by 31 to 3267 and the aggregate follows to 3275,
# keeping the same 8 above it; the suite collects 3533 -> 3567, band(n)
# 3180 -> 3211, and the working room below the floor 289 -> 292. THE SLACK
# THE BANDS GRANT rises by 3, from 297 to 300: each new module sits above its
# own band by the rounding of `ceil(0.9n)` -- 1 for the module of 10 and 2
# for the module of 24 -- and nothing else moved. NO SKIP IS ADDED: both
# modules run everywhere, over `tmp_path` stores and the in-process test
# client, with no platform, no network and no provider. The windows-runtime
# job's floor is untouched at 277, because that job runs SEVEN named modules
# and neither of these is one of them.
#
# TRANCHE F ROUND 2 ADDS NINE TESTS, ONE ROW AND NO MODULE. Every one lands in
# `tests/test_content_bound_transitions.py`, beside the pins whose defects
# three review lanes found: the build setup's one-lock property, the GOVERN
# dead end's headline, the reference-format owner (a refused backend, a
# trailing newline, producer/parser agreement), one BRD sentence for the route
# and the projection, `passed` honoured by the binding reader, the CONFIRM
# headline, and a guard on the A-032 pin's own section slice. So 118 modules
# still stand and exactly ONE floor moves: band(24) = 22 -> band(33) = 30. The
# module-floor sum rises by 8 to 3275 and the aggregate follows to 3283,
# keeping the same 8 above it; the suite collects 3567 -> 3576 and band(n)
# 3211 -> 3219. THE WORKING ROOM BELOW WHAT COLLECTS RISES BY ONE, 292 -> 293,
# and so does THE SLACK THE BANDS GRANT, 300 -> 301: the module sits 3 above
# its band at 33 where it sat 2 at 24, which is the rounding of `ceil(0.9n)`
# and nothing else. Nine collected against a floor rising by eight is that
# same one. NO SKIP IS ADDED, and the windows-runtime job's floor is untouched
# at 277 for the reason above.
#
# TRANCHE H ADDS ONE MODULE AND FIVE ROWS TO AN EXISTING ONE. Re-measured from
# a fresh collection on THIS head rather than carried forward, because
# arithmetic about a tree nobody collected is how these rows went stale twice.
# `tests/test_claude_confinement_admission.py` is new and collects 26 (floor
# band(26) = 24): the shipped Claude record refused by the real verifier, the
# positive twin accepted so the criterion is applied rather than restated, both
# subject bindings, the platform binding, the harness read by AST for any argv
# that could start a provider session, the ambient control proved unloadable as
# probes, the adapter's command tuple beside its fourteen absent isolation
# flags, and the A-033 limit pinned in the affirmative.
# `tests/test_governed_provider_eligibility.py` collects 16 -> 21 (floor
# band(16) = 15 -> band(21) = 19) for the platform axis. NO OTHER MODULE MOVES:
# `tests/test_codex_confinement_admission.py` stands at 106 (one test was
# RENAMED and rewritten in place, which moves no count) and
# `tests/test_provider_authority_boundary.py` at 107. The two document-sweep
# modules were re-collected specifically to check the new governance document
# did not enter their parametrised sweeps, and they stand at 159 and 204.
# The module-floor sum rises by 28 to 3264 -- 24 for the new module and 4 for
# the raised one -- and the aggregate follows to 3272, holding the margin above
# the sum at 8. The suite collects 3533 -> 3564 and 117 modules stand. The
# AGGREGATE band row goes 3180 -> 3208, a rise of 28 that happens to match the
# floor sum's; as an earlier round warns, that is where `ceil(0.9n)` fell and
# not a rule. The working room below what collects rises 289 -> 292, because
# the collection rose by 31 while the aggregate rose by 28. THE SLACK THE BANDS
# GRANT rises 297 -> 300: the new module sits 2 above its own band and the
# raised one now sits 2 above its band where it sat 1. NO SKIP IS ADDED, and
# THE WINDOWS-RUNTIME JOB'S FLOOR IS UNTOUCHED AT 277 -- measured, not assumed:
# its seven modules still collect 7/14/15/23/54/73/97 (sum 283, floor
# 283 - 7 + 1), because the new module is not one of them and neither
# `test_provider_execution.py` nor `test_control_plane_authority.py` gained a
# row. NO PROVIDER ROW MOVED: `PROVIDER_CONFINEMENT` gained a PLATFORM axis and
# `claude` on `windows` stays `none`, now as a measured state (A-033).
#
# TRANCHE H'S SECOND ROUND ADDS FOURTEEN ROWS AND NO MODULE. Re-measured from a
# fresh collection on this head, as above. `tests/test_claude_confinement_
# admission.py` collects 26 -> 32 (floor band(26) = 24 -> band(32) = 29): the
# harness's AST pin was REPLACED by four structural rules after an independent
# review walked past it three ways, and two platform-mechanism pins plus a
# subject-revision pin were added. `tests/test_governed_provider_eligibility.py`
# collects 21 -> 27 (floor band(21) = 19 -> band(27) = 25): the platform mapping
# as a census literal, its three keys driven under a patched `sys.platform`, the
# fail-closed default reached, and the refused-branch finding. ONE MODULE
# OUTSIDE THE TRANCHE MOVES: `tests/test_architecture_security.py` collects
# 7 -> 9 (floor band(7) = 7 -> band(9) = 9) for the provider contract's purity
# rule, which is an architecture-gate pin and belongs beside its two neighbours
# rather than in a tranche module. NO OTHER MODULE MOVES.
# The module-floor sum rises by 13 to 3277 -- 5, 6 and 2 -- and the aggregate
# follows to 3285, holding the margin above the sum at 8. The suite collects
# 3564 -> 3578 and 117 modules stand. The AGGREGATE band row goes 3208 -> 3221,
# a rise of 13 that again matches the floor sum's rise by coincidence of where
# `ceil(0.9n)` falls. The working room below what collects rises 292 -> 293,
# because the collection rose by 14 while the aggregate rose by 13. THE SLACK
# THE BANDS GRANT rises 300 -> 301: the admission module now sits 3 above its
# band where it sat 2, and the other two sit exactly where they sat. NO SKIP IS
# ADDED, and THE WINDOWS-RUNTIME JOB'S FLOOR IS UNTOUCHED AT 277 -- its seven
# modules still collect 7/14/15/23/54/73/97 (sum 283, floor 283 - 7 + 1), none
# of them being a module this round touched. NO PROVIDER ROW MOVED:
# `PROVIDER_CONFINEMENT["claude"]["windows"]` is still `none`.
#
# TRANCHE H'S THIRD ROUND ADDS ONE ROW AND NO MODULE. Re-measured from a fresh
# collection on this head, as above. `tests/test_claude_confinement_
# admission.py` collects 32 -> 33 (floor band(32) = 29 -> band(33) = 30): a pin
# holding A-033 to naming each of the five spellings that walked past the
# harness's structural rule in a second in-session adversarial sweep. The round corrected three
# governed texts that claimed the rule refused ANY spawn call and did NOT widen
# the rule, so the correction is a claim and the pin is what keeps it honest.
# NO OTHER MODULE MOVES. `tests/test_governed_provider_eligibility.py` stands
# at 27 -- two arms were repaired in place, which moves no count -- and
# `tests/test_recorded_measurements.py` stands at 204, which was MEASURED
# rather than assumed: the CHANGELOG paragraph this round rewrote first wrapped
# two lines into the shape `<single-token key><gap><value>`, which that
# module's transcript recogniser reads as a machine record, and CHANGELOG.md
# entered its corpus and added five parametrised cases (204 -> 209). The
# wrapping was the transcript, not the prose, so the paragraph was reflowed and
# the corpus is the 34 documents it was.
# The module-floor sum rises by one to 3278 and the aggregate follows to 3286,
# holding the margin above the sum at 8. The suite collects 3578 -> 3579 and
# 117 modules stand. The AGGREGATE band row goes 3221 -> 3222. The working room
# below what collects is UNCHANGED at 293, because the collection and the
# aggregate each rose by one. THE SLACK THE BANDS GRANT IS UNCHANGED AT 301:
# the admission module sits 3 above its band at 33 exactly as it did at 32,
# because band(33) - band(32) is one where the module moved one. NO SKIP IS
# ADDED, and THE WINDOWS-RUNTIME JOB'S FLOOR IS UNTOUCHED AT 277 -- its seven
# modules still collect 7/14/15/23/54/73/97 (sum 283, floor 283 - 7 + 1), none
# of them being a module this round touched. NO PROVIDER ROW MOVED:
# `PROVIDER_CONFINEMENT["claude"]["windows"]` is still `none`, and this round
# took no admission of any kind.
#
# TRANCHE H'S FOURTH ROUND ADDS TWO ROWS AND NO MODULE. Re-measured from a
# fresh collection on this head. `tests/test_claude_confinement_admission.py`
# collects 33 -> 35 (floor band(33) = 30 -> band(35) = 32): a specimen table
# driving that module's own `_dotted`/`_starts_a_process` over eight call
# spellings, and a pin holding all three governed texts to the measured bound
# while refusing the retired universal wording. The third round's correction
# had itself introduced a false sentence -- that a `ctypes` handle was refused
# in its one-expression form and not in its two-step form -- and nothing held
# the corrected claim, so the retired overclaim could be restored in each of
# the three texts with every test still green. The module-floor sum rises by
# two to 3280 and the aggregate follows to 3288, holding the margin above the
# sum at 8. The suite collects 3579 -> 3581 and 117 modules stand. The
# AGGREGATE band row goes 3222 -> 3223. The working room below what collects
# is UNCHANGED at 293, because the collection and the aggregate each rose by
# two. THE SLACK THE BANDS GRANT IS UNCHANGED AT 301: the admission module sits
# 3 above its band at 35 exactly as it did at 33. `tests/test_recorded_
# measurements.py` STANDS AT 204, measured rather than assumed after this round
# rewrote the CHANGELOG paragraph again -- the wrapping that enrolled that file
# into the corpus last round did not recur. NO SKIP IS ADDED, and THE
# WINDOWS-RUNTIME JOB'S FLOOR IS UNTOUCHED AT 277 -- its seven modules still
# collect 7/14/15/23/54/73/97 (sum 283, floor 283 - 7 + 1), none of them being
# a module this round touched. NO PROVIDER ROW MOVED:
# `PROVIDER_CONFINEMENT["claude"]["windows"]` is still `none`, and this round
# took no admission of any kind.
MINIMUM_COLLECTED = 7920
#
# TRANCHES F AND H MEET HERE, AND EVERY FIGURE ABOVE WAS RECOUNTED RATHER THAN
# ADDED UP. Both branches moved this file, so neither side's rows described the
# tree that exists now: F's said 3576 across 118 modules, H's said 3581 across
# 117, and the merged tree collects 3624 across 119 -- F's two new modules and
# H's one, with no module in common. The per-module floors needed NO change at
# all, which is the useful thing to record: every declared floor already equals
# `band(collected)` for its own module, because each side declared its own rows
# correctly and the two sets do not overlap. So only the aggregates moved --
# the floor sum to 3319 and MINIMUM_COLLECTED to 3327, holding the same 8 above
# it -- and THE SLACK THE BANDS GRANT is 316, summed over the merged counts
# rather than carried from either side's 301. The working room below what
# collects is 297. The windows-runtime job's floor is untouched at 277:
# neither branch changed any of its seven modules.
#
# A NOTE ON HOW THIS WAS DERIVED, because the first attempt broke the suite.
# The merge left this file with a placeholder aggregate carrying a trailing
# comment, and three modules that parse it for exactly ONE plain
# `MINIMUM_COLLECTED` assignment then failed to COLLECT -- so the recount that
# was supposed to produce these figures could not run at all. The census is a
# governed input to its own measurement; a value that cannot be parsed is not a
# neutral placeholder.

# PR-16's threat model is identity-sensitive: a raw module count can stay green
# while H1, H7, or the standing real-flow proof is replaced by an unrelated
# case. These exact proofs must therefore be present and executed, not merely
# absorbed by the module's ordinary anti-shrink floor.
PR16_REQUIRED_EXECUTED = {
    "tests/test_trusted_greenfield_acceptance.py::test_real_flow_accepts_a_fresh_project_without_forge_repository_scripts",
    "tests/test_trusted_greenfield_acceptance.py::test_real_flow_refuses_the_stub_verifier_attack",
    "tests/test_trusted_greenfield_acceptance.py::test_exact_invocation_ignores_project_local_nornyx_forge",
    "tests/test_trusted_greenfield_acceptance.py::test_exact_invocation_ignores_path_cwd_and_python_environment",
    "tests/test_trusted_greenfield_acceptance.py::test_acceptance_provenance_binds_profile_origin_version_revision_and_digests",
    "tests/test_trusted_greenfield_acceptance.py::test_real_flow_allows_genuine_subject_repair_with_the_same_verifier",
    "tests/test_trusted_greenfield_acceptance.py::test_real_flow_verifier_failure_dominates_provider_claims",
    "tests/test_trusted_greenfield_acceptance.py::test_standing_real_development_flow_uses_the_trusted_profile",
    "tests/test_trusted_greenfield_acceptance.py::test_security_static_rejects_reflected_executor_control",
    "tests/test_trusted_greenfield_acceptance.py::test_executor_rejects_a_hard_link_to_its_completion_record",
}


def band(collected: int) -> int:
    """The smallest floor that still counts as tracking a suite of this size.

    ONE DEFINITION, because there were three and two of them disagreed.
    `collected * 9 // 10` TRUNCATES; the rule is a CEILING, and a truncating
    copy accepts a floor one test lower than the ceiling copy demands. At
    today's numbers they agree, which is exactly how the drift survived: two
    copies of a rule agree until they do not, and then the weaker one silently
    accepts.

    Defined here rather than in a test module because both `tests/test_skip_gate.py`
    and `tests/attack_property.py` already import this file, and neither imports
    the other.
    """
    return -(-collected * 9 // 10)

#: Modules whose absence is a governance regression, not a smaller suite. Each
#: holds the proof of an invariant that was reached through a reproduced exploit,
#: so a report that does not mention one means the proof is gone. A floor alone
#: would not catch this: deleting one file and adding tests elsewhere keeps the
#: total up while the invariant goes unproven.
#: EVERY test module is named here. A review deleted four whole modules -- 81
#: tests including the dirty-tree gate and the runtime-authority proofs -- and
#: the census still reported GATE: PASS, because 24 of 78 modules were named
#: nowhere. `test_dirty_tree_gate.py` carried comments saying a floor raise had
#: been made to protect it while the census could not see it at all.
#: `test_every_test_module_is_named_in_the_census` keeps this exhaustive.
REQUIRED_MODULES = (
    # The class probes. A registry of root mechanisms is only as real
    # as the tests it names, so the module holding them is required
    # like any other control: losing it loses every class at once.
    "tests/test_attack_classes.py",
    # The job that runs the permanent hostile corpus on its own, held to the
    # release contract that names it.
    "tests/test_hostile_probe_job.py",
    "tests/test_module_acquisition_limits.py",
    "tests/test_brd_evidence_shape.py",
    "tests/test_approval_authentication.py",
    "tests/test_killed_by_validation.py",
    "tests/test_failure_attribution.py",
    "tests/test_baseline_discrimination.py",
    "tests/test_recorded_measurements.py",
    "tests/test_approval_reachability.py",
    "tests/test_approval_ledger.py",
    "tests/test_evidence_binding.py",
    "tests/test_clause_reachability.py",
    "tests/test_reviewer_authentication.py",
    "tests/test_independent_inspection.py",
    "tests/test_trust_directionality.py",
    "tests/test_content_binding.py",
    "tests/test_subject_scope.py",
    "tests/test_security_context.py",
    "tests/test_evaluation_time.py",
    "tests/test_execution_semantics.py",
    "tests/test_skip_gate.py",
    "tests/test_documented_claims.py",
    # The bounded claim surface: prose is not an authoritative input, and
    # the structured surface is. Deleting this module would delete the
    # only proof of the property that replaced C9-P1-7's overbroad one.
    "tests/test_claim_surface_boundary.py",
    "tests/test_process_execution_spellings.py",
    "tests/test_principal_separation_v2.py",
    "tests/test_codex_provider.py",
    "tests/test_provider_contract.py",
    "tests/test_provider_equivalence.py",
    "tests/test_governance_rendering.py",
    "tests/test_onboarding_app.py",
    "tests/test_onboarding_launch.py",
    "tests/test_provider_execution.py",
    "tests/test_capsule_selection.py",
    "tests/test_experience_sharing.py",
    "tests/test_windows_bundle.py",
    "tests/test_windows_runtime.py",
    "tests/test_windows_host_runtime.py",
    "tests/test_windows_payload.py",
    "tests/test_nsis_toolchain.py",
    "tests/test_resolve_nsis_debs.py",
    "tests/test_windows_installer.py",
    "tests/test_install_state_guarantee.py",
    "tests/test_architecture_change_record.py",
    "tests/test_actor_declaration_boundary.py",
    "tests/test_control_plane_session.py",
    "tests/test_control_plane_authority.py",
    "tests/test_brd_authoring.py",
    "tests/test_build_trigger.py",
    "tests/test_digest_coverage.py",
    "tests/test_content_bound_transitions.py",
    "tests/test_basic_user_journey.py",
    "tests/test_simulated_journey.py",
    "tests/test_governance_contract_check.py",
    "tests/test_requirement_identity.py",
    "tests/test_operation_classification.py",
    "tests/test_requirements_entry.py",
    "tests/test_produced_app_manifest.py",
    "tests/test_produced_app_handoff.py",
    # A-052: the opt-in provider start through the run-act gate.
    "tests/test_provider_gate.py",
    # A-055: staging and import across the run-act gate's boundary.
    "tests/test_gate_release_model.py",
    "tests/test_gate_handoff.py",
    # A-056: plain-language summaries above the verbatim refusal and failure.
    "tests/test_plain_language_reasons.py",
    # A-058: the verifiable journey receipt and its verifier.
    "tests/test_journey_receipt.py",
    # A-060: source-specification provenance and its refusal; A-061: unmapped
    # source text by Markdown block.
    "tests/test_source_provenance.py",
    "tests/test_runtime_contract.py",
    "tests/test_capability_guard.py",
    "tests/test_provider_authority_boundary.py",
    "tests/test_governed_provider_eligibility.py",
    # PA-01. The eligibility module above proves the DECISION fails closed;
    # this one proves the criterion behind it cannot be satisfied by an edit.
    # Losing it would leave `PROVIDER_CONFINEMENT` promotable to `established`
    # with no measurement objecting.
    "tests/test_codex_confinement_admission.py",
    # A-071. The producer of the combined Codex measurement: losing it would
    # leave a producer that can start processes with nothing holding what it
    # may start, and a loader whose only producer nothing exercises.
    "tests/test_codex_confinement_producer.py",
    # Tranche H, the same job for the other provider. The eligibility module
    # proves the DECISION fails closed; this one proves the Claude row cannot
    # be promoted by an edit -- and, because the finding is an ABSENCE, that it
    # cannot be demoted back to an untested default either. Losing it would
    # leave the only measurement of the platform Forge actually ships on with
    # nothing reading it.
    "tests/test_claude_confinement_admission.py",
    "tests/test_standing_development_obligations.py",
    "tests/test_standing_obligations_windows.py",
    "tests/test_trusted_greenfield_acceptance.py",
    "tests/test_project_capsule.py",
    "tests/test_experience_contract.py",
    "tests/test_approval_artifact_authentication.py",
    "tests/test_governance_approval_verifier.py",
    "tests/test_process_capability.py",
    "tests/test_evidence_integrity_verifier.py",
    "tests/test_dockerfile_surface.py",
    # The two approval authorities are independently provisioned. Deleting
    # either of these leaves the split in place and the proof of it gone.
    "tests/test_authority_domains.py",
    "tests/test_domain_immutability.py",
    "tests/test_domain_collapse_mutations.py",
    # What each execution mode DOES, and every policy control name held to
    # a decision point. Both exist because a document outlived the thing it
    # described.
    "tests/test_execution_mode_truth.py",
    "tests/test_architecture_vocabulary.py",
    # Regeneration stability, and derived-evidence tamper followed all the
    # way to the effect boundary rather than to a diagnosis.
    "tests/test_inspection_subject_matrix.py",
    # The two subjects kept apart: scope and authority-config changes
    # move the RUNTIME subject, and neither moves what was inspected.
    "tests/test_subject_layer_matrix.py",
    # Nothing leaves the semantic projection without an authority
    # classification. Deleting this file re-opens the one-line diff that
    # removes an authored block from inspection binding.
    "tests/test_semantic_projection_exclusions.py",
    # Task 8 stated as its own theorem: what happens to an ALREADY VALID
    # inspection when the governed input changes underneath it.
    "tests/test_task8_closure.py",
    # The semantic-binding theorem: no VALID authored change may move a
    # Nornyx decision while the inspection identity holds still.
    "tests/test_semantic_binding_theorem.py",
    # The security context proven where it is USED, not only where it is built.
    # `test_security_context.py` passed in full while nothing under `src/` ever
    # called the bootstrap, so the mechanism suite cannot stand in for this one.
    "tests/test_production_security_context.py",
    # Canonical-LF enforced on WRITE. It was enforced on read only, so this
    # system's own tooling produced files its subject observer then refused.
    "tests/test_canonical_text_writes.py",
    # The five controls this module's own docstring names as the ones the
    # incident silenced. Naming them in the prose and omitting them from the
    # list meant the gate did not protect the thing it was written for.
    "tests/test_approval_wiring.py",
    "tests/test_approval_injection.py",
    "tests/test_materialization_injection.py",
    "tests/test_expiry_semantics.py",
    "tests/test_pre_approval_baseline.py",
    # A grant binds to one act, and the risk vocabulary is closed. Both are
    # reproduced-exploit proofs and both were absent from this list.
    "tests/test_action_binding.py",
    "tests/test_untrusted_text.py",
    # The metamorphic matrix behind the semantic inspection subject. Without it,
    # trading contract bytes for contract meaning rests on an argument rather
    # than a measurement.
    "tests/test_subject_completeness.py",
    # An integrity-compromised runtime must not reach a consequential
    # effect. Without this, excluding derived governance state from the
    # inspection subject is a hole rather than a channel.
    "tests/test_governance_integrity_authority.py",
    # Every artifact that can influence a decision declares what kind of
    # authority it carries, and each class proves its claim behaviourally.
    "tests/test_artifact_authority.py",
    # Deleting an expected member of an authority collection must become
    # visible. Six collections answered correctly and one did not.
    "tests/test_collection_completeness.py",
    # The class behind four separate defects, written down as a control:
    # required evidence being absent is not a successful empty
    # verification.
    "tests/test_absence_is_not_success.py",
    # Trust is parsed and frozen at bootstrap; a running context cannot be
    # re-aimed by editing the file it was built from.
    "tests/test_trust_snapshot.py",
    # Authentication proves who signed; authorization proves what they may
    # do. The directionality matrix keeps those separate.
    # The historical security inventory, and the meta-controls that keep it
    # from silently shrinking.
    "tests/test_historical_reproof.py",
    # The authoritative mutation inventory: two counts kept apart, every
    # owner mechanically verifiable, and its own shrinkage self-attacked.
    "tests/test_mutation_catalogue.py",
    # The nine false-green classes, each with a self-attack that must trip
    # its guard. Deleting this file removes the only proof the proof system
    # cannot succeed for the wrong reason.
    "tests/test_false_green_audit.py",
    # Strict xfail and a closed expected-failure inventory. Without this a
    # single decorator silences a security proof with the gate still green.
    "tests/test_xfail_strictness.py",
    "tests/test_approval_lifecycle.py",
    "tests/test_architecture_coverage.py",
    "tests/test_architecture_security.py",
    "tests/test_authority_config.py",
    "tests/test_capability_binding.py",
    "tests/test_console_encoding.py",
    "tests/test_container_launch.py",
    "tests/test_contract_generator.py",
    "tests/test_demo_flow.py",
    "tests/test_dirty_tree_gate.py",
    "tests/test_evidence.py",
    "tests/test_governance_failure.py",
    "tests/test_in_session_reviews.py",
    "tests/test_mission_binding.py",
    "tests/test_probe_containment.py",
    "tests/test_probe_withdrawal.py",
    "tests/test_ledger_continuity.py",
    "tests/test_ledger_atomicity.py",
    "tests/test_attack_attribution_contract.py",
    "tests/test_approval_structure_refusals.py",
    "tests/test_consequential_authority_path.py",
    "tests/test_trust_store_parity.py",
    "tests/test_assurance_tiers.py",
    "tests/test_ps51_lint.py",
    "tests/test_rehearse_entrypoint.py",
    "tests/test_guard_is_live.py",
    "tests/test_entrypoint_rehearsals.py",
    "tests/test_subprocess_decoding.py",
    "tests/test_policy.py",
    "tests/test_repository_structure.py",
    "tests/test_requirements.py",
    "tests/test_runtime_authority.py",
    "tests/test_runtime_image_subject.py",
    "tests/test_scratch_containment.py",
    "tests/test_special_files.py",
    "tests/test_subject_metamorphic.py",
    "tests/test_subject_provenance.py",
    "tests/test_validation_script.py",
    "tests/test_doctor_verifier_limits.py",
    "tests/test_repair_withheld_for_environment.py",
    "tests/test_architect_nyx_validation_goal.py",
    "tests/test_review_verdict.py",
    "tests/test_review_verdict_gates.py",
    "tests/test_contract_truth.py",
    "tests/test_governed_run_acceptance.py",
    "tests/test_executor_contract.py",
    "tests/test_executor_preflight.py",
    "tests/test_executor_observer.py",
    "tests/test_pe_imports.py",
    "tests/test_executor_preflight_run.py",
    "tests/test_executor_launch.py",
    "tests/test_executor_launcher.py",
    "tests/test_executor_windows_launch.py",
    "tests/test_executor_codex.py",
    "tests/test_executor_codex_windows.py",
    "tests/test_codex_worker_contract.py",
    "tests/test_gated_flow.py",
)


def node_id(case) -> str:
    """The junit testcase as a pytest nodeid, parametrisation stripped.

    `classname` is dotted and `name` may carry a `[param]` suffix. An exemption
    covers a test, not one of its parameter sets: a parametrised case that skips
    for a declared environmental reason skips for every parameter, and listing
    each one would mean adding a new parameter silently loses its exemption.
    """
    classname = (case.get("classname") or "").replace(".", "/")
    name = (case.get("name") or "").split("[", 1)[0]
    return f"{classname}.py::{name}" if classname else name


def classify(
    report: Path,
) -> tuple[
    int, int, list[str], "Counter[str]", "Counter[str]", set[str],
    list[str], list[str]
]:
    """Split a junit report into (total, expected skips, unexpected skips).

    Separated from the run so the gate itself is testable: a guard whose failure
    path has never executed is a guess about what it would do.
    """

    root = ET.parse(report).getroot()
    unexpected: list[str] = []
    unexpected_xfails: list[str] = []
    errors: list[str] = []
    # A COUNT per module, not a presence set: presence cannot see a module
    # that kept one test and lost forty.
    seen_modules: Counter[str] = Counter()
    executing_modules: Counter[str] = Counter()
    skipped_identities: set[str] = set()
    skipped_cases: Counter[str] = Counter()
    allowed = 0
    total = 0
    for case in root.iter("testcase"):
        # A COLLECTION ERROR IS NOT A TEST. pytest emits a `<testcase>` carrying
        # `<error>` when a module fails to import, and counting it meant a module
        # that does not load still incremented the total, still satisfied
        # REQUIRED_MODULES, and now would still contribute to its per-module
        # floor. A broken module read as present and contributing -- the census
        # certifying coverage that could not have run.
        if case.find("error") is not None:
            errors.append(node_id(case))
            continue
        # DECLARED SKIPS COUNT HERE, and that is a bound worth naming rather
        # than a property. This module's premise is that a skipped test proves
        # nothing, yet a skip increments both the aggregate total and its
        # module's floor.
        #
        # "COULD IN PRINCIPLE" WAS AN UNDERSTATEMENT, and understating a hole
        # is the failure this census exists to refuse. Measured on a clean
        # checkout: `tests/test_brd_evidence_shape.py` has a floor of 9 and
        # reports `sssssssss.` -- NINE OF TEN SKIP. Driving the production
        # `evaluate()` with its ONE executing test deleted gave collected 1593,
        # expected skips 9, unexpected skips 0, GATE: PASS, return code 0. The
        # named mitigation was that one deletable test.
        #
        # So a required module now has to contribute at least one EXECUTED
        # case, checked at the gate below. That is deliberately NOT a change to
        # the floors: excluding skips from them would drop the collected total
        # by the whole declared-skip count and require every floor to move at
        # once, which is a change to argue for in its own diff. This closes the
        # measured hole without moving a single number.
        #
        # Not silently corrected, because excluding them would drop the
        # collected total by the whole declared-skip count and require every
        # floor to move at once, which is a change that should be argued for in
        # its own diff rather than smuggled into a P3 sweep.
        #
        # THE MITIGATION THAT USED TO BE CLAIMED HERE WAS FALSE. It read: "What
        # closes the hole meanwhile is that EVERY skip must be DECLARED in
        # EXPECTED_SKIPS and the declaration list is pinned: converting a test
        # into a skip requires an entry, and an entry is a diff." A review
        # measured that `node_id` strips `[param]`, so ONE declared identity
        # exempts EVERY parameter set of it -- forty skipping parameters of an
        # already-declared test needed zero new entries, padded both floors, and
        # touched no declaration.
        #
        # So the COUNT is pinned too, per identity, below. Growing a
        # parametrisation into more skips is now a diff, which is what the
        # sentence above claimed and did not deliver.
        total += 1
        module_name = node_id(case).split("::", 1)[0]
        seen_modules[module_name] += 1
        skipped = case.find("skipped")
        if skipped is None:
            # EXECUTED, as distinct from COLLECTED. See
            # `executing_modules` at the gate below.
            executing_modules[module_name] += 1
            continue
        # An EXPECTED FAILURE is not a skip. pytest reports both as `<skipped>`
        # in JUnit XML, distinguished only by `type`, and conflating them is a
        # vocabulary error with real consequences in both directions: a strict
        # xfail would have to be added to EXPECTED_SKIPS to pass this gate,
        # putting a test that runs and asserts into a list whose stated meaning
        # is "asserts nothing", and thereafter its exemption would also cover it
        # if it ever became a genuine skip.
        #
        # The distinction is the gate's own premise. A skipped test did not
        # execute; an xfail executed and failed exactly as predicted.
        #
        # But `continue` was WRONG, and the comment that justified it was false:
        # it claimed xfails are strict here, and `xfail_strict` was set nowhere.
        # One `@pytest.mark.xfail` could therefore silence a failing security
        # proof with the census reporting nothing. Strictness is now configured
        # AND xfails are counted against a closed allowlist, so an undeclared
        # expected-failure fails the run in its own vocabulary rather than
        # borrowing the skip exemption list.
        if (skipped.get("type") or "") == "pytest.xfail":
            identity = node_id(case)
            if identity not in EXPECTED_XFAILS:
                unexpected_xfails.append(identity)
            continue
        message = (skipped.get("message") or "") + (skipped.text or "")
        if node_id(case) in EXPECTED_SKIPS:
            identity = node_id(case)
            skipped_cases[identity] += 1
            permitted = EXPECTED_SKIP_CASES.get(identity, 1)
            if skipped_cases[identity] > permitted:
                # THE DECLARATION COVERS A COUNT, NOT AN IDENTITY. Growing a
                # parametrisation into more skipped cases than were declared is
                # a diff now, which is what the comment above claimed and did
                # not deliver.
                unexpected.append(
                    f"{identity} — skipped {skipped_cases[identity]} cases "
                    f"against a declared {permitted}; raise the entry in "
                    "EXPECTED_SKIP_CASES or stop skipping the new parameters"
                )
                continue
            allowed += 1
            skipped_identities.add(identity)
            continue
        unexpected.append(f"{node_id(case)} — {message.strip()}")
    return (
        total, allowed, unexpected, seen_modules, executing_modules,
        skipped_identities,
        unexpected_xfails, errors,
    )


def executed_node_ids(report: Path) -> set[str]:
    """Exact identities that completed without skip, xfail, or collection error."""
    root = ET.parse(report).getroot()
    return {
        node_id(case)
        for case in root.iter("testcase")
        if case.find("error") is None and case.find("skipped") is None
    }


def evaluate(report: Path, pytest_returncode: int) -> int:
    """Decide the verdict from a report. Separated so the refusals are testable.

    `main()` used to hold this inline, so the three paths that make this gate a
    gate -- missing required module, collection below floor, GATE: FAIL -- had
    never once executed under test. The module docstring already said a guard
    whose failure path has never run is a guess about what it would do; only
    `classify` had been separated far enough to act on that.
    """
    (
        total, allowed, unexpected, seen_modules, executing_modules,
        skipped_identities,
        unexpected_xfails, errors,
    ) = classify(report)

    if errors:
        print(NEWLINE + "These test cases ERRORED rather than running:" + NEWLINE)
        for entry in errors:
            print(f"  {entry}")
        print(
            NEWLINE + "A collection error is not a test. A module that fails to "
            "import cannot have proved anything, so a census over this run "
            "would certify coverage that never executed."
        )
        print(NEWLINE + "GATE: FAIL - the run carries collection errors")
        return 2

    print(
        f"collected {total}, expected skips {allowed}, "
        f"unexpected skips {len(unexpected)}, "
        f"unexpected xfails {len(unexpected_xfails)}"
    )

    if unexpected_xfails:
        print(NEWLINE + "These tests are marked as expected failures and are not "
              "in EXPECTED_XFAILS:" + NEWLINE)
        for entry in unexpected_xfails:
            print(f"  {entry}")
        print(
            NEWLINE + "An xfail is a proof with an off switch. Fix the test, or "
            "add it to EXPECTED_XFAILS with why an expected failure is the "
            "honest state. The intended inventory is EMPTY."
        )
        print(NEWLINE + "GATE: FAIL - undeclared expected failures")
        return 2

    # An exemption whose test did not skip is a STANDING PERMISSION nobody
    # needs: if that test later starts skipping for an unrelated reason, the
    # census stays silent because the name is already on the list. Reported
    # rather than failed, because these are legitimately platform-dependent --
    # the POSIX exemptions are unused on Linux and the Docker ones on a machine
    # with a daemon. A reviewer needs to see which permissions were live.
    unused = sorted(set(EXPECTED_SKIPS) - skipped_identities)
    if unused:
        print(
            NEWLINE + f"{len(unused)} skip exemption(s) were not used in this run "
            "(platform-dependent, or stale):"
        )
        for name in unused:
            print(f"  {name}")

    if unexpected:
        print(NEWLINE + "These tests did not run, and were not declared as expected skips:" + NEWLINE)
        for entry in unexpected:
            print(f"  {entry}")
        print(
            NEWLINE + "A skipped test asserts nothing. Either install what it "
            "needs, or add the test to EXPECTED_SKIPS with why it is acceptable. "
            "Naming a reason another test already uses no longer exempts "
            "anything."
        )
        print(NEWLINE + "GATE: FAIL - undeclared skips")
        return 2

    missing_pr16 = sorted(PR16_REQUIRED_EXECUTED - executed_node_ids(report))
    if missing_pr16:
        print(NEWLINE + "These PR-16 hostile or real-flow proofs did not execute:" + NEWLINE)
        for name in missing_pr16:
            print(f"  {name}")
        print(
            NEWLINE + "A module floor can be met by unrelated growth. H1-H7 and "
            "the standing real-DevelopmentFlow proof are identity-bound so one "
            "cannot disappear behind another test."
        )
        print(NEWLINE + "GATE: FAIL - a required PR-16 specimen did not execute")
        return 2

    missing_modules = [name for name in REQUIRED_MODULES if name not in seen_modules]
    if missing_modules:
        print(NEWLINE + "These modules contributed no tests to the report:" + NEWLINE)
        for name in missing_modules:
            print(f"  {name}")
        print(
            NEWLINE + "Each proves an invariant reached through a reproduced "
            "exploit. A report that never mentions one means that proof is "
            "gone, however many tests ran elsewhere."
        )
        print(NEWLINE + "GATE: FAIL - a required test module is missing")
        return 2

    inert = [
        f"{name}: {seen_modules.get(name, 0)} collected, "
        f"{executing_modules.get(name, 0)} executed"
        for name in REQUIRED_MODULES
        if executing_modules.get(name, 0) == 0
    ]
    if inert:
        print(NEWLINE + "These required modules contributed no EXECUTED test:"
              + NEWLINE)
        for entry in inert:
            print(f"  {entry}")
        print(
            NEWLINE + "A skipped test asserts nothing, and a module whose whole "
            "floor is met by declared skips is present, counted, and proving "
            "nothing. Measured on a clean checkout, one required module was "
            "already one deletion away from exactly that."
        )
        print(NEWLINE + "GATE: FAIL - a required module executed nothing")
        return 2

    shrunk = [
        f"{name}: {seen_modules.get(name, 0)} collected, floor {floor}"
        for name, floor in sorted(REQUIRED_MODULE_MINIMUMS.items())
        if seen_modules.get(name, 0) < floor
    ]
    if shrunk:
        print(NEWLINE + "These required modules contribute fewer tests than "
              "their declared floor:" + NEWLINE)
        for entry in shrunk:
            print(f"  {entry}")
        print(
            NEWLINE + "An aggregate floor cannot see this: other modules grow and "
            "absorb the loss, which is how 43 tests across six modules were "
            "deleted while the run landed exactly on the total. Restore the "
            "proofs, or lower the floor in the diff where it can be argued with."
        )
        print(NEWLINE + "GATE: FAIL - a required module shrank")
        return 2


    if total < MINIMUM_COLLECTED:
        print(
            NEWLINE + f"collected {total}, below the floor of "
            f"{MINIMUM_COLLECTED}. A suite that silently shrinks looks "
            "exactly like a suite that passes. If tests were removed on "
            "purpose, lower the floor in the same diff and say why."
        )
        print(NEWLINE + "GATE: FAIL - collection below floor")
        return 2

    # The last line must state the verdict. The skip census above reads like
    # success whatever pytest concluded, and a truncated or filtered view of
    # this output was taken for a passing suite while tests were failing.
    if pytest_returncode != 0:
        print(NEWLINE + f"GATE: FAIL - pytest exited {pytest_returncode}; see failures above")
    else:
        print(NEWLINE + "GATE: PASS")
    return pytest_returncode


def workers_option(argv: list[str]) -> list[str]:
    """The pytest arguments for `--workers N|auto`, and nothing else.

    The suite may be spread over worker processes; it may not be FILTERED from
    here. Accepting arbitrary pytest arguments would let a `-k` or a path
    narrow the run, and the floors would be the only thing standing between
    that and a green gate. So exactly one option is accepted, and its value is
    a worker count.
    """
    if not argv:
        return []
    if len(argv) != 2 or argv[0] != "--workers":
        raise SystemExit("usage: check_test_coverage.py [--workers N|auto]")
    value = argv[1]
    if value != "auto" and not (value.isdigit() and int(value) >= 1):
        raise SystemExit(f"--workers takes a positive count or auto, not {value!r}")
    return ["-n", value]


#: The marker `tests/conftest.py` puts on every test of a module that writes
#: the real checkout. Those run in a phase of their own, one at a time, with
#: nothing else running: a test that edits a contract in place and restores it
#: is sound only while no other test reads that contract meanwhile.
TREE_WRITER_MARKER = "writes_the_checkout"


def phases(workers: list[str], scratch: Path) -> list[tuple[list[str], Path]]:
    """The pytest runs the census is made of, each with its own report.

    Serial: one run of the whole suite. On workers: the same suite in two
    disjoint parts -- every test not marked as writing the checkout, on the
    workers; then every test that is, alone and in order. Both parts select
    by the one marker and its negation, so together they are the suite: a
    test is in exactly one of them, and the merged report is judged by the
    same census as a serial one.
    """
    base = [sys.executable, "-m", "pytest", "-q"]
    if not workers:
        report = scratch / "report.xml"
        return [([*base, f"--junitxml={report}"], report)]
    parallel, serial = scratch / "parallel.xml", scratch / "serial.xml"
    return [
        ([*base, *workers, "-m", f"not {TREE_WRITER_MARKER}",
          f"--junitxml={parallel}"], parallel),
        ([*base, "-m", TREE_WRITER_MARKER, f"--junitxml={serial}"], serial),
    ]


def merge_reports(reports: list[Path], merged: Path) -> list[str]:
    """One report holding every testcase of `reports`; returns duplicates.

    A testcase identity appearing in two parts means the parts overlapped, so
    one test ran twice and the census would count it twice. That is refused
    by the caller, not merged over.
    """
    root = ET.Element("testsuites")
    seen: set[tuple[str, str]] = set()
    duplicates: list[str] = []
    for report in reports:
        for suite in ET.parse(report).getroot().iter("testsuite"):
            for case in suite.iter("testcase"):
                identity = (case.get("classname") or "", case.get("name") or "")
                if identity in seen:
                    duplicates.append("::".join(identity))
                seen.add(identity)
            root.append(suite)
    ET.ElementTree(root).write(merged, encoding="utf-8", xml_declaration=True)
    return duplicates


def main(argv: list[str] | None = None) -> int:
    workers = workers_option(sys.argv[1:] if argv is None else argv)
    with tempfile.TemporaryDirectory() as scratch:
        returncodes: list[int] = []
        reports: list[Path] = []
        for command, report in phases(workers, Path(scratch)):
            completed = subprocess.run(
                command,
                cwd=ROOT,
                text=True,
                encoding="utf-8",
                errors="replace",
                # BOUNDED. The census spawns the whole suite; an unbounded child
                # here means the gate itself can hang, and a gate that never
                # returns is indistinguishable from one nobody ran.
                timeout=14400,
            )
            if not report.exists():
                print("pytest produced no report; treating as failure")
                return completed.returncode or 1
            returncodes.append(completed.returncode)
            reports.append(report)

        if len(reports) == 1:
            report = reports[0]
        else:
            report = Path(scratch) / "report.xml"
            duplicates = merge_reports(reports, report)
            if duplicates:
                print("These test cases ran in more than one part of the census:")
                for entry in duplicates:
                    print(f"  {entry}")
                print(NEWLINE + "GATE: FAIL - the parts overlapped")
                return 1
        # The first non-zero exit, so a failure in either part fails the gate.
        returncode = next((code for code in returncodes if code != 0), 0)

        # One implementation of the verdict, exercised by tests. Keeping a copy
        # here would mean the tested path and the run path could disagree, which
        # is the defect this whole gate exists to notice.
        return evaluate(report, returncode)


if __name__ == "__main__":
    raise SystemExit(main())
