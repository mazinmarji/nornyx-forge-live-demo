# Documented assumptions

Assumptions recorded during the autonomous demonstration run, as required by
`CLAUDE.md`. Each entry states the ambiguity, the resolution taken, and the BRD
requirement it serves. None of these invent a regulatory or business requirement.

Run subject: identified by content, not by commit. See `governed_revision_digest` and `governed_subject_digest` in the current evidence set. A commit hash stood here and went stale the moment the next commit landed, which is a small instance of exactly why A-011 was superseded: a document cannot name the revision it is part of.
Assurance mode: `autonomous_demonstration` — `human_review: not_performed`.

## A-001 Foundation selection

**Ambiguity.** BRD-F-007 permits `certified`, `target`, `scout`, or `greenfield`
foundations. No target repository was supplied by the user.

**Resolution.** Used the bundled **certified** foundation, per `ONE_PROMPT.md`
("Use the bundled certified foundation unless the user supplied a target
repository"). Repo Scout was not run against GitHub because a qualifying
foundation was already present and network scouting was not required to satisfy
the BRD. `qualify_local` returned verdict `GO` with score `88.3`.

**Serves.** BRD-F-007.

## A-002 Revision binding corrected to the real repository revision

**Ambiguity.** The committed contracts and runtime code were bound to
`git:e9f554892ba8d070bfa14acf75896e032d3c75ec`, which does not correspond to any
commit in this repository (`HEAD` is `8a8fea6ac5068a6a359dfc407489264576329054`).

**Resolution.** Rebound every `subject_revision` and `revision_binding.revision`
to the actual `HEAD`. Nornyx requires exact revision binding
(`exact_revision_binding`), so a placeholder revision is a defect, not a style
choice. The stale value is retained nowhere.

**Serves.** BRD-F-005, BRD-005.

## A-003 Governance evidence artifacts are machine-produced and labelled as such

**Ambiguity.** Nornyx `evidence_integrity` requires every `governance_evidence`
record to reference a real local artifact whose sha256 matches. The repository
shipped with `records: []`, so no artifacts existed.

**Resolution.** Generated the artifacts deterministically with
`scripts/refresh_governance_evidence.py` and bound each record to the real file
hash. Every artifact states its producer type. The architecture conformance
artifact embeds the actual output of `scripts/check_architecture.py`; it is not a
hand-written claim.

**Serves.** BRD-F-005.

## A-004 Human approval evidence was not produced

**Ambiguity.** Nornyx requires an `approval_record` whose producer is
`type: human` and whose `status` is `pass` before an `agentic_network` contract
validates. No human approval exists in autonomous-demonstration mode.

**Resolution.** **No approval record was fabricated.** An honest
`approval_record` documenting the *absence* of approval is recorded in the
architecture contract with `status: observed`; Nornyx correctly refuses to count
a non-passing record as satisfying the requirement. The runtime contract has no
approval record at all. This is a declared hard stop, not a defect to route
around — see `docs/ASSURANCE_BOUNDARY.md` and the run report.

**Serves.** BRD-F-004, BRD-005 ("the final report does not claim human
approval"), and `CLAUDE.md` ("Do not modify Nornyx policies merely to make a
failing implementation pass").

## A-005 Governance change is declared `proposed`, not `approved`

**Ambiguity.** The `changes[]` lifecycle in the architecture contract requires a
status and a legal transition. `approved -> in_progress` would assert that the
governance change was approved.

**Resolution.** Declared `status: proposed` with transition `draft -> proposed`.
An autonomous run may propose a governance change; it may not approve one.

**Serves.** BRD-F-004.

## A-006 Independent review is machine review, not human review

**Ambiguity.** `separation_of_duties` requires an `independent_review_record`.

**Resolution.** The record describes read-only AI inspectors that are
independent of the builder and cannot modify the implementation. It explicitly
carries `human_review: not_performed`. Independence here means *the reviewer is
not the builder*; it does not mean a human reviewed the work.

**Serves.** BRD-005, `CLAUDE.md` ("a builder may not approve its own patch").

## A-007 Separation-of-duties roles are declared policy, not attested events

**Ambiguity.** `separation_of_duties.assignments` requires a named author and at
least one named human approver.

**Resolution.** Declared the role separation the project intends
(`human:repository_maintainer` authors, `human:architecture_reviewer`
approves). This declares *who would be accountable*; it does not assert that
either party acted.

The approver read `human:architect` until this correction: a principal that
appeared nowhere else in the repository, in the one document a reader consults
to find out who may approve. The contract declares `architecture_reviewer`, and
records that requiring `architect` while listing `architecture_reviewer` as
eligible once left a reviewer-signed approval readable two ways. Naming the
retired term here restored exactly that ambiguity, in prose, where nothing
resolves an identifier and no test would have caught it.
No evidence record claims an approval occurred.

**Serves.** BRD-004.

## A-008 Evaluation instant is real by default, pinnable for determinism

**Ambiguity.** Nornyx enforces temporal validity against an evaluation instant.
The runtime path previously hardcoded `RUNTIME_AS_OF = 2026-08-01T12:00:00Z`,
while `nornyx check` used the live clock. Two problems followed: an approval
issued after the pin would be judged against a moment *before* it was made, and
the seven-day approval expiry could never actually elapse.

**Resolution.** `RUNTIME_AS_OF` is replaced by `runtime_as_of()` in
`src/nornyx_forge/nornyx_runtime.py`:

- it defaults to the **real current time**, so approvals and decisions are judged
  against when they actually happen;
- a run that needs determinism pins the instant through
  `RuntimeContext.for_test(root, at=...)`, an explicit argument. The
  `FORGE_RUNTIME_AS_OF` environment variable this assumption originally
  described has been **removed**: a review proved it could revive an expired
  approval and backdate its ledger record. The same applies to
  `FORGE_RUNTIME_REVISION`, which could re-aim an approval onto a revision it
  was never issued for;
- a pinned value must be an explicit timezone-aware ISO-8601 timestamp. A naive
  or malformed value **raises** rather than falling back to the live clock, so a
  bad pin can never widen a validity window;
- every Nornyx step — `check`, `generate`, `lock`, `lock-check` — now receives
  the same explicit instant. Previously `check` used the live clock while the
  lock steps used the pin, so the two could disagree about validity.

No temporal rule was relaxed. The `P7D` agentic-network approval cap and the
non-human `denied_actor_types` remain exactly as the Nornyx module defines them,
and `tests/test_evaluation_time.py` asserts both are still present in the
installed package.

**Serves.** BRD-F-003 (reproducible demonstrations), BRD-F-005.

## A-011 Subject revision is read from the contract — SUPERSEDED by R1

**Ambiguity.** The governed revision was duplicated as a constant in code and as
`subject_revision` in the contract, so the two could silently drift — and did.

**Resolution at the time.** `runtime_revision()` read `subject_revision` from
`.nornyx/contracts/runtime_network.nyx`, making the contract the single source of
truth.

**Why it no longer holds.** The resolution was still commit identity, and a
contract cannot contain the hash of the commit that contains it — so
`declared == actual` was false at every commit and passed only in an uncommitted
working tree, which the same system refuses as dirty. Worse, letting the contract
declare the revision meant the artifact under governance named the identity it
would be judged against.

`runtime_revision()` is deleted. Identity is now content, not a commit:
`governed_revision_digest` anchors the revision and `governed_subject_digest`
covers the complete settled authority state, both computed by
`nornyx_forge.governed_subject` over a code-owned `SubjectScope`. Git survives
as provenance only, and reaches no decision.

Retained rather than removed so the reasoning stays traceable: this entry
records an assumption that was made, acted on, and then found wrong.

**Serves.** BRD-F-005.

## A-009 Docker is optional for the launch path

**Ambiguity.** BRD-005 requires `docker compose up --build` to start the
application "when Docker and demo dependencies are available".

**Resolution.** The launch falls back to the documented `uvicorn` command when
the Docker daemon is unreachable, matching `scripts/bootstrap.py`. The report
states which path was used.

**Serves.** BRD-004, BRD-005.

## A-010 Pre-existing lint defects were repaired

**Ambiguity.** `ruff` is a gate in `src/nornyx_forge/gates.py`, and the shipped
tree failed it with three findings (two unused imports, one unsorted import
block).

**Resolution.** Applied `ruff check --fix`. These are defect repairs inside the
declared goal scope; no gate, rule, or policy was weakened to accommodate them.

**Serves.** BRD-005.

## A-012 Trust stores are operator-supplied and live outside the governed tree

**Ambiguity.** The BRD requires independent review and human approval to be
verifiable, but does not say where the verifying keys come from. Any answer
inside the repository is circular: content that authorizes itself.

**Resolution.** Two separate stores, both holding public keys only, both located
by environment variable and read from outside the governed tree —
`FORGE_APPROVER_TRUST_STORE` for action approvals and
`FORGE_REVIEWER_TRUST_STORE` for inspection attestations. Editing the repository
therefore cannot add a trusted approver or reviewer.

They are deliberately not interchangeable. Each declares its own schema and is
refused if handed the other, because an approver signs "this effect may be
released" and a reviewer signs "I inspected this content"; one key satisfying
both would let whoever authorizes a payment also certify that the code releasing
it had been reviewed.

Absence is an ordinary state, distinct from malformation. With no store present
nothing authenticates, and the honest outcome is
`assurance_state: not_independently_inspected` — which is this repository's
current position. A malformed store raises rather than degrading into an empty
one, since "no trusted reviewers" and "the store could not be read" must not
produce the same silence.

**Not established.** How the keys inside a store were vetted. This repository
verifies signatures against whatever store the operator supplies; it makes no
claim about that store's provenance. Recorded in `docs/ASSURANCE_BOUNDARY.md`.

**Serves.** BRD-002, BRD-005.

## A-013 Signing capability is excluded from the runtime image

**Ambiguity.** The BRD requires attestations to be issuable, and also requires
the running application to be governed. Those pull in opposite directions if the
same artifact does both.

**Resolution.** Issuers live in `scripts/` (`issue_action_approval.py`,
`issue_inspection_attestation.py`); the Dockerfile copies `pyproject.toml`,
`README.md`, `src`, `.nornyx` and `BRD.md`, and never `scripts`. The image
therefore contains verification material and no signing capability at all.
Private keys are read from an operator-supplied path at signing time and are
never written into the repository. A test asserts the Dockerfile still omits
`scripts/` and that no signing primitive appears in the runtime module.

**Serves.** BRD-002, BRD-005.

## A-014 The approval ledger is provisioned, never self-created

**Ambiguity.** BRD-002 requires a human approval to release a consequential
effect at most once. It does not say what should happen when the state recording
that "at most once" is absent.

**Resolution.** Absence is a refusal, not an empty answer. The ledger is created
by an explicit operator command (`nornyx-forge provision-ledger`); the boundary
opens it and never creates it. A missing ledger denies consequential acts, a
corrupt one raises as unavailable, and re-provisioning leaves an existing
ledger untouched. A ledger whose consumption history has gone BACKWARDS -- a
restored backup -- is refused as `LEDGER_ROLLED_BACK`, because at-most-once
cannot be promised by state that a restore can undo.

Two clauses that used to stand here were measured false, and BOTH ARE NOW
CLOSED. They are kept as history because the paragraph was written in the
present tense and a review measured it still describing repaired defects as
live -- a disclosure that outlives its defect misleads in the opposite
direction to a claim that outruns its evidence, and neither is acceptable.

*Was:* an UNWRITABLE ledger did not raise as unavailable, because
`BEGIN IMMEDIATE` succeeds on a read-only SQLite database, so the pre-flight
passed and the refusal arrived at the INSERT carrying no code. **Closed:** the
pre-flight now performs a real INSERT with an unconditional ROLLBACK, and the
refusal carries `APPROVAL_LEDGER_UNWRITABLE`. Measured: construction raises,
coded.

*Was:* "the boundary opens it and never creates it" was true of intent and not
of effect, because `sqlite3.connect` creates an empty file. **Closed:**
`_connect` opens with `mode=rw` via a URI, in both places, so consuming against
a deleted ledger creates nothing. Measured: nothing was created.

Previously `CREATE TABLE IF NOT EXISTS` ran at every construction, so deleting
the file produced an empty ledger in which nothing had been spent — every grant
ever consumed became replayable. Deleting a file is not an authorization
decision.

**Operational consequence.** A fresh deployment must provision the ledger before
it can release any consequential effect. That is deliberate: the alternative is a
deployment that silently begins with no replay history and cannot tell the
difference between "nothing has happened yet" and "the record is gone".

**Serves.** BRD-002.

## A-015 The onboarding surface trusts its loopback, and says so

**Ambiguity.** The basic-user programme adds a local web surface whose requests
carry an actor the capsule judges by KIND. Nothing authenticates that the
person at the browser is the project's human.

**Resolution.** The surface binds `127.0.0.1` only (pinned by test against the
literal), the trust boundary is stated in the module's own docstring and in
this register, and no route claims authentication anywhere.
Since the post-PR-18 hardening the served composition also refuses any Host
header other than `127.0.0.1` or `localhost`, installed once in
`onboarding_serve.assemble` and inherited by every launch path. That is a
Host-header check against a page that rebinds a name to loopback; it is not
authentication of the person, and this boundary is unchanged by it.

**"No route claims authentication anywhere" was literally FALSE when written,
and A-030 is why it is true now.** The stop route in `windows_runtime` — a
different module, which is the whole of how this sentence survived — returned
"stopping Forge is a person's act at this computer", which is exactly such a
claim. It was measured, narrowed to what the bearer and the loopback bind
actually establish, and the limit recorded. The clause that followed here,
"authenticating the human is a separately-scoped future slice", is also
withdrawn: A-030 measured every non-external candidate and found that each
either re-derives "the machine's logged-in user" or raises the cost against a
caller who was already refused. Personhood on this surface needs external
authority, which this repository may not create, adopt, infer or backdate — so
it is a stated LIMIT, not scheduled work. The boundary here is unchanged and
is the same one the CLI beside it has always had: the machine's logged-in
user.

**Partly superseded by A-027.** For authority-moving routes, "trusts its
loopback" no longer holds: since Tranche B those routes admit only a request
carrying this run's bearer, so a local process that reaches loopback is refused.
The boundary A-015 describes -- the machine's logged-in user, unauthenticated at
the browser -- is otherwise unchanged, and A-027 states exactly what the bearer
does and does not defend against.

**Serves.** The founder's basic-user strategy, correction C2.

## A-016 A fresh user project is greenfield, never certified

**Ambiguity.** The build trigger must pick a repo mode for a directory that
holds only a capsule and a derived BRD.

**Resolution.** `greenfield`, hardcoded at the trigger. A fresh project is not
a certified foundation, and selecting the honest mode is what the mode
vocabulary exists for; a user who wants a certified base uses the developer
CLI, where the choice is explicit.

**Serves.** BRD-F-007's mode vocabulary, applied truthfully.

## A-017 The Windows bundle assumes a builder-supplied interpreter

**Ambiguity.** A user machine has no Python; the bundle must carry one, but
downloading an interpreter during a governed build would put an unverified
artifact inside the deliverable.

**Resolution.** The builder embeds only an interpreter zip the OPERATOR
supplies together with its expected sha256; a mismatch refuses the build, and
the builder never downloads. Developer-mode bundles (no interpreter) exist so
the layout is provable without one. The embedded-interpreter path is tested
against synthetic zips; a real embed run is an operator act.

**Amendment (A-040).** CI counts as an operator for the pinned archive. The
`windows-payload` job fetches the archive that
`scripts/windows_installer/pins.json` names, by its URL, and refuses it unless
its SHA-256 is the pinned one. The build script still never downloads, and it
now refuses any archive other than the pinned one, whoever supplies it.

**Serves.** the FORGE_ROOT doctrine extended to packaging: nothing ambient,
nothing unverified, selects what ships.

## A-018 The live model-driven build is the founder's acceptance act

**Ambiguity.** The end-to-end journey ends in a build that invokes a real
provider CLI, spending the founder's model quota; an autonomous run could
execute it uninvited.

**Resolution.** Everything up to the build gate was observed live on the
served surface (recorded 2026-08-30: create → propose → confirm → reopen →
provider → rendered governance → minimized sharing preview → derived BRD →
model-actor refusal). The build itself was deliberately not run by the
autonomous session: spending the founder's provider quota is the founder's
decision, and the acceptance run stays theirs. No claim of a live model-driven
build exists anywhere in the programme's records.

**Serves.** the claim discipline itself — experimentally observed stays
distinct from not yet proven.

## A-019 A greenfield project is the subject, never its verifier

**Ambiguity.** A generated project needs tests, architecture, and security
acceptance, but it does not contain Forge's repository verification scripts and
the provider can modify every file in its workspace.

**Resolution.** `repo_mode="greenfield"` selects a deterministic profile in
trusted `DevelopmentFlow` code. Forge reads and digests the installed standalone
verifier, reads a private snapshot once through a digest-checking in-memory
bootstrap, executes those same bytes through the active absolute Python
environment entrypoint under isolated Python, and constructs an environment with
no project-controlled PATH or Python import variables. Static checks stream
bounded project bytes; project tests execute only from a private subject copy in
a separate resource-limited process with project `conftest.py` hooks and discovery
configuration disabled. The runner and executor are each digest-checked and
executed from the same in-memory bytes. Executor completion state is not exposed
through `__main__`; static inspection refuses hard exits, reflection, and pytest
lifecycle control, including constant-folded or opaque `getattr` acquisition of
interpreter capabilities. Both `sys.argv` and `sys.orig_argv` are scrubbed before
subject collection. The audit hook confines writes and process authority,
validates both endpoints of a hard link and the destination of a symbolic link,
and permits the external completion write only from the executor thread that
owns it. Audit, trace, profile, asynchronous-generator, and interpreter-monitoring
callback registration are refused statically; the mutable `sys` registration
entrypoints are also replaced before project imports begin.
A trusted supervisor outside the pytest interpreter requires a complete
executed-test record, the expected executor digest and a normal-completion
sentinel, bounds retained output, and performs a final subject census. Scripted
model checks have a read-only tool surface and are
followed by a final trusted rerun. Profile and verifier identity,
origin, version/revision and digests, plus the final subject digest, travel with
every gate and the acceptance event. The provenance is structural/tamper-evident;
it is not a signature, proof of installer identity, or a sandbox against every
possible host effect in arbitrary test code. On POSIX the environment entrypoint
may be a venv symlink and is therefore preserved for execution; its resolved base
target is separately checked against the project boundary and recorded. Resolving
the entrypoint itself would silently leave the environment that provides pytest.
Linux distributions whose absolute Python executable depends on a colocated
shared library (including GitHub Actions setup-python) need one additional host
fact: Forge derives `<sys.base_prefix>/lib`, verifies that it is an external
directory, passes it explicitly through the trusted verifier command, and uses
it as the child's sole `LD_LIBRARY_PATH`. The inherited value is ignored because
it is provider-influenceable. The POSIX process budget is 64 tasks above the
real user id's ambient count, measured from `/proc` immediately before the
limit is applied. `RLIMIT_NPROC` is charged per user id host-wide, not per
process tree: an absolute ceiling of 64 sat below what the GitHub runner
service user already held, so the verifier's own runner failed with `EAGAIN`
on every interpreter of the matrix while the same suite passed on a quiet
workstation. A host where that count cannot be measured fails closed.

The budget SHIFTS the ceiling; it does not widen it. The soft and hard limits
are both set to the budgeted value, so the subject cannot raise it back, and
the recorded policy is named `additional_processes` with a
`process_budget` of `ambient-real-uid-tasks-plus-fixed-increment` rather than
`active_processes`, because a key naming a total while the code enforces an
increment is the substitution this repository refuses. The Windows Job Object
keeps `active_processes`, which really is a total for that job.

Two limits of the mechanism are disclosed rather than papered over. First, the
count is read immediately before the limit is applied and is not atomic with
it: tasks belonging to the same user id may start or exit in between. A task
that EXITS in the gap leaves the ceiling correspondingly further above the
live count, so the subject may create a few more than the increment; a task
that STARTS in the gap consumes budget and can only make the verifier refuse
its own work, which is fail-closed. The gap cannot lift the ceiling, because
the ceiling is a number fixed at the moment of application. Second, the
baseline is host state: anything already running under that user id raises it,
so a provider that leaves background processes behind raises the absolute
number of tasks the user id may hold. Neither makes the subject's allowance
unbounded, which is the property being claimed.

**Serves.** BRD-004's architecture/security boundaries and BRD-005 acceptance
criteria for generated application subjects.

## A-020 Windows distribution is EXE-first

**Decision.** The Windows distribution target is `ForgeSetup.exe`, EXE-first.
MSI is not the current target. A folder plus `Forge.cmd` remains the interim v1
delivery.

**Scope.** This records the distribution direction only. It does not implement
packaging, signing or release CI; the payload is A-040, the installer compiler is
A-042 and the installer is A-043.

**Serves.** programme traceability for the post-PR-18 Windows distribution work.

## A-021 A governed tree answers for itself, or not at all

**Decision.** Every git question the governance evidence tool asks is about
the tree at its own root. A tree that is not the root of the repository git
resolves for it is refused, not measured against that repository. A tree git
cannot place in any repository is refused by the gates that need git and
recorded as `git:unbound` for provenance, rather than left to whatever the
reader's git does outside a repository. (This decision first said that git's
no-index fallback had read such a tree as clean. That was measured on git
2.55.0.windows.5, where `diff --no-index` limits by pathspec since git 2.51
and a thirteen-path `git diff` outside a repository exits 0 printing
nothing; an independent review measured git 2.43.0, where the same command
is a usage error and the tool at f114074 refused. The established defect is
the enclosing foreign repository; the no-repository outcome was
version-dependent, and the refusal makes it irrelevant.) The environment
variables that re-aim git (`GIT_DIR`, `GIT_WORK_TREE` and their kin) are
dropped from every git call. The anchored-measurement harness therefore
commits each archive extraction to a repository of its own before re-running
`--verify` in it.

Which repository answers is not the same question as which configuration it
answers under. Measured at b999537 in a fresh clone holding a governed,
untracked `src/untracked.py`: under nine reader-controlled configuration
routes (`GIT_CONFIG_COUNT`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_GLOBAL`,
`GIT_CONFIG_SYSTEM`, an `XDG_CONFIG_HOME` config and its ignore file, a
`HOME` gitconfig and its ignore file, an include) the root resolved to the
governed tree every time and the untracked file was reported under none of
them, because each supplied a `core.excludesFile` naming it. A reader
attributes file naming a clean filter hid a modified governed file the same
way. Every git question the tool asks therefore runs through one runner
under a policy-neutral environment: the `GIT_CONFIG_*` family dropped by
prefix, `GIT_ATTR_SOURCE` dropped with the steering variables (it reads
attributes from a commit instead of the working tree, and was measured to
hide a change when an older commit carried `*.py ident`), the system
gitconfig switched off, the global gitconfig pointed at the empty device,
the system attributes file switched off, git's messages pinned untranslated,
and `core.excludesFile`, `core.attributesFile`, `core.fsmonitor` and
`core.longpaths` pinned on the command line. `HOME` is not redirected: with
the global file named explicitly git derives no configuration file from it,
and the two default files it would still derive, the ignore and attributes
files, are the ones pinned. The repository's own `.git/config`,
`.gitattributes` and `.gitignore` still apply, because they are governed
content this repository relies on deliberately -- `.gitattributes` normalises
line endings, so a CRLF-only edit to a governed file is reported clean by
git while it does move the byte digest, which is a pre-existing property of
the repository's policy and not of the reader's machine. This is not
hostile-host isolation: the `git` binary on `PATH`, the reader's ability to
write into the governed tree or its `.git`, and reader control of the
process environment beyond git's configuration are outside what it
establishes.

Three limits of the neutral environment are disclosed rather than papered
over. `GIT_CONFIG_GLOBAL` and `GIT_CONFIG_SYSTEM` exist from git 2.32 (its
release notes; no older git was available to measure): on an older git the
reader's global file is read after all, and only the pinned keys are certain
to outrank it. A checkout owned by another user can no longer be verified at
all, because the reader's `safe.directory` allowance lives in the
configuration this severs; git refuses, and the tool now reports git's
refusal in git's words rather than an absent repository (measured under
review with `GIT_TEST_ASSUME_DIFFERENT_OWNER=1`, which made the tool say git
could not name the repository and provenance say `git:unbound` for a bound
tree). And `core.longpaths` is pinned on because severing the global file
otherwise made a governed path beyond MAX_PATH on Windows an empty, exit-0
answer with a warning on stderr; a warning beside an empty exit-0 answer from
any other cause, an unreadable directory for instance, is still not read as a
refusal.

**Scope.** The extraction's HEAD is a fixture commit, not the anchored commit.
That is provenance: the archive is what anchors the measurement, and at this
baseline `--verify` asks git only whether the working tree agrees with what
git holds, never which commit that is. Should `--verify` ever compare HEAD
against the revision the evidence records, the fixture commit fails that
comparison loudly rather than letting a reader's HEAD stand in for the anchor.
For a checkout whose root is its own repository, run without steering
variables, `--verify` reports what it reported before; a checkout run under
`GIT_DIR` or its kin now answers from its own repository instead of the one
those variables name, and that difference is the repair.

**Serves.** the anchored-measurement convention in
`tests/test_recorded_measurements.py`, the absence-is-not-success control in
`tests/test_absence_is_not_success.py`, and the success criterion in
`CLAUDE.md` that evidence is named for what it is.

## A-022 The basic-user journey projects the Experience Contract; it is not a second workflow

**Ambiguity.** The onboarding surface performed every step of the basic
journey -- project creation, proposal confirmation, provider confirmation,
BRD derivation, a governed build and its result -- without the Experience
Contract, so a project's lifecycle stayed `absent` however far the user got
(measured at 9a16851 through the real application, success and failure
paths, and across a restart). Wiring the surface to the contract raises
four questions the contract does not answer by itself: what the human
scope confirmation requires, which actor performs the evidence-driven
transitions, what READY may claim, and what a capsule from before the
wiring means.

**Resolution.** Every lifecycle advancement the surface records comes from
the contract's own `start_experience`, `advance`, `fail` and `retry`, under
the actor and evidence rules those functions already enforce; the surface
maps a closed set of semantic actions onto fixed transitions and never
accepts a stage from a client. The scope confirmation (lifecycle CONFIRM)
requires a confirmed intent, a confirmed provider and a derived BRD --
exactly the inputs the build consumes and the things the build and BRD
routes already refuse by name -- and no more: the contract's optional
stages are not entered, because nothing on this surface implements them.
BUILD is entered under the person who pressed the button; TEST and GOVERN
are recorded by a system actor from `flow_evidence()` over the completed
flow result, and the automatic path stops at GOVERN. READY is a human act
presenting the gate-results and governance-validation references that
GOVERN recorded, read back from the persisted lifecycle. On the
greenfield acceptance profile as it shipped here no gate ran the Nornyx CLI,
so the translator yielded no governance validation and READY was
unreachable for a real basic-user build; the journey ended at GOVERN and the
page said why. That was the honest outcome of a profile that never asked the
governance question, and it was left as it was rather than improved. A-049
asks it: the profile now runs the real `nornyx check` on the contract each
build generated, and only its passing record is a governance validation. A capsule with no
recorded lifecycle is reported absent, offers only a human "start
tracking" that begins at DISCOVER, and has no stage inferred from its
files. Four limits are disclosed. The contract does not freeze capsule
content after CONFIRM, so a proposal confirmed and a BRD re-derived after
the scope confirmation are built without the lifecycle re-confirming them
(every such input is now the rendering of the confirmed capsule, measured by
equality at CONFIRM and at BUILD; a hand-edited BRD.md was accepted by both
before this slice, so the parenthetical that stood here -- "every such input
is still human-confirmed capsule content" -- was FALSE on that path and is
retired rather than softened, A-032); the contract
declares a `brd_requirements` evidence kind that no stage requires, and
whether CONFIRM should consume one -- and what its reference would denote
-- is a domain decision this slice does not take. BOTH HALVES OF THAT
SENTENCE ARE NOW ANSWERED IN A-032: CONFIRM requires the kind, its reference
denotes the capsule's chain tip beside the BRD's digest, and a build over
content the record does not name is refused. A server that dies
mid-build leaves the lifecycle at BUILD/active, where the next session
reports that no build is running and re-runs it from BUILD without a
second transition and without recording a failure nothing observed; the
person who starts that re-run is therefore not recorded, because the
contract records transitions, not runs, and BUILD's `entered` stays the
first presser. A completed run is recorded whole or not at all: the
surface asks the contract for every evidence step in memory first and
persists TEST then GOVERN only when both are licensed, and otherwise
records one failure at BUILD in the contract's words for the refused step
-- because the contract declares no edge back from TEST, so a failure
persisted there could never be re-run (measured under review with a flow
that reported itself accepted while a gate failed, a shape the real
`DevelopmentFlow` cannot produce because its `accepted` is the conjunction
of its gates).

The store is inside the provider's workspace, and that was an authority
hole (P17-B1, adjudicated a merge blocker). The capsule store lives under
the project directory; `/api/build` hands that directory to the selected
provider as its writable workspace -- Claude with Edit, Write and Bash,
Codex under a workspace-write sandbox -- and both digest chains are one
link deep, so a worker that has read the domain modules can rewrite a
state and recompute the final link, and can commit the result inside the
store's own git repository with the store's identity. Measured at 47bd370
through the production build seam and through the real `DevelopmentFlow`
worker seam: the worker's forged READY was rendered by `/api/state` while
the build ran, persisted, and read back after a restart; a committed
forgery left a clean tree and changed nothing; forged capsule authority
(intent, provider) was rendered the same way. An earlier version of this
entry said detection of such an edit "belongs to the store's git
history". That was insufficient: mutable git history inside the
provider's workspace is not an anchor when the provider can write the
repository, and the claim is withdrawn.

What is established now. The store keeps a seal -- the revision and the
exact bytes of the two authority files -- in a directory OUTSIDE every
project (`~/.nornyx/forge/seals`, beside the reviewer trust store), written
by Forge after each of its own commits and by nothing else. Every load
checks the store against the seal first: the revision, the working tree
(a dirty tree, an extra file) and each file's bytes, so a dirty forgery
and a committed forgery are the same finding, and a clean tree at a new
commit is not trusted authority. While a build runs, every read is
answered from the authority Forge sealed when the build began and every
write is refused, so a forgery on disk is never rendered and no action
can consume it. When the flow returns, the store is checked against that
seal before the result is translated; a store that moved is reset to the
sealed authority, the run is recorded as a failure that names what moved,
and the provider's result is not consulted. A forgery left for a later
process is the TAMPERED finding on every route until a person restores
the sealed authority through one explicit action, which records the
restoration on the lifecycle. Confirmed capsule authority is covered by
the same seal as the lifecycle. The legitimate journey is unchanged.

What the seal does not establish, stated rather than implied away. It is
Forge-owned persistence, not a signature: it is out of a workspace-write
sandbox's reach, so a Codex worker cannot touch it, and it is within the
same operating-system user's reach, so a Claude worker with Bash could.
That is the local trust boundary of A-015 -- the machine's logged-in
user -- and the seal narrows what a provider can do inside it without
claiming to hold against that user. A store with neither a seal marker nor
a seal -- one from before sealing existed -- is reported `unsealed` and is
sealed by Forge's next save; a store that carries the marker and has lost
its seal is the TAMPERED finding with nothing to restore from; a seal that
is unreadable, of another schema, or written for another store anchors
nothing and is that finding too.

Declared is not eligible (independent review of 89910b8, findings R1 to
R3). The seal narrowed what a provider could do to the store, but the
default Claude provider and the seal occupy the same operating-system trust
domain: Claude runs on this path with general shell capability and no
filesystem confinement as the user whose files hold the anchor, so a
validation mechanism cannot establish independence from an actor that can
replace the validation state. The governed basic-user path therefore
executes an engineering provider only when Forge itself can establish that
the provider is confined to the project subject. The Provider Contract
carries that as data: a closed confinement vocabulary (`none`, `declared`,
`established`) and one row per declared provider, and
`governed_build_eligibility` decides from that table and nothing else --
not the request, not the capsule, not the project directory, not the
provider's own account. Claude's confinement is `none`; Codex's is
`declared`, because the workspace-write sandbox is a flag the adapter
passes to a CLI and Forge has not independently established it; nothing is
`established`. Both providers are therefore declared, registered and
selectable, and neither is eligible for the governed build: `/api/build`
refuses before the lifecycle moves and before any flow is constructed, in
the contract's words, tries no other provider, changes no execution mode,
and the page lists the same reason as the blocker. A basic-user journey
whose creation, proposals, human confirmations, BRD derivation and
lifecycle orchestration all work while a real external-provider build is
refused is the intended result of this baseline; the authority invariant
is not weakened to keep a build executable. The deterministic flow the
tests install at the injectable seam carries its own eligibility because it
executes no provider; the served surface passes nothing and uses the
contract's decision, which is pinned. Promotion of any provider to
`established` is future work that requires Forge to verify a confinement,
not to be told about one. The developer CLI's `build --project-dir` is a
terminal path outside the governed basic-user surface: it constructs the
flow over the same store-bearing directory and does not consult the
eligibility decision, which is the "selectable elsewhere" the decision
leaves open; a developer who runs it accepts R1's exposure at their own
console, and it is named here rather than implied away.

Two anchor states that were one are now kept apart. A store Forge has ever
sealed carries a committed marker naming its seal, so a protected store
whose seal is missing is the TAMPERED finding with nothing to restore from
-- no authority is inferred from its files, and recovery is outside this
surface -- while a store with neither marker nor seal is the legacy case
from before sealing existed, reported `unsealed` and sealed by Forge's
next save. The marker's trustworthiness depends on the eligibility gate,
and the dependency runs one way. Measured: removing the marker alone,
uncommitted or committed, is still caught, because the seal outside the
project names it; a protected store reads as legacy only when the marker
AND the seal are both gone, and the seal is outside any workspace. So the
precondition for that fall-open is the same-operating-system-user write the
whole design concedes -- exactly what an unconfined provider holds -- and
the marker is trustworthy at this baseline because no provider executes on
the governed path at all. A later slice
that makes any provider eligible must revisit this before it does so, or it
silently reopens R2 -- and that is no longer a request that a human
remember. The basis is `capsule_store.MARKER_TRUST_BASIS`
(`no_provider_executes_on_the_governed_path`), and
`test_the_marker_trust_basis_cannot_survive_an_eligible_provider` is a
BICONDITIONAL over the eligibility decision: if any provider is eligible that
constant may no longer read that literal, and while none is it must still
read exactly that literal.

Both directions, because round 2 measured what one direction alone was worth.
As a bare implication guarded by `if eligible:` the interlock could be SPENT
IN ADVANCE -- executed, with nothing eligible and the constant drifted to
`tidied_up_by_a_refactor`, the suite exited 0, and it exited 0 again with a
provider then made eligible, because the implication was already satisfied.
Any earlier commit that renamed or tidied the constant would have retired the
control silently, and this paragraph would have gone quietly false exactly as
before. A second, different defect in the same test: with
`PROVIDER_CONFINEMENT` emptied, `eligible` is `[]` whatever the eligibility
decision says, the guarded branch never runs, and the node passed BY VACUITY.
The rows of that table are now pinned by name, and both branches assert. A
third: the node's only other assertion scanned the module docstring for the
NAME `MARKER_TRUST_BASIS`, which was present while the VALUE was not, so
prose and constant could still drift; it now pins the value, and the
docstring carries the literal.

What that control does and does not do, stated at its true size because the
surrounding prose twice claimed more. It does not "turn red the day a real
confinement measurement licenses a provider" on its own: it turns red on a
promotion made while this constant still reads that literal, and the second
assertion is what stops the literal being retired in advance to make that
cheap. It licenses nothing -- no code path consults `MARKER_TRUST_BASIS` to
permit anything; its only readers are its definition, `__all__` and that
test. And it RECORDS a human decision as a code change rather than
establishing anything: editing the constant says a person considered the
marker, not that the marker holds.

Forge's own recovery path was the cheapest way to remove one of the two.
`_rebuild` -- the fallback restoration, reachable from the shipped surface
whenever a worker destroyed or replaced the store's repository -- wiped
everything but the store marker and the two authority files BEFORE it
rewrote them, so `.forge-seal` was deleted while the worker's forged bytes
were still on disk. Measured on this baseline with a `SystemExit` at the
`git init` call: the directory held `['.forge-capsule', 'capsule.json',
'experience.json']`, `protected()` was False, the forged `stage == "READY"`
was still there, and a load whose seal file had also gone returned it as a
legacy store. Not a window but a permanent state, and it reduced the
attacker's remaining cost to the single same-user deletion the paragraph
above already concedes -- with Forge's recovery having paid the other half.
The rebuild now writes the seal marker FIRST and unconditionally, then the
sealed bytes, then the store marker, and wipes afterwards, so no instant of
it holds forged authority under an absent marker. The marker write is
unconditional because `protected()` only asks whether a file of that name
exists: a marker naming another store's seal would otherwise survive the
recovery that exists to correct it.

THE MARKER GOES FIRST, and the ordering that first closed the permanent
fall-open did not put it there -- it wrote the sealed bytes and only then the
marker, which is a window two statements wide rather than a permanent state,
but the same fall-open. `snapshot.files` is `capsule.json` then
`experience.json`, so a death BETWEEN THE TWO left the worker's forged
`experience.json` -- an authority file by the module's own definition -- on
disk with the marker still gone. Measured under review at that head:
`protected()` False and a load whose seal file had also gone returning the
forged `stage == "READY"` again. Two independent reviewers found it; the
design brief that specified the order was where it came from, not the build.
The marker names the STORE and not the bytes, so writing it before them costs
nothing. Three of the four crash rows in
`test_a_crash_inside_the_rebuild_never_leaves_the_store_readable_as_legacy`
vary the marker state at ONE instant (`git init`), which is after both halves
of the first repair and therefore could not see this; the fourth varies the
INSTANT instead, and reverting the hoist alone turns exactly that row red.
What that row asserts is the property and not the bytes: mid-rebuild the
second authority file is not yet the sealed content, and what must hold is
that whatever is on disk sits under a marker naming this store's seal, so a
sealless load refuses instead of reading it as legacy. Nor is the marker a
freshness mechanism: a store
restored wholesale to an earlier state carries its marker back with it. The
seal establishes what Forge last wrote, not that it is the latest thing
Forge wrote: an actor who can replace the store, its marker and its seal
together with an earlier consistent set is not detected by any of them, so
the surface reports the seal's currency as `not_independently_anchored`
and monotonic external anchoring is deferred rather than claimed. That
sentence has since been MEASURED rather than deduced, and what it permits --
including the erasure of a recorded breach by the actor who caused it -- is
written out in A-029, along with the four durable witnesses that were built
for it, each of which was rolled back with the set it was meant to anchor OR
undone by the same user -- the DENY ACE on the seal file was never rolled
back at all: `os.replace` went straight through it, and the owner's implicit
`WRITE_DAC` then stripped it. A-029 states each result per candidate and
counts the same four. A-029 also
carries the one thing that could be earned without external authority: a
`continuity` field held for the life of one running application instance,
reported beside the currency word rather
than replacing it, because the currency word does not move. Not
claimed anywhere: sandboxing of any provider, an authenticated human
identity, cryptographic provenance, A-018, or PR-18.

The injectable seam is a composition-time act and nothing else. `create_app`
takes `eligibility` beside `flow_factory`; a test that installs a
deterministic flow -- one that answers in the flow's shape and executes no
engineering agent -- passes an eligibility that says so, because the gate
exists to keep an unconfined provider off the authority store and that flow
has none. No request, capsule content, project file or provider output
reaches either parameter; the served composition passes neither, so the
shipped surface decides by the contract alone, and that is pinned by test.
A flow injected at the seam without its own eligibility is still gated by
the contract's decision. A process the provider
leaves running after the flow returns is caught at the next load, not
while it writes. The seal is written after the store's commit, so a process
that dies between the two leaves Forge's own newest commit reading as a
breach at the next load; that fails closed, and a restoration then returns
the store to the previous sealed revision, losing that one transition
rather than trusting anything unsealed. Measured through both authority
routes and through `/api/state`, and now pinned by
`test_a_commit_that_landed_before_its_seal_fails_closed` -- it had no
coverage at all before, only the legacy never-sealed case did. What that
measurement also found is that the refusal MISDESCRIBED it. The seal
compares a revision, a working tree and file bytes; the refusal said the
store "was written outside this adapter" and the human restore route wrote
"modified outside Forge" into permanent lifecycle history. Both are claims
about an ACTOR, and this specimen is a Forge crash with no external actor
anywhere in it. Both now state what was measured and name the identity
SUPPLIED with the request that asked for the restoration.

SUPPLIED, NOT ESTABLISHED, and round 2 is why the word changed. This slice
first wrote that the record names "the one actor this route does establish:
the human who restored". It establishes nothing of the kind: `actor.ident` is
taken verbatim from the request body and validated only for shape by
`_IDENT`, on a surface whose own trust boundary says in as many words that it
does not authenticate humans and whose page supplies the value from a
free-text field. Driven: a POST naming `ceo@nornyx.example` returns 200 and
that string goes into permanent lifecycle history. So a slice whose thesis
was that it says only what it measured removed two unmeasured actor claims
and put a third in their place. The record now says who ASKED, as the request
stated it. Whoever moved the store is still not known, and git metadata
cannot say -- a writer inside the store commits with the store's own
identity, which the suite's own attacker uses -- so no trust is derived from
author, committer or parentage; they may describe and may never license a
load. Around a BUILD the record does go further and attributes the movement
to the provider; that attribution has a basis this route lacks (the directory
was handed to the provider for exactly that interval) and it is still an
attribution rather than a measurement, recorded below as such. The verdict is unchanged: untrusted, restorable, and
the cost of failing closed is still the transition, the stage's
one-failure-per-stage allowance, and a permanent history entry -- now one
that blames nobody. The revision that entry reports is the one the store
stands at when the restoration returns, not the one it was reset to;
recording the failure is itself a commit, and the payload was measured
naming a revision the store had already moved past. A breach found when the sealed
lifecycle is already failed is restored and reported for the session but
cannot be recorded on the lifecycle, which admits one failure per stage.
The developer CLI's `build --project-dir` reads the capsule under the same
seal. The domain modules' own docstrings still say a full-chain rebuild is
"git history's to catch"; that sentence is true of the chain and was never
enough for a repository the provider can write, which is what the seal is
for. Whether the seal should be strengthened beyond this boundary is a
decision for a later slice, not this one.

The capsule and the lifecycle are two files in one git repository, and
every save stages the whole tree. Measured under review with the two
written under separate serialisation: a lifecycle save paused after its
file landed, a concurrent proposal's `git add -A` swept `experience.json`
into the proposal's own commit, and the lifecycle save then found nothing
left to commit. One in-process store lock now serialises every read and
write of the store, the build thread's included; it is held around store
access only, never around the build.

WHAT THE SEAL RE-PROOF DID NOT MEASURE, carried forward rather than closed.
Every "death" reproduced above was a Python exception, not a SIGKILL or a
power loss: whether `os.replace(tmp, path)` in `seal()` can leave a torn or
absent seal on NTFS under a hard kill is unmeasured, and if it can, the
precondition for the rebuild fall-open gets cheaper rather than harder. All
of it was measured on Windows 11 only -- `_remove_tree`'s read-only retry and
`git clean -fdxq` on POSIX are untested here. `store_lock` serialises
in-process readers only, so whether two Forge processes can hold one store
concurrently, and therefore whether the rebuild's remaining instants are
reachable WITHOUT a crash, is unmeasured. `save` does not call
`assert_sealed()`; only the two loads and the restore route do, and whether
any reachable sequence reaches `save` or `protect` on an unverified store --
the developer CLI's `build --project-dir` in particular -- was not traced.
`git reset --hard` returning non-zero falls through to `_rebuild` silently,
and whether a file lock from an antivirus or an indexer can produce a PARTIAL
reset that then passes `seal_problems` was not tested. One claim was left
standing deliberately: the build thread still records that "the provider
modified the project's authority store during the build". That attribution
has a basis the crash case lacks -- the directory was handed to a provider
for exactly that interval -- but it is still an attribution rather than a
measurement, and it is named here rather than repaired outside this slice.
Detection of a wholesale rollback of store, marker and seal to an earlier
consistent set is unchanged and still deferred; nothing here anchors
freshness.

WHAT ROUND 2 CHANGED, after three independent read-only reviews of the
re-proof above. Four repairs and two follow-ups, each mutation-proved in an
isolated copy outside any repository of the programme, with the imported
module's `__file__` printed beside every verdict:

- THE REBUILD'S REMAINING WINDOW IS CLOSED. `_write_seal_marker()` is hoisted
  above the authority-byte loop, and a FOURTH crash instant --
  between-the-two-authority-writes -- was added to the parametrisation.
  Reverting the hoist alone reddens exactly that row and leaves the other
  three green, which is what makes the row the thing that demands the fix.
  Driven as well as tested: a CHILD PROCESS killed with `os._exit(9)` at that
  instant, forging a READY that is self-consistent to the digest chain, and
  the directory read afterwards by a fresh process.

      the reviewed head's rebuild, verbatim
        on disk  ['.forge-capsule', 'capsule.json', 'experience.json']
        protected() False   sealless load  RETURNED stage='READY'
      the hoist reverted, nothing else
        on disk  ['.forge-capsule', 'capsule.json']
        protected() False   sealless load  CapsuleStoreError
      as shipped
        on disk  ['.forge-capsule', '.forge-seal', 'capsule.json']
        protected() True    sealless load  CapsuleSealMissing

  The middle row is the honest nuance and is stated rather than rounded off.
  With the hoist reverted but `_write_fresh` in place, the forged
  `experience.json` has already been unlinked at that instant, so the store is
  refused by a DIFFERENT mechanism -- an absent file, not the marker -- and
  `protected()` is still False. The marker invariant is what is violated
  there, which is exactly what the test asserts, and it is why the test
  asserts the marker rather than the outcome. The reachable READY read belongs
  to the reviewed head's ordering, the top row.
- THE INTERLOCK IS A BICONDITIONAL AND NO LONGER VACUOUS, and pins the
  docstring's VALUE rather than the constant's name. Three defects, described
  in the marker paragraph above.
- THE RESTORE ROUTE SAYS "SUPPLIED", NOT "ESTABLISHED". Described above.
- THE AUTHORITY PAYLOAD IS NOT BYTE-IDENTICAL, and the re-proof's own commit
  message says otherwise. That message reads "The authority payload is
  untouched and `not_independently_anchored` has not moved." Measured, the
  second half is true and the first is not: this slice deliberately changed
  `last_restoration.revision` -- it is the D-5 repair recorded above, and the
  same commit boasts of it three paragraphs earlier. What is true is narrower
  and is the claim that stands from here, diffed against 3b25d87: the
  payload's KEY SETS are unchanged in both shapes it has (`anchor`,
  `currency`, `last_restoration` at rest; the same three plus `build` while a
  build runs); `currency` is the same literal in both revisions and has not
  moved; and `last_restoration.revision` changed on purpose. A commit message
  cannot be corrected without discarding the reviewed head, so the correction
  lives here rather than there; where the two disagree, this paragraph is the
  claim and that sentence is the error it replaces.
- THE RECOVERY PATH NO LONGER WRITES THROUGH A PLANTED LINK. Measured under
  review at the reviewed head, and IDENTICAL at its parent, so not a
  regression of either: the rebuild wrote the authority files with a bare
  `write_text` while the wipe preserves those names regardless of SHAPE, and
  a hardlink -- no privilege needed on NTFS -- planted at an authority path
  made a restoration overwrite a file OUTSIDE the store with the sealed
  bytes. Every write `_rebuild` makes now goes through `_write_fresh`, which
  removes the entry first. Pinned at all four preserved names by
  `test_the_rebuild_writes_no_bytes_outside_the_store_through_a_planted_link`.
- THE BUILD-PATH ATTRIBUTION IS SCOPED. `onboarding_app`'s module docstring
  covered both routes in one paragraph and said "a store that moved outside
  Forge is restored"; that attribution is defensible around a build and has
  no basis at rest, and the paragraph now says which is which.

WHAT ROUND 2 DID NOT REPAIR, and is not claimed to have:

- `actor.ident` is still an unauthenticated self-assertion. The wording is
  corrected; the surface still does not authenticate humans, and A-015's
  local trust boundary is unchanged. What bounds it is shape only:
  `_IDENT` is `^[A-Za-z0-9][A-Za-z0-9._@ -]{0,119}$`, which admits any
  plausible identity and forbids `;`, so the value cannot forge an extra
  problem inside the `"; ".join(problems)` it is interpolated into.
- `_write_document` and `_write_experience` on the ORDINARY save path still
  write through a planted link. That is unchanged from the parent and outside
  this slice; `save` does not call `assert_sealed()` either, so it is not
  protected by that. Only the recovery path is hardened.
- The SYMLINK variant of the same planting is unverified on this host
  (WinError 1314 without the privilege); only the hardlink variant was
  driven. `_write_fresh` unlinks a symlink rather than following it, but that
  branch is reasoned, not measured here. CI runs ubuntu-latest, where the
  symlink is unprivileged.
- The interlock still LICENSES NOTHING and establishes nothing about the
  marker. It forces a promotion to state a new basis in the same commit.
- Everything in the paragraph above this one stands, with one narrowing. The
  between-authority-writes instant was driven BOTH as a `SystemExit` in the
  test and as an `os._exit(9)` in a child process, which skips `finally` and
  every unwind -- so that instant is no longer exception-only, and a fresh
  process read the directory afterwards. Every OTHER death here is still a
  Python exception; `os._exit` is not a power loss or an external SIGKILL, so
  whether `os.replace(tmp, path)` in `seal()` can leave a torn or absent seal
  on NTFS remains unmeasured. The measurements are still Windows-only,
  `store_lock` is still in-process, and the build thread's provider
  attribution is still an attribution.

ROUND 3 found that one of round 2's two repairs REOPENED what the other one
closed, three lines apart, and that a third had been silently doing nothing
all along:

- THE MARKER'S OWN WRITE WAS NOT ATOMIC, so hoisting it first bought nothing
  at the one instant that mattered. `_write_fresh` -- added by round 2 to stop
  the recovery path writing through a planted link -- removed the entry and
  THEN wrote it. `_rebuild` calls it on the seal marker before anything else.
  Between those two statements the store therefore held the worker's forged
  authority under NO marker: exactly the fall-open the hoist exists to close,
  put back inside the hoisted statement. Measured on the reviewed head, in
  both forms, with the honest reset route made unreachable:

      a crash inside the marker's own write
        on disk  ['.forge-capsule', 'capsule.json', 'experience.json']
        protected() False   sealless load  RETURNED stage='READY'
      an ordinary OSError at the same instant (ENOSPC)
        restore() raised CapsuleStoreError, whose own docstring reads
        "The store cannot satisfy the request. Nothing was partially written."
        on disk  ['.forge-capsule', 'capsule.json', 'experience.json']
        protected() False   sealless load  RETURNED stage='READY'
      as shipped by round 3, both forms, WITH A FILE AT THE DESTINATION
        the marker on disk is the OLD one or the NEW one, never neither

  THAT LINE READ "as shipped, both forms" AND WAS FALSE AS WRITTEN. It is true
  only of a FILE destination. Round 4 measured a directory and a junction at
  the same name reproducing the whole defect above, and the qualification --
  not the claim -- is what survives; see ROUND 4 below.

  That entry list is verbatim the one `_rebuild`'s docstring quotes as the
  PRE-REPAIR defect. The second row is the worse of the two and is why it is
  a separate test: it is DURABLE rather than a window, it needs no crash --
  a full disk, or a real-time scanner holding the create -- and the surface
  reports a clean refusal whose exception promises that nothing was partially
  written, when what it had in fact done was remove the store's second factor.

  `_write_fresh` now writes a finished file to a sibling and `os.replace`s it
  into place, which is `seal()`'s idiom eighty lines down and for the reason
  stated there. It keeps everything the removal bought -- measured, a planted
  hardlink at an authority path: `os.replace` SUCCEEDED and the file outside
  the store kept its own bytes on the old inode -- and only a directory still
  needs removing first, because a rename cannot replace one. The temp name
  carries 64 random bits, because unlike `seal()`'s fixed sibling it is a name
  INSIDE the store, which is the hostile directory; a predictable one could be
  pre-planted as a link and become the write primitive this closes.

  Pinned by two new rows, and only by them:
  `...readable_as_legacy[intact-inside-the-marker-write]` and
  `test_an_oserror_inside_the_marker_write_does_not_permanently_strip_the_marker`.
  `intact` is the marker state that shows it, because it is the one where
  Forge's OWN recovery is what makes the marker absent. The instrument is
  delimited by `_write_seal_marker` rather than by a filename, so it reaches
  a remove-then-write and a write-then-rename at the same instant; if a later
  implementation writes the marker some third way the arming never fires,
  `restore()` does not raise, and the row goes red at `pytest.raises` rather
  than passing for the wrong reason.

- A JUNCTION WAS NEVER REMOVED BY THE WIPE -- only claimed to be, by
  `_rebuild`'s own first paragraph, which lists a junction among the shapes it
  takes. Measured by calling `_remove_tree` at 07d67c7 on a planted junction:
  it RETURNED NORMALLY and the junction was still there afterwards. `rmtree`
  refuses a junction with `Cannot call rmtree on a symbolic link`, and it
  reports that refusal by calling the error handler with its own CHECK,
  `os.path.islink` -- not a removal. The clear-and-retry handler dutifully
  re-ran the check, the check answered False, and `rmtree` returned having
  deleted nothing and RAISED NOTHING. Not a refusal: a silent no-op, for as
  long as that helper has existed. `os.rmdir` removes the link and leaves the
  target untouched (measured, target contents intact), and that is what the
  helper now does, before `rmtree` is reached.

  The review reported this as `_remove_tree` REFUSING a junction with
  `PermissionError [Errno 13]`. That error is real and was reproduced, but it
  comes one statement later, from `write_text` meeting the directory the
  no-op left standing. The distinction is the finding: a refusal is loud and a
  no-op is not, and the wipe -- which has no write after it to raise -- was
  getting the silent one.

- A READ-ONLY DESTINATION NO LONGER DENIES THE RECOVERY PERMANENTLY. This is
  the P2 of round 3, and the measurement corrected the expectation that
  writing-then-renaming would dissolve it: `os.replace` over a destination
  carrying `attrib +R` raises `PermissionError [WinError 5]`, exactly as the
  unlink it replaced did. One `attrib +R` on `.forge-seal` -- a command the
  same-user writer A-015 concedes -- would otherwise disable the product's
  human recovery route for good. `_replace_fresh` clears the bit and retries
  once, which is the remedy `_remove_tree` already applies to git's read-only
  objects. GUARDED ON `st_nlink`, because `os.chmod` through one name of a
  hardlink clears the bit on EVERY name -- measured: a read-only file outside
  the store became writable through a link planted inside it. A name the store
  does not solely own is left alone and the refusal stands.

  All four shapes driven through the real `restore()` on both trees, with each
  plant asserted to have landed before the call (an unasserted plant made the
  junction row read as a clean success once, and proved nothing):

      shape planted in the store        07d67c7        round 3
      .forge-seal read-only             WinError 5     RESTORED
      junction at capsule.json          Errno 13       RESTORED, victim intact
      held handle on capsule.json       WinError 32    WinError 5   (still denied)
      read-only HARDLINK, capsule.json  WinError 5     WinError 5   (still denied)

  Two of the four closed. In every row of both columns the marker survived and
  `protected()` stayed True, so each denial is a refusal and none of them is a
  fall-open. The last row is the `st_nlink` guard doing its job: the file
  outside the store was NOT made writable and kept its bytes.

  THE CONCLUSION IS TRUE OF THESE ROWS AND FALSE OF THESE SHAPES, and round 6
  is the difference. Every row above holds the seal marker PRESENT, which is
  the one state in which a failed removal cannot open anything -- the store
  goes on demanding a seal because the marker was never at risk. It is not
  the precondition the rest of this section uses: a fall-open needs the marker
  ABSENT, which is one same-user deletion A-015 concedes. Re-driven at
  eb8e9d0, both preconditions, the same shapes and the same instrument:

      shape at the authority path     marker present    marker deleted
      junction at capsule.json        refusal           refusal (restored)
      held handle capsule.json        refusal           FALL-OPEN (transient)
      held handle experience.json     refusal           FALL-OPEN (transient)
      read-only HARDLINK capsule.json refusal           FALL-OPEN (permanent)
      read-only capsule.json          refusal           FALL-OPEN (permanent)
      read-only experience.json       refusal           FALL-OPEN (permanent)

  So the sentence above is not withdrawn -- it is bounded. What it asserts of
  its own rows is exactly right, and reading it as a statement about the
  shapes was what left five cells unmeasured for two rounds. Round 6 closes
  every one of them: on this tree all TWELVE cells of the table above -- six
  rows, two preconditions -- are refusals. Twelve, not thirteen; a wrong count
  inside the paragraph whose job is correcting an over-read is the same defect
  in miniature, so it is corrected by re-driving the table rather than by
  re-reading it.

  AND TWO OF THE THREE READ-ONLY ROWS RESTORE, NOT THREE. The third cannot,
  and that is a DESIGN and not a residue: `read-only HARDLINK capsule.json` is
  the shape `_solely_owned_file` exists to refuse, since the chmod that would
  free it clears the bit on the file OUTSIDE the store -- measured, `True`
  before and `False` after, without the guard. `_unlink_clearing_read_only`'s
  own table already records that row as "REFUSED, bit intact", and the shape
  matrix asserts the outside victim keeps its bit. Re-driven at this head,
  both preconditions, `restore()` returning AND the store matching its seal
  afterwards:

      read-only capsule.json           RESTORED
      read-only experience.json        RESTORED
      read-only HARDLINK capsule.json  REFUSED, by design, at both

  The refusal is still fail-closed -- the store ends PROTECTED and a sealless
  load reads nothing -- so what the third row loses is the remedy, not the
  boundary. Recoverability and fail-closure are two properties here and the
  rows keep them apart; a sentence that says "the three read-only rows
  RESTORE" merges them back.

- `shutil.rmtree(onerror=...)` is deprecated in 3.12 and removed in 3.14, and
  round 2 made it newly reachable from every write the recovery path makes.
  `onexc` under a version guard, since `requires-python` allows 3.10.

- THE BETWEEN-AUTHORITY-WRITES INSTRUMENT MATCHED A FILENAME, and its own
  comment claimed it did not -- "patched on the Path method rather than on the
  store's write helper so the same instrument reaches an implementation that
  writes either way". It matched `capsule/experience.json` by equality, which
  reaches only an implementation that writes the destination IN PLACE. The
  repair above made the rebuild write a finished file and rename it, and that
  row failed at `pytest.raises` the first time it ran. It now matches the
  destination or a sibling whose name extends it. Recorded because the comment
  was the thing that was false, and because the row failed LOUDLY rather than
  passing -- which is the property that made the fix findable and is now
  stated in both marker-write rows too.

- THE ROUND 2 FALSIFICATION TABLE IS SUPERSEDED, NOT WRONG, and the review's
  correction to it conflated two of its rows. The review reported that "the
  parent-`_rebuild` mutation" reddens SEVEN where round 2's message says four.
  Round 2's message lists TWO rebuild substitutions, with two counts:
  "9522606's _rebuild verbatim  4 red" and "the 3b25d87 rebuild order
  verbatim  7 red". They are different bodies. The first (post-rebase,
  `d836e1d`) writes the marker AFTER the authority bytes but still before
  `git init`, so the three at-git-init rows find the marker present and stay
  green; only the between-authority-writes row and the planted links go red.
  The second (`5e4148b`, the base this slice sits on) wipes FIRST and never
  calls `_write_seal_marker` at all, which is what reddens every crash row.
  Measured on this tree, against round 3's larger set, both bodies extracted
  as bytes from `git cat-file` and substituted verbatim:

      substitution                     round 2's set     round 3's set
      d836e1d's _rebuild                    4                 6
      5e4148b's rebuild order               7                 9
      the hoist reverted                    1                 3

  `3b25d87`'s and `5e4148b`'s `_rebuild` bodies were compared before that row
  was written and are BYTE-IDENTICAL, so round 2's figure and this one measure
  the same substitution across the rebase. Both round-2 figures reproduce
  exactly once the two rows round 3 adds are set aside, so nothing in that
  table was wrong -- it simply had two fewer rows to redden.

  The review's detail was right about the first body in one respect --
  `[.forge-seal]` stays green because `_write_seal_marker` is not part of the
  substituted body, and it does -- and wrong about the crash rows, which
  belong to the second. Round 2's counts were correct for round 2's test set,
  and both rows bite harder now only because there are two more rows to bite.
  The hoist row moves for a reason worth stating: reverting the hoist puts the
  sealed bytes on disk BEFORE the marker write, so both new rows correctly
  report that they can no longer reach the state they exist to measure, rather
  than passing over its absence. A commit message cannot be corrected without
  discarding the head it describes, so the correction lives here; where they
  disagree, this paragraph is the measurement.

WHAT ROUND 3 DID NOT REPAIR, and is not claimed to have:

- A HELD HANDLE ON A DESTINATION STILL DENIES THE RESTORE. `os.replace` raises
  the same `PermissionError [WinError 5]` while any process holds the file
  open -- a still-running worker, an editor, AV, the indexer -- and no `chmod`
  can help, because it is not a permission. It fails CLOSED and it is not
  permanent: it lasts exactly as long as the handle, and the next `restore()`
  succeeds. The review that found it said "for good", which is true of the
  read-only case above and not of this one.
- THE READ-ONLY RETRY IS DELIBERATELY NOT APPLIED TO A SHARED INODE. A
  read-only hardlink planted at an authority path still denies the restore,
  because clearing the bit would reach outside the store. Fails closed. The
  capability given up is small -- a same-user attacker can already run
  `attrib -R` on its own file -- and it is given up anyway rather than
  reasoned away.
- A JUNCTION AT AN AUTHORITY PATH is removed by the wipe now, but a junction
  is still refused rather than followed anywhere `os.replace` meets one
  (`PermissionError [WinError 5]`, measured, with the target's contents
  intact). Fails closed.
- A DEATH BETWEEN THE TEMP WRITE AND THE RENAME CAN LEAVE A STRAY
  `<name>.<hex>.tmp` IN THE STORE. The `OSError` path removes it; a process
  death cannot be helped by any `finally`, exactly as `seal()`'s own
  `.json.tmp` cannot. `_rebuild`'s wipe takes it, since the temp name is in no
  keep set, so it cannot reach a rebuilt store; on the ordinary `_mark_sealed`
  path a survivor would be committed by the following `git add -A`. Its
  content is the marker JSON, it is not an authority file, and the seal
  covers what it covers -- but it is a new artifact this idiom can leave and
  the previous one could not, so it is stated rather than implied.
- SYMLINKS ARE STILL UNVERIFIED ON THIS HOST (WinError 1314 without the
  privilege), for the replace as for round 2's unlink. CI runs
  ubuntu-latest, where the symlink is unprivileged.
- EVERY MEASUREMENT ABOVE IS WINDOWS-ONLY AND EXCEPTION-DRIVEN. `os.replace`
  is assumed atomic on NTFS on the strength of the platform's contract, not
  measured against a power loss or an external SIGKILL -- the same limit round
  2 recorded for `seal()`, now load-bearing in one more place.

ROUND 4 found that round 3 closed ONE SHAPE of the invariant and left TWO
open, which is the second consecutive round in which a repair to this function
left a shape out:

- A DIRECTORY OR A JUNCTION AT `.forge-seal` REPRODUCED THE WHOLE ROUND-3
  DEFECT. `os.replace` cannot replace either, so `_write_fresh` removes them
  first -- and round 3 removed them where the old code did, BEFORE the temp
  existed. `_write_seal_marker` is `_rebuild`'s first statement, so the marker
  was absent again while the worker's forged authority sat on disk. Measured at
  889542a with nothing patched but `Path.write_text` -- the fault model of
  round 3's own `OSError` row -- with the honest reset route made unreachable
  and the plant asserted to have landed:

      shape at .forge-seal   form      protected()   sealless load
      directory              OSError   False         RETURNED stage='READY'
      directory              crash     False         RETURNED stage='READY'
      junction               OSError   False         RETURNED stage='READY'
      junction               crash     False         RETURNED stage='READY'
      file                   both      True          REFUSED CapsuleSealMissing

  On disk in every red row: `['.forge-capsule', 'capsule.json',
  'experience.json']` -- verbatim the entry list `_rebuild`'s docstring quotes
  as the PRE-REPAIR defect. The `OSError` form is durable, needs no crash, and
  is reported behind a refusal whose own docstring promises that nothing was
  partially written. And it is a DEGRADATION FORGE ITSELF CAUSES: before the
  call the planted shape already made `protected()` True and already made a
  sealless load refuse, so the restoration removed a factor it found in place.
  That before-state is now asserted in the rows, which is what makes them
  measure a degradation rather than an absence.

  THE REPAIR IS A TWO-LINE REORDER: the removal moves INSIDE the `try`, after
  the finished temp exists. Everything that can raise has then already
  happened. Re-measured on the shipped tree, same instrument:

      directory  OSError  protected() True   REFUSED CapsuleSealMissing
      directory  crash    protected() True   REFUSED CapsuleSealMissing
      junction   OSError  protected() True   REFUSED CapsuleSealMissing
      junction   crash    protected() True   REFUSED CapsuleSealMissing

  A concurrent observer counting the marker's absence STRICTLY INSIDE
  `_write_fresh`, over 300 writes per shape:

      shape        889542a         as shipped
      file         0 / 2518        0 / 2556
      directory    1706 / 4204     663 / 4032
      junction     1475 / 2544     581 / 2087

- WHAT ROUND 4 SAID WAS NOT CLOSED -- AND FOUR THINGS WRONG WITH HOW IT SAID
  IT, EACH REFUTED BY MEASUREMENT IN ROUND 5. The sentence read: a CRASH-ONLY
  MICRO-WINDOW survives for a directory and a junction; the removal and the
  rename are two adjacent syscalls; "the DURABLE form disappears entirely (no
  `OSError`, no full disk, no scanner can reach it)"; the window "narrows to
  roughly a third". The inherence is right. The rest is not.

  * NOT CRASH-ONLY, AND NOT DURABLE-FREE. `_replace_fresh` runs AFTER the
    removal and raises on its own. One ordinary concurrent reader -- a thread
    doing nothing but enumerate the store and read what it finds, which is
    what an indexer, a backup agent or Defender does -- opens the finished
    temp, and a handle on the SOURCE denies the rename with a sharing
    violation. No privilege, nothing patched, no crash. 400 rounds per shape:

        destination   succeeded   raised            durably ABSENT after
        regular file  390         10                 0 / 10
        directory     305         95 (WinError 32)  95 / 95
        junction      399          1 (WinError 32)   1 / 1

  * "NO SCANNER CAN REACH IT" IS THE OPPOSITE OF WHAT WAS MEASURED. A scanner
    is exactly what reached it -- and round 4's own bullet further down had
    already driven a scanner-shaped observer, measured 5, 9 and 11 denials of
    300 writes, and concluded "it fails CLOSED". That conclusion is true at a
    FILE destination, where there is no removal and the old marker is still
    standing, and false at a directory or a junction, where the removal has
    already happened. The shape axis and the failure-mode axis were each
    measured and never crossed; the same gap produced this sentence and the
    two shapes round 4 itself had to repair.

  * NOT A MICRO-WINDOW. Round 4's own residue figures put the marker's
    absence at 662/4023 = 16.5% of the call at a directory and 640/2202 =
    29.1% at a junction.

  * AND NOT "ONLY A DIRECTORY AND A JUNCTION". That is a LIST of shapes, and
    it missed the one that is neither: a DANGLING junction, whose removal the
    shipped guard skipped entirely. See the round-5 block below.

  The inherence stands and no fourth guard patch would change it: `os.replace`
  cannot replace a directory, so the remove-then-create window is irreducible
  for a directory-shaped entry. Round 5 therefore stopped patching the guard
  and broke the other half of the conjunction instead.

- TWO SHIPPED CLAIMS WERE FALSE AS WRITTEN AND ARE NOW QUALIFIED.
  `_write_seal_marker` said "the marker on disk is the old one or the new one
  at every instant -- never neither", and the round-3 block above said "as
  shipped, both forms" of the same. Both are true of a FILE destination and
  false of the other two, which is exactly the shape the repair had missed.
  The claim now states which destination it holds for, and names the residue
  for the other two in the same paragraph. A false claim about a security
  property is the blocking category under the founder's split merge bar, and
  it is recorded here rather than quietly edited, because the sentence had
  been strengthened past its measurement in the same commit that measured it.

- NOTHING DEMANDED EITHER SHAPE. Before this round, `forge-seal` intersected
  with `mkdir|mklink|junction` across the whole repository returned nothing:
  no test anywhere planted a directory or a junction at the marker. That is
  why round 3's repair could reopen for two shapes what it closed for one, and
  it is the same absence round 3 recorded about its own instant. Four rows now
  demand it -- two shapes by two forms -- and reverting the reorder turns all
  FOUR red, with every other row in the module green:

      test_a_failure_inside_the_marker_write_leaves_a_directory_marker_standing[crash]
      test_a_failure_inside_the_marker_write_leaves_a_directory_marker_standing[oserror]
      test_a_crash_inside_the_marker_write_leaves_a_junction_marker_standing
      test_an_oserror_inside_the_marker_write_leaves_a_junction_marker_standing

  The substituted body is round 3's ordering verbatim; the diff against the
  shipped one is the two-line reorder and nothing else. The instrument is
  self-checking in the way round 3 established: it is delimited by
  `_write_seal_marker` rather than by a filename, so an implementation that
  writes the marker some third way never arms it, `restore()` does not raise,
  and the rows go red at `pytest.raises` instead of passing over the absence.

- FORGE'S OWN CRASH MANUFACTURED A TAMPER FINDING AGAINST AN UNTOUCHED STORE,
  and that is repaired rather than only disclosed. A stray `<name>.<hex>.tmp`
  left by a death between the temp write and the rename -- the survivor the
  round-3 list above already conceded -- made the cleanliness check report
  `["the working tree is not clean: ?? .forge-seal.<hex>.tmp"]`, and every
  later load refused with `CapsuleSealError`. Fail-closed and repairable, but
  the product was reporting TAMPERED about a store nobody had touched, on
  account of its own crash, and the human restore it invites costs the
  lifecycle a transition. `_tree_changes` now drops one line shape: an
  UNTRACKED file, in the store root, whose name carries Forge's own temp
  suffix.

  THE WIDENING THAT COSTS, STATED. The exemption is NOT a claim that the file
  is Forge's -- the name is the only evidence and any writer in the store can
  forge a name. What it says is only that such a file is not BY ITSELF a
  tamper finding, and an attacker can therefore keep one inert file in the
  store root out of the cleanliness report. It can carry no authority: nothing
  in the module reads the store by pattern, and the authority files, the store
  marker and the seal marker are each read by exact name with their bytes
  compared to the seal regardless of what else is present. A tracked file of
  that name that was modified or deleted is still a finding, an untracked file
  of any other name is still a finding, and one below the store root is still
  a finding -- all three measured. The matcher and the name-builder are one
  constant apart and are pinned against each other in both directions, because
  two descriptions of one rule is where this repository keeps finding rot;
  drift would fail SAFE (an unrecognised stray goes back to being a finding)
  and is pinned anyway.

WHAT ROUND 4 DID NOT REPAIR, and is not claimed to have:

- `_replace_fresh`'s `st_nlink == 1` GUARD IS CHECK-THEN-ACT. Between the
  `os.stat` and the `os.chmod` a same-user worker can create a hardlink to the
  destination, and the read-only attribute is then cleared on a file outside
  the store. Attribute only -- no write reaches the outside file, because the
  rename that follows swaps the directory entry -- and the guard still blocks
  the case it was built for. REASONED, NOT MEASURED: the window was not driven
  on this tree, and it is recorded as reasoning rather than as a measurement.
- THERE IS NO `fsync`, on the temp file or on the containing directory.
  `os.replace` orders the directory ENTRY, not the data behind it, so a POWER
  LOSS -- not a process death, which the rows above do drive -- can leave a
  truncated or empty `.forge-seal`. The resulting state is fail-closed: the
  marker is present and does not name this store's seal, so `seal_problems`
  reports it and the load refuses. Unmeasured, like every other power-loss
  claim in this section.
- `os.replace` OVER A CONCURRENTLY-OPEN DESTINATION STILL RAISES
  `PermissionError [WinError 5]`, and the single chmod retry cannot help,
  because it is not a permission. Round 3 recorded this for a held handle and
  called it an attacker-shaped case; it is not. MEASURED HERE WITH NO ATTACKER
  AT ALL: an ordinary observer thread doing nothing but `Path.exists()` on the
  destination denied 5, 9 and 11 of 300 marker writes across three runs. Any
  indexer, scanner or editor touching the file is enough, and it is reachable
  in normal operation rather than only under attack.

  "IT FAILS CLOSED" WAS TRUE OF ONE SHAPE AND WAS WRITTEN OF ALL THREE. At a
  FILE destination there is no removal, the old marker is still standing when
  the rename is denied, and the store does fail closed -- measured, 0 of 10
  denials left the name absent. At a directory or a junction the removal has
  already happened, so the same denial leaves the marker DURABLY ABSENT --
  measured, 95 of 95 and 1 of 1. The conclusion was drawn from the file rows
  and generalised across a shape axis that was measured separately in the very
  same round. Corrected in round 5, where the state it leaves is fail-closed
  for a different reason: the untrusted authority is gone before the marker
  can be.
- THE JUNCTION ROWS DO NOT RUN ON CI. A junction is an NTFS directory-shaped
  reparse point that `is_symlink()` reports False for; POSIX has no equivalent
  (a symlink to a directory answers True and takes a different branch), so the
  plant cannot be built on the Linux test jobs. Both are declared skips, the
  first this slice has declared. The property is not weakened: the two
  DIRECTORY rows take the identical branch of `_write_fresh` and execute on
  every platform, so deleting the reorder cannot hide behind the exemption.
- THE SKIP CENSUS CANNOT DECLARE ONE PARAMETER OF A PARAMETRISED ROW -- and
  round 4 wrote that it cannot declare a parametrised row at all, which is
  false. `classify` keys `EXPECTED_SKIPS` on the node id with `[param]`
  STRIPPED, so a declaration covers the whole identity;
  `test_every_declared_exemption_names_a_test_that_exists` then resolves
  `def <name>(` against the bare function name and finds it. That is exactly
  how `test_w16_w17_the_journey_reaches_the_governed_boundary_and_the_build_is_refused`
  -- a parametrised row -- has been declared since PR-18, with
  `EXPECTED_SKIP_CASES` bounding how many of its cases may skip. Round 5's
  shape matrix is declared the same way. What remains true, and is the whole
  of the limitation, is that a declaration cannot single out ONE parameter: a
  row skipping for a reason its siblings do not still has to be its own
  function, which is what the junction rows are.
- SYMLINKS REMAIN UNVERIFIED ON THIS HOST, unchanged from round 3, and every
  measurement in this round is Windows-only and exception-driven for the same
  reasons stated there.

**Round 5 -- the fall-open is a CONJUNCTION, and the other half is what
breaks.** Three rounds patched the seal marker's write and each closed the
shapes it had enumerated while leaving one out. Round 5 stopped.

- THE CELL THAT WAS LEFT OUT, AND IT IS WORSE THAN EITHER ROUND 4 CLOSED. A
  DANGLING JUNCTION at `.forge-seal` -- one unprivileged
  `mklink /J .forge-seal <nonexistent>`, no crash, no patched write -- skipped
  the removal entirely, because `Path.is_dir()` STATS THROUGH a reparse point
  and answers False for a junction whose target is gone, while Win32 still
  refuses to rename over the directory-attributed entry. Measured at 719c744:

      .git INTACT : restore -> CapsuleStoreError: PermissionError [WinError 5]
                    protected=False   sealless load: RETURNED stage='READY'
      .git REMOVED: identical
      on disk       ['.forge-capsule', 'capsule.json', 'experience.json']

  PERMANENT: the honest `git reset --hard` route cannot repair it either, so
  `_rebuild` runs and fails the same way on every later call. `_is_junction`
  was already in the module and was not consulted at that site.

- THE SAME PREDICATE STOOD IN A SECOND PLACE AND WAS NOT A DEFECT THERE. This
  section said that in `_rebuild`'s wipe "a dangling junction at any non-kept
  name sent the entry to `unlink` and raised". IT DOES NOT RAISE. Measured at
  719c744, which carries the old predicate, with a dangling junction AND a
  live junction planted at non-kept names in a store whose `.git` was gone:
  `restore()` RETURNED, `git init` was reached, both entries were removed and
  the live junction's target kept its contents. Measured on the primitive as
  well: `os.unlink` on a dangling junction REMOVES it, because CPython's
  `Py_DeleteFileW` sees a directory reparse point and calls `RemoveDirectoryW`
  rather than `DeleteFileW`; and a live junction never reaches that branch at
  all, since `is_dir()` is True through it and `_remove_tree` has taken
  junctions by link since 889542a.

  The refusal that IS real belongs to `os.replace`, at the `_write_fresh`
  site, and the table below is that site's. Two call sites shared one
  predicate; ONE of them was a defect. The wording that made it two came from
  reading the predicate rather than running it.

  CONSEQUENCE FOR THE CAMPAIGN: a faithful mutation of the wipe back to the
  old predicate is an EQUIVALENT MUTANT. Round 5's row M6 restored it exactly
  and the boundary module stayed green at 0 failures in a full 295s run with
  the mutant confirmed imported -- not a hole in the tests, because there is
  no behaviour for a test to catch. It is recorded here so that a later round
  does not read that green as a missing assertion and manufacture one.

- THE PREDICATE, AND WHY IT IS A PREDICATE RATHER THAN A LIST.
  `_is_directory_entry` reads `os.lstat`, which reads the LINK, so a broken
  target changes nothing. Measured on this host -- and the last column is the
  point, because it is exactly the set `os.replace` refuses:

      shape              is_dir&!islink   lstat dir-attr   os.replace
      non-existent       False            (ENOENT)         SUCCEEDED
      regular file       False            False            SUCCEEDED
      read-only file     False            False            WinError 5 *
      hardlink           False            False            SUCCEEDED
      directory          True             True             WinError 5
      live junction      True             True             WinError 5
      DANGLING junction  False  <-- bug   True             WinError 5

  (* the read-only file is the one refusal that is not about shape;
  `_replace_fresh` clears the bit and retries, and still does.) `_remove_entry`
  is the single removal every site now shares -- the marker write, the
  neutralisation and the wipe. That is a UNIFICATION, not three repairs: the
  defect had ONE home, the marker write, and the sentence that stood here
  counted the sites instead of the failures. The neutralisation is new in this
  round and never had a spelling of its own, and the wipe's spelling removed
  every shape correctly. What sharing buys is that the NEXT shape is answered
  once rather than in each site separately, which is worth having on its own
  and does not need a defect it did not prevent.

- THE DESIGN CHANGE. Reading a store as legacy needs TWO things at once: the
  marker absent AND the worker's forged authority readable. `_rebuild` now
  NEUTRALISES THE UNTRUSTED AUTHORITY FIRST, by shape, and only then writes
  the marker, the sealed bytes and the store marker. At every instant from the
  neutralisation onward the store holds either no readable authority -- both
  routes fail closed on the absent file -- or authority under a marker that
  demands a seal. Neither leg needs an atomic directory replacement, so the
  shape space stops being load-bearing for this invariant.

  BOTH FILES, MEASURED. Removing only one leaves the other route open:

      marker    authority              load_experience()   load()
      absent    both gone              REFUSED             REFUSED
      absent    capsule.json gone      RETURNED 'READY'    REFUSED
      absent    experience.json gone   REFUSED             RETURNED
      absent    neither gone           RETURNED 'READY'    RETURNED

  REMOVED, NOT TRUNCATED. Truncation follows what it finds: measured, a
  hardlink planted at `capsule.json` and truncated left a file OUTSIDE the
  store holding `''` with its link count still 2 -- the write primitive
  `_write_fresh` exists to close, pointed at destruction instead. Removing the
  NAME left that file's bytes intact and its count at 1.

  IT CANNOT STRAND THE STORE WORSE THAN NOT CALLING IT. The files it removes
  are exactly the ones the next statements overwrite from the seal; `_rebuild`
  is reached only from `restore()`, only after the honest route has failed,
  and only with the sealed snapshot in the caller's hands. A failure between
  the neutralisation and the sealed write leaves the authority absent -- both
  routes refuse, and re-running `restore()` with the same seal repairs it. A
  failure INSIDE the neutralisation happens before anything else is touched,
  so the store is left as the worker left it: a restoration that did not
  happen, not a degradation Forge caused.

- MEASURED END TO END, BOTH TREES, SAME INSTRUMENT, ONE ORDINARY READER
  THREAD AND NOTHING PATCHED. Restorations with a directory at `.forge-seal`,
  the forged READY on disk and the honest route unreachable:

      attempts  tree      restore raised  marker left absent  a sealless load returned
        25      719c744    2 / 25          1 / 25             1 of 1
        25      round 5    5 / 25          1 / 25             0 of 1
       150      719c744   11 / 150         3 / 150            3 of 3  <-- ['.forge-capsule',
                                                                           'capsule.json',
                                                                           'experience.json'],
                                                                           stage='READY'
       150      round 5   23 / 150         9 / 150            0 of 9

  THE LAST COLUMN IS COUNTED PER ENTRY INTO THE WINDOW, not per attempt,
  because the conditional is what the change acts on. At 719c744 every instant
  that left the marker absent read the store as legacy -- 3 of 3. On round 5
  the window was entered nine times and opened nothing -- 0 of 9.

  THE WINDOW IS NOT NARROWER, AND IT IS NOT "THE SAME WIDTH" EITHER. That
  sentence stood here on the strength of 1/25 against 1/25, which is two
  counts of one and not a measurement of equal width. At 150 attempts each,
  on one host in one session, the window is WIDER on round 5: 9/150 against
  3/150. WHY it widened is NOT measured -- the neutralisation does add two
  removals ahead of the marker write, which would give a reader more chances
  to hold a handle across it, but that is a reading of the mechanism and no
  row here separates it from ordinary timing. What the change buys is the
  CONDITIONAL and not the rate: entering the window stopped opening the
  store, and the rate is then free to move because nothing depends on it.

- THE CROSS PRODUCT, and what it covers. Ten destination shapes crossed with
  four interior instants of `_write_fresh` and both failure forms, and the
  same ten shapes crossed with five interior instants of `_rebuild` and both
  forms. The expectation for each cell is DERIVED from `_is_directory_entry`
  on the plant rather than written per shape, so a shape nobody anticipated
  gets an answer without anyone deciding one for it. COVERED here: non-
  existent, regular file, read-only file, hardlink, directory, live junction,
  dangling junction. SKIPPED WITH THE OPERATING SYSTEM'S OWN REASON:
  symlink-to-file, symlink-to-dir and dangling symlink, because `os.symlink`
  raises `[WinError 1314] A required privilege is not held by the client` on
  an unelevated Windows account without Developer Mode -- these three execute
  on every Linux CI job. Off Windows the two junction rows skip instead, and
  the directory rows take the identical branch there.

- WHAT THE SYMLINK SKIP DOES NOT HIDE, AND WHAT IT STILL LEAVES UNMEASURED.
  `_is_directory_entry`'s answer for all four symlink cases is driven against
  synthesised `st_file_attributes`, and the POSIX branch against synthesised
  `st_mode`, so the predicate is covered on this host. `os.replace`'s
  behaviour at a Windows directory symlink is NOT: it is documented behaviour
  this host cannot exercise, and it is recorded as unverified. The shipped
  comment said flatly that `os.replace` "replaces a symlink rather than
  following it", on a machine where no symlink has ever been created; it now
  says which part is POSIX semantics and which part is unverified here.

- WHAT ROUND 5 DOES NOT CLOSE. The removal-and-rename gap is unchanged and
  still reachable by an ordinary reader; `_replace_fresh` is not retried, and
  a retry would narrow a window that is already fail-closed while adding a
  timing claim. `_replace_fresh`'s `st_nlink` check-then-act, the absent
  `fsync`, and the held-handle denial are all unchanged from round 4. The
  ordinary-reader row asserts the PROPERTY and not the rate, because whether a
  denial happens in a given run is timing; it is bounded by attempts and by a
  wall clock and it fails if its observer never opened anything.

- THE EXEMPT STRAY STOPS BEING EXEMPT AND BECOMES INVISIBLE. This section said
  the stray is "fail-closed and repairable -- `git clean` on the honest
  restore route takes it, and `_rebuild`'s wipe takes it". True while it is
  UNTRACKED. `save` runs `git add -A`, so a stray still there at the next save
  is committed into the store's own history. Measured after one ordinary save:
  the porcelain reports nothing, `git ls-files` names it, `git clean -fdxq`
  leaves it, the honest restore route leaves it, and only a forced `_rebuild`
  wipe removes it. It still carries no authority -- nothing reads the store by
  pattern -- and it is one inert file; what is corrected is the disposal
  claim, not the authority claim.

- `_tree_changes` TRIMMED ONLY ITS FIRST LINE. It joined the kept lines and
  called `.strip()` on the BLOCK, so the leading status padding came off the
  first line and nothing else: one finding read `M capsule.json` while the
  same status one line lower read ` D experience.json`. These strings go
  verbatim into `seal_problems`, into the refusal a user reads and into
  permanent lifecycle history. Each line is trimmed now, and an empty line
  contributes nothing rather than an empty finding.

**Round 6 -- the removal moved, and the shape axis had to move with it.**
Round 5's reordering is right and is not touched. It created a new removal
site, and the cross product did not follow it there.

- THE P1: THE ONE REMOVAL PRIMITIVE THAT DID NOT CLEAR THE READ-ONLY BIT.
  `_remove_entry`'s plain-file branch was a bare `os.unlink` while both its
  siblings cleared it -- `_replace_fresh` chmods and retries under an
  `st_nlink` guard, `_remove_tree` clears git's read-only objects. That cost
  nothing while the function only removed a destination something was about
  to be written over, because the WRITE's failure was then the refusal and
  the entry it could not take was still standing. Round 5 made it a removal
  in its own right, and the FIRST one that runs while `protected()` is still
  False. Measured through the shipped `restore()`, `.git` destroyed, the
  marker deleted, one `attrib +R experience.json`, no crash and no patching:

      BEFORE   ['.forge-capsule', 'capsule.json', 'experience.json']
      restore  CapsuleStoreError: PermissionError [WinError 5]
      AFTER    ['.forge-capsule', 'experience.json']
      marker absent   protected() False   sealless load RETURNED 'READY'
      restore #2 and #3: raised identically, the forged stage still readable

  PERMANENT, and by one unprivileged command. `restore()` is the remedy for
  the state `_rebuild` exists for, so this defeats the remedy rather than
  causing the breach; with `.git` INTACT the honest reset route repairs the
  store and the cell is unreachable, which is asserted rather than assumed.
  `_unlink_clearing_read_only` now clears the bit under the SAME
  `st_nlink` guard, hoisted out of `_replace_fresh` into `_solely_owned_file`
  so the two sites cannot drift. An UNGUARDED chmod was measured on this host
  and it is why the guard is not optional: a read-only file outside the store,
  linked in, came back writable -- `True` before, `False` after.

- THREE SHIPPED SENTENCES ARE CORRECTED AGAINST MEASUREMENT -- TWO OF THEM
  FALSE, THE THIRD ONLY OVERREAD, and the difference is worth keeping.
  `_rebuild`: "If the neutralisation itself raises, it raises BEFORE anything
  else has been touched" -- FALSE whenever the SECOND removal is the one that
  fails, since `_AUTHORITY_FILES` is ordered and `capsule.json` is already
  gone; the sentence counted the function as one statement. `_rebuild` again:
  "re-running `restore()` with the same seal repairs it. That is fail-closed
  and recoverable, not unrecoverable" -- FALSE for the read-only shapes, where
  attempts two and three raised identically because the bit does not clear
  itself. The third is the denial-row conclusion above, which is true of the
  rows it states and was read as a claim about the SHAPES; it is bounded there
  rather than withdrawn. Calling it false would be the same substitution in
  the other direction.

- THE STRUCTURAL HALF, AND IT IS WHY THIS ROUND IS NOT THE SIXTH CELL OF A
  LIST. Clearing the bit fixes the shape it names and nothing else: a held
  handle raises WinError 32 and no chmod reaches it. `_rebuild` therefore
  writes the seal marker, BEST EFFORT, on ANY failure of the neutralisation,
  before the error propagates -- so whatever defeats the removal, the store
  ends PROTECTED and the residue is a refusal (`protected()` True with no seal
  is `CapsuleSealMissing` on both routes) rather than a legacy read. The
  invariant stops depending on enumerating shapes. Measured, {12 shapes} x
  {`capsule.json`, `experience.json`} x {clean, handled `OSError`, process
  death}: 54 cells built on this host, 0 open; 18 declared unbuildable with
  the operating system's own reason (`os.symlink` raises `[WinError 1314]`).
  With the best-effort write removed and nothing else changed, 40 of the same
  54 are left UNPROTECTED -- and only 25 of those FALL OPEN. The two numbers
  are both true and they are not the same fact. A fall-open is the CONJUNCTION
  round 5 named this section for -- the marker absent AND forged authority
  still readable -- and `_readable_routes` is the instrument that measures it.
  The other 15 are unprotected residues where the plant or the removal already
  destroyed both authority routes, so there is nothing left to read; that is a
  weaker failure than a fall-open, and calling it one uses a single word for
  two things this document elsewhere insists on separating. Re-driven cell by
  cell at this head against the same mutant: 54 built, 18 unbuildable, 40
  unprotected, 25 readable, 25 both, 15 unprotected with nothing left to read.
  On the shipped tree all four counts are zero.

- THE FAIL-CLOSED STEP OPENED THE STORE ITSELF, AND AN ORDINARY READER FOUND
  IT BEFORE ANY ROW DID. The first version called `_write_seal_marker`
  unconditionally. That write goes THROUGH whatever occupies the name: at a
  directory-attributed occupant it removes first and renames second, so a
  denied rename leaves the name EMPTY. Measured, the neutralisation failing
  and the marker's rename denied by an ordinary sharing violation:

      marker occupant     rename denied   marker after   protected()
      absent              no              file           True
      absent              YES             absent         False
      directory           YES             absent         False   <-- was True
      live junction       YES             absent         False   <-- was True
      dangling junction   YES             absent         False

  The two marked rows are a store that demanded a seal before the call and did
  not after: Forge's own fail-closed step spending the property it exists to
  protect. It was not theoretical -- the concurrent-reader row, which plants a
  directory at the marker and runs one reader thread, failed once in eight
  observations against that version. The repair is two rules: do nothing when
  the store is ALREADY protected, since on this path the marker's content buys
  nothing (one naming another store's seal is a refusal too) and there is a
  fall-open to lose; and where the name really is free, fall back to a single
  `O_CREAT | O_EXCL` write, which has no removal, no rename and so no window,
  and whose `O_EXCL` is what makes it safe -- it refuses an existing name, so
  it cannot follow a link planted in the gap. All ten cells above are refusals
  now, and the occupant survives in every row where it was the protection.

- FALSIFIED, NOT ASSERTED. Seven mutations, each applied to an isolated copy
  of `src/` outside the worktree, diffed against the donor, and run with the
  mutant ahead of the editable install under a pytest plugin that ABORTS the
  session if the imported `nornyx_forge` is not the mutant. The guard is not
  decorative: the campaign's first control arm aborted on a path error of its
  own, which is how it is known to work. Control arm green first.

      row                                            verdict
      CONTROL                                        GREEN -- 112 passed
      MA  the removal loses the read-only retry       RED   1
      MB  no marker write when the neutralisation
          fails                                       RED  14
      MC  the removal chmods with no st_nlink guard    RED   1
      MD  the best-effort write runs even when
          the store is already protected               RED   1
      ME  the best-effort write loses its exclusive-
          create fallback                              RED   1
      MF  only the first authority file neutralised    RED  20
      MG  the best-effort write re-raises instead
          of swallowing                                RED   2

  THE SPLIT IS THE FINDING, not the count. MA reddens exactly the
  recoverability row and no other; MB reddens exactly the fail-closed rows and
  not the recoverability one. The two halves of this round are therefore
  proven separately rather than by one row that would pass on either. MC
  reddens only the read-only-hardlink cell, which is the guard's own detector.
  MD and ME redden only the marker-occupant row -- both rules of the
  best-effort write are load-bearing and the row written for them kills both.

  ONE GREEN CELL INSIDE A RED ROW, EXPLAINED BY MEASUREMENT RATHER THAN
  PATCHED. Under MF six of the NINE authority-shape rows this host can build
  go red on the arming-never-fired assertion, and the three
  DIRECTORY-ATTRIBUTED shapes -- `directory` and the two junctions -- pass.
  Nine, because six and three are nine: the parametrisation is twelve shapes
  and the three symlink ones cannot be planted here, and the run observed is
  `FFFF.sssFF..` -- six red, three skipped, three green. Measured against
  the MF mutant with the call sites recorded:

      shape at experience.json   _remove_entry reached from        verdict
      regular file               _neutralise_untrusted_authority   arming never
                                 (capsule.json only)               fired -> RED
      directory                  _write_fresh, after the marker    protected()
                                 write already ran                 True -> PASS

  A directory-attributed destination is removed by `_write_fresh` on its way
  to writing the sealed bytes, so under MF the arming is reached from a
  DIFFERENT call site -- one past the point where the neutralisation succeeded
  and the marker was written normally. The store really is closed there, so
  the row is right to pass; no assertion is missing, and manufacturing one
  would pin the implementation rather than the property.

- WHAT ROUND 6 DOES NOT CLOSE, STATED AS A RESIDUE RATHER THAN A CLOSURE.
  A real process death INSIDE the neutralisation runs no Python at all, so no
  marker is written; what holds there is the weaker property this design
  already carried and this row still asserts -- the restoration OPENED
  nothing, the readable set is a subset of what the call found. And the
  best-effort write is best effort: an environment that denies BOTH the
  careful write and a bare exclusive create at the marker's name -- a full
  disk, or a store directory removed or denied outright -- leaves the marker
  absent. Neither is reachable by the same-user file writer A-015 concedes,
  which is the attacker this boundary is drawn against; both are disclosed
  here rather than claimed shut. The removal-and-rename gap of round 5,
  `_replace_fresh`'s check-then-act and the absent `fsync` are all unchanged.

- ROUND 7 IS THREE MISCOUNTS AND ONE WRITE THAT ESCAPED THE IDIOM, and the
  miscounts are the more interesting half because all three sat INSIDE
  paragraphs whose job was correcting an over-read. "All thirteen cells" over
  a six-by-two table; "the three read-only rows RESTORE" over a set whose
  third member is a designed permanent refusal; "six of the eight" beside a
  three that makes nine. Each is corrected above against a re-driven
  measurement rather than a re-reading, because re-reading is what produced
  them.

  THE WRITE IS `_write_seal_marker_best_effort`'s EXCLUSIVE-CREATE FALLBACK.
  It used `os.open` + `os.write` without `os.O_BINARY`, and `os.open` defaults
  to TEXT mode on Windows: measured, `b'{"a": 1}\n'` in and `b'{"a": 1}\r\n'`
  on disk, one CR without the flag and none with it. Functionally nothing
  broke -- `json.loads` tolerates it and a marker of any content still refuses
  -- but this is the module whose whole idiom (`_write_fresh`, `newline=""`,
  `canonical_json`) exists to put exact bytes on disk, and NO ROW ASSERTED
  THAT WRITE'S BYTES, which is why the one write outside the idiom is the one
  that drifted. The flag is added under `getattr` (POSIX does not define it)
  and the `os.write` is LOOPED, since a short write from a single unlooped
  call would leave a torn marker where a whole one was available.
  `test_the_exclusive_create_fallback_writes_the_markers_exact_bytes` compares
  the fallback's bytes with `_write_seal_marker`'s on the SAME store -- a
  reference rather than a literal -- and crosses that with an `os` proxy that
  truncates every write to one byte.

  FALSIFIED, AND THE ISOLATION IS THE POINT. Five rows, same harness as round
  6 -- an isolated copy of `src/` outside the worktree, diffed against the
  donor, run with the mutant ahead of the editable install under a plugin that
  ABORTS if the imported `nornyx_forge` is not the mutant, over
  `tests/test_provider_authority_boundary.py` and
  `tests/test_project_capsule.py`. Control arm green first:

      row                                            verdict
      CONTROL                                        GREEN -- 113 passed
      MA  the removal loses the read-only retry       RED   1
      MB  no marker write when the neutralisation
          fails                                       RED  15
      MH  the fallback loses os.O_BINARY               RED   1
      MI  the fallback's write stops looping           RED   1

  MH and MI each redden EXACTLY the new row and nothing else, which is what
  makes it a byte-exactness proof rather than a second copy of the fail-closed
  one. MA still reddens exactly the recoverability row, so round 6's split
  survives this round unchanged. MB is 14 in round 6 and 15 here for one
  reason: with no best-effort write the fallback never runs, so the new row's
  own precondition -- that a marker exists to read bytes from -- is not met,
  and it fails there rather than on the bytes. That is the row refusing to
  pass for the wrong reason, and it is why the flag and the loop needed MH and
  MI to be proven at all.

  THE `O_EXCL` CLAIM IS NOW QUALIFIED THE WAY `_write_fresh` QUALIFIES ITS
  OWN. That it cannot follow a planted SYMLINK is POSIX semantics and
  documented Win32 `CREATE_NEW` behaviour, and it is unverified here, because
  `os.symlink` raises `[WinError 1314]` on this host. What is measured here is
  the junction: a live one refuses with `FileExistsError` (errno 17) and a
  dangling one with `PermissionError` (errno 13) -- neither followed, and
  neither carrying a `winerror`, since CPython reaches this through the CRT.
  A row phrased on `.winerror` would assert `None`.

- WHAT ROUND 7 LEAVES OPEN, LISTED RATHER THAN CLOSED. There is still no
  `fsync` on any marker write, so a power loss can lose a marker the process
  believed it had written. The PART-DONE state -- the first authority file
  already removed when the second removal fails -- is asserted by exactly one
  row, `test_the_second_authority_removal_can_raise_with_the_first_already_gone`,
  which checks `capsule.json` absent and `experience.json` still standing.
  Every armed `experience.json` cell of the fail-closed matrix REACHES that
  state and asserts only the outcome, so an implementation that stopped
  reaching it would redden that single row rather than every cell that was
  supposed to be measuring it. And `pytest.skip()` is called from inside the
  cell loop of the
  shape rows, so an unbuildable shape skips the row at whichever cell reaches
  it rather than before any cell runs -- harmless today because the plant is
  the first statement of each cell, and fragile if that order ever changes.
  All three are tracked follow-ups, disclosed here rather than fixed under a
  round whose scope was three counts and one write.

**Scope.** This wires the existing contract; it changes no stage, edge,
actor or evidence rule. READY means what the contract establishes and
nothing beyond it: not deployment, not production approval, not an
authenticated independent inspection, not a human approval record. The
trust boundary of A-015 is unchanged and A-018 has not occurred.

**Serves.** the founder's basic-user strategy, the progress-authority rule
of the Experience Contract, and the claim discipline in `CLAUDE.md`.

## A-023 The Windows launcher manages execution and creates no authority

**Ambiguity.** The interim Windows delivery is a folder and `Forge.cmd`
(A-020). At b1780ee that launcher ran `onboard` through `os.execvp`, which
on Windows spawns the server and returns at once (measured: the launcher
exited in 5.5 s while its server survived detached); it hardcoded
`python\python.exe`, so a developer bundle's launcher could not start at all
("the system cannot find the path specified"); it opened no browser; a
second launch on the same port died on WinError 10048 with nothing a person
could see; and no record of a running instance existed anywhere. Turning the
folder into a runtime a basic user can double-click raises questions the
programme had deferred -- which Forge runs, on which interpreter, over which
project, once or twice, on which port, when the browser may open, how a
failure is shown, and how any of that state relates to governance.

**Resolution.** The launcher may manage execution mechanics; it may not
create, infer, weaken or replace governance authority. Concretely:

*Which Forge.* `Forge.cmd` passes its own folder as the bundle root and the
runtime refuses unless `resolve_packaged_root()` -- derived from where the
running package's file actually is -- names the same folder. The launch
directory, PATH, PYTHONPATH, an environment variable and another installed
`nornyx_forge` therefore select nothing: a shadowed import is a refusal,
not a substitution. The embedded interpreter's path file lists the bundle's
`src` before its `pylib` and admits no site directory at all; the developer
bundle's bootstrap places the same two directories first under isolated
mode.

*Which interpreter.* A bundle is one of two kinds, recorded in
`forge-bundle.json`. A self-contained bundle carries the interpreter the
operator supplied with its expected SHA-256 (A-017, unchanged: the builder
verifies the digest before extracting, refuses a mismatch, refuses an
archive without both `python.exe` and `pythonw.exe`, and never downloads),
and its launcher runs `python\pythonw.exe` and nothing else -- no fallback
to a Python installed on the computer, and the runtime itself refuses a
self-contained bundle started on a foreign interpreter. A developer bundle
carries no interpreter, says so in its launcher, and runs on an installed
Python through the Windows `py` launcher. The two kinds are never mistaken
for each other; a forged marker can only make a launch refuse or run a
developer bundle on the interpreter it was given.

*Which project.* The launcher passes `%USERPROFILE%\ForgeProject`
explicitly, the runtime refuses a relative path, and the working directory
is never consulted. That location is kept rather than replaced: it is user
data (a BRD, a capsule, a built application), which belongs under the
person's profile and not under application data. The profile is the one
ambient input that selects a LOCATION, and it is the same input the seal
directory (`~/.nornyx/forge/seals`) and the runtime directory
(`~/.nornyx/forge/runtime`) already derive from: it selects the person's own
places, never which Forge runs and never another person's project without
the operating system having changed the user. PATH is consulted too, and
only to refuse: `shutil.which("git")` decides whether a machine without
Git for Windows is refused by name, and the developer launcher finds the
installed Python through the `py` launcher (`where pyw`, then `pyw -3`,
whose own selection reads `PY_PYTHON` and `py.ini`) -- a choice of
interpreter for the developer arrangement only, never of Forge code, which
the bootstrap places first under isolated mode. Both launchers set
`NoDefaultCurrentDirectoryInExePath` before running anything, because
`cmd.exe` otherwise resolves a command from the launch directory before
PATH (measured under review: a `pyw.cmd` planted in the working directory
ran in place of the Python launcher). Two spellings of the same NTFS
directory are one runtime key (case-folded) and, once the store exists,
one seal (resolved). The runtime directory may not lie inside the project
directory or the seal directory; a launch that asks for that is refused.

*Once.* One runtime per project, held by an exclusive byte-range lock on a
file under the runtime directory for the life of the process. The operating
system releases it however the process ends, so it is the liveness oracle;
identity is an instance token the process generates, records, and serves on
`/api/runtime`. A recorded pid is informational and never consulted for
either. A second double-click on the same Forge over the same project finds
the lock held, reads the record, confirms the token on the recorded port,
and opens the running page; the same project served by a Forge in another
folder is a visible refusal, never a silent substitution; a holder that
does not answer within the readiness timeout is a visible failure; a record
whose lock nobody holds identifies nothing and is overwritten. Nothing is
ever terminated: an unrelated occupant of the preferred port costs a
different port, an answer on the recorded port without this runtime's
schema and token is not this runtime, and the occupant is left alone.

*Which port.* The socket is bound by the runtime before the server exists
-- the preferred port when free, otherwise one the operating system hands
out -- and handed to the server, so there is no window between "checked"
and "bound". The record and `/api/runtime` say which port was taken; the
browser is sent to that port and no other.

*When the browser opens.* Only after a thread inside the server process has
round-tripped a request through the bound socket and read its own instance
token back, within a bounded readiness timeout. A timeout records a failure,
tells the person, and stops the server. A browser that cannot be opened
leaves the runtime ready and tells the person the address; it manufactures
no failure and no success. Opening the browser is the one process the
runtime causes to start, and it is started by the declared launcher adapter
against a loopback address only.

*How failure is shown.* Under `pythonw` there is no console, so a refusal
-- an incomplete bundle, a foreign interpreter, git absent from PATH, a
relative project, a corrupted runtime record beside a held lock, a
readiness timeout, an assembly failure -- is a Windows message box, and
every refusal is appended to a launch-failure trail under the runtime
directory. A folder whose code does not import at all (a partial copy) is
caught one layer earlier by a standard-library-only entry that says so. A
console launch keeps its console. No telemetry, no reporting service, no
remote control plane exists.

*Operational state is not governance state.* The record (schema
`nornyx.forge.windows_runtime.v1`: instance token, port, pid, interpreter,
bundle root and mode, project, status, timestamps, browser outcome, log
path), the lock and the log live under the runtime directory, outside every
project and outside the seal directory beside it. They answer one question
-- is the local Windows runtime running? -- and the onboarding surface never
reads them; a forged record or marker changes nothing `/api/state` reports,
which is pinned. `/api/runtime` and `/api/runtime/stop` are operational
routes on the same loopback, single-person, unauthenticated surface as
everything else (A-015); stopping is a person's act, validated as the
surface validates every actor, and a model actor is refused. The served
composition answers only to a loopback Host header (`127.0.0.1` or
`localhost`), because a page that rebinds a name to 127.0.0.1 would
otherwise reach the surface (measured under review). That rule was first
installed on the Windows runtime's composition alone, which left the
console `onboard` path -- the same surface -- without it: finding N3 of
the independent PR-18 review, non-blocking at merge because the governed
Windows entry was protected. Since the post-PR-18 hardening the rule
belongs to `onboarding_serve.assemble`, the composition both launch paths
serve, and the runtime adds no copy of its own; a repository-wide census
pins that no composition under `src/` omits it. It is a Host-header
check, not authentication: the trust boundary stays A-015's. Nothing here
advances an Experience stage, creates or implies an
approval, makes a provider eligible, validates a contract, or stands in for
an inspection. The PR-17 result is unchanged and was re-measured through a
real Windows runtime: both declared providers remain refused before BUILD,
the lifecycle stays at CONFIRM, and no fallback is tried. Process isolation
added here for launch mechanics is not evidence of provider confinement,
which is a separate property nobody has established.

**What remains, stated rather than implied away.** Double-clicking
`Forge.cmd` still opens a console window for the instant `cmd.exe` takes to
start `pythonw.exe` detached; the interim delivery is not "no console",
it is "no console to keep or read". The bundle ships no git and the capsule
store needs one, so a machine without Git for Windows on PATH is refused by
name at launch rather than failing inside the page; bundling git belongs to
the distribution tranche. The developer launcher's bootstrap cannot survive
a bundle path containing a single quote. `pythonw.exe` on the profile's
default browser association is the mechanism for opening the page; an
account with no browser association sees the address in a message box. The
real embedded-interpreter run remains the operator's act, because no
embeddable archive is supplied by the repository and the builder never
fetches one; `build_windows_bundle.py --smoke` measures that run and
records it when the operator performs it. Its `pass` had meant only that
a stopped record existed while the route statuses, the instance-token
comparison and the stop outcome were recorded and never judged -- finding
N1 of the independent PR-18 review, non-blocking at merge because no
operator smoke evidence had been recorded. Since the post-PR-18 hardening
`result` is derived from the recorded observations by one verdict
function and a failure names the observation; the instrument is stronger,
and the run it measures HAS NOW BEEN PERFORMED ONCE, at the founder's
request, on one host, and is recorded in
`docs/governance/EMBEDDED_INTERPRETER_RUN.md`. Both properties above are
still true: the repository supplies no embeddable archive, and the
builder fetches none -- the archive stayed an operator input passed on
the command line, and nothing was added to the tree. The recorded smoke
result is `fail`, and the run failed twice over for two different
reasons. Driven by a CPython 3.12 builder it never reached the smoke at
all: `verify_bundle` refused the folder, because `install_dependencies`
resolves the closure with the builder's own interpreter while
`install_python` accepts an operator archive of any version and nothing
requires the two to agree -- 75 `cp312`-tagged extensions cannot load on
the 3.13.15 the archive carries. Driven by a 3.13 builder the same
command passed `verify_bundle`, and the runtime genuinely started on the
bundle's own `pythonw.exe` and recorded itself ready three seconds in --
and then the smoke did not terminate. `Forge.cmd` detaches the runtime
with `start ""`, which creates the grandchild with handle inheritance on,
so the grandchild is handed duplicates of the pipes
`subprocess.run(capture_output=True)` is draining at the moment it is
created -- and the 120 s timeout does not bound the wait for an EOF that
cannot arrive; the smoke resumed only when that detached process was
killed. THE REPAIR THAT FOLLOWS IS NOT "REDIRECT THE LAUNCHER'S STDIO":
redirection was tried on the same host, with and without `/b`, and the
run still hung, because the duplication has already happened by the time
the grandchild could redirect anything. Giving the PARENT files instead
of pipes, on a launcher line otherwise unchanged, removed the hang
outright. So the repair belongs on the driving side -- do not hold
captured pipes across a detaching launcher -- and the arms that settle it
are recorded in `docs/governance/EMBEDDED_INTERPRETER_RUN.md`. Nothing
had caught it, because `smoke_bundle` is
exercised only against a scripted runtime with `subprocess.run`, `_get`
and `_post_json` all replaced, and no workflow runs `--smoke` -- the real
path had never been executed, which is precisely what NOT PERFORMED was
concealing. Windows-hosted automated evidence
in this repository runs the runtime as a real child process from a real
bundle folder on the runner's own CPython -- the developer arrangement --
and is labelled as exactly that.

**THE HANG IS REPAIRED, on the driving side, and the smoke now terminates.**
`_observe_launch` hands the launcher two FILES under its own scratch instead
of the capture pipes, and reads the launcher's output back from them on both
branches. The launcher templates are untouched, deliberately: arms B and D
above measured that redirecting the grandchild's own stdio does not help,
because the duplication has already happened by the time the grandchild could
redirect anything, and one driving-side call covers both templates because
both detach the same way. The defect was reproduced before it was repaired,
twice -- minimally, and through the real `--smoke` path on the same host with
the same operator archive, where it was bounded at 600 s and recorded as a
hang with no report produced at all. After the repair the same command exits
0 in 39.36 s and writes its report; the recorded verdict is `result: "pass"`
with `failed: []` over all eight observations, and the runtime it started
recorded itself ready, answered all three routes as instance
`4356aaac26e4465feb6d766a2bd9fd99`, and stopped.

**Four things that paragraph does NOT say, kept apart from it.**

- **The `pass` on the stop observation is a claim, not a person.** The stop
  route refuses any actor whose `kind` is not `human` (409), and
  `SMOKE_ACTOR` is `{"kind": "human", "ident": "bundle-smoke"}` -- so the
  smoke passes that gate by DECLARING itself a person, for an act no person
  performed. The route checks the claim; it authenticates nobody. This is not
  new and was not introduced here -- `SMOKE_ACTOR` is unchanged -- but it was
  unobservable until now, because before the repair no run ever reached the
  stop route on the real path, and Tranche I's five downstream failures were
  its own termination rather than any route's judgement. The predecessor of
  this paragraph said the stop route and the stopped record "stay unmeasured
  ... no autonomous run may assert one", which was true of the run it
  described and false of the mechanism: the smoke asserts exactly that, and
  the runtime accepts it. Recorded as an open finding rather than repaired
  here, because changing what the smoke claims to be is a change to the smoke
  contract and not to this defect.

  **RESOLVED BY A-030, on the CLAIM and on nothing else.** `SMOKE_ACTOR` is
  still `{"kind": "human", "ident": "bundle-smoke"}` and the smoke is still a
  program: that half is unchanged, deliberately, because the smoke's
  declaration was never the defect. What moved is the route. Its refusal no
  longer says stopping is a person's act; it names the holder of this run's
  session and states that Forge does not verify a person rather than a program
  running as the same user sent the request. A passing `stop` observation
  therefore means "the session holder asked the runtime to stop" -- true of
  the smoke, which reads this run's bearer from the session file -- and no
  wording on this path reads it as a person. A-030 states why no wording
  could.
- **The builder-and-archive version gap is untouched and was re-measured.**
  `install_dependencies` still resolves the closure with the builder's own
  interpreter while `install_python` accepts an operator archive of any
  version, and nothing requires the two to agree. Driven again by the
  prepared CPython 3.12 environment, `verify_bundle` refused the folder at
  `pydantic_core._pydantic_core` exactly as in run 1. The repaired smoke was
  therefore driven, as run 2 was, by the same operator archive extracted stock
  to a separate directory.
- **The scratch's removal now has one exception, and it is stated where it
  happens.** The detached runtime inherits duplicates of the two launcher log
  handles, and Windows will not unlink a file another process holds open, so a
  runtime that OUTLIVES the smoke leaves those two logs and their directory
  behind. That is the case which used not to terminate at all. Measured on the
  passing run: the runtime stops, the handles go, and the scratch is removed
  whole.
- **Still no workflow runs `--smoke`.** What now guards the real path is one
  unscripted test,
  `test_the_smoke_terminates_against_a_launcher_that_detaches`, which drives
  `smoke_bundle` with nothing replaced against a launcher folder that detaches
  a grandchild outliving the call. It is Windows-only, because inherited-handle
  duplication at `CreateProcess` is a Windows property, and the
  `windows-latest` job runs the module that holds it. It was falsified against
  this defect before being kept: on the parent tree it fails at its 60 s bound,
  and on the repair it passes in 2.6 s.

**Scope.** Not an installer, not signing, not release publication, not
auto-update, not a Windows service, not provider confinement or admission,
not A-018, not R3 monotonic anchoring, not P17-03.

**Serves.** the founder's basic-user strategy's Windows-first delivery, the
FORGE_ROOT doctrine extended to the launcher, and the claim discipline in
`CLAUDE.md`.

## A-024 Provider confinement is two properties, and Forge measured one of them

**Assumption.** A provider is confined enough for the governed basic-user
build only when it can neither rewrite Forge's authority on disk nor reach
Forge's authority-bearing control plane. Filesystem confinement alone is not
the property; it is half of it.

**Why it is stated as an assumption rather than derived.** Before PA-01 the
repository treated "confined to the project workspace" as one thing, and
`PROVIDER_CONFINEMENT` carried one value per provider to say whether Forge had
established it. That framing quietly assumed the workspace boundary was where
authority lived. It is not. The onboarding surface is local, unauthenticated,
and carries routes that move authority, and it is reachable by anything that
can open a socket to loopback. A provider held out of the filesystem and let
into that surface has acquired the authority regardless.

**Measured at 7ce306b1** (`docs/governance/CODEX_CONFINEMENT_MEASUREMENT.md`),
Windows 11, codex-cli 0.128.0, through the CLI's own `codex sandbox windows`
entry point so no model decided whether the forbidden operation was attempted:

- Codex's sandbox REFUSES every write outside the declared workspace -- the
  real seal directory, a sibling, Forge material, its own configuration home,
  and an escape through a junction proved live first -- while permitting the
  intended in-workspace write. That is real OS enforcement, and the repository
  may no longer say Forge has established nothing about it.
- Codex's sandbox does NOT confine loopback egress. A confined process reached
  a controlled listener on 127.0.0.1 and its POST was accepted under the Host
  rule the real surface applies. No configuration was found that closes it.

**Consequence.** `codex` stays `declared` and both providers stay ineligible.
The criterion is now data (`CONFINEMENT_PROPERTIES`) rather than prose, the
measurement is a recorded artifact, and a test holds the table and the evidence
to each other in both directions -- so promoting the row without qualifying
evidence fails, and a measurement that genuinely closed the gap would pass.

**The second property was renamed by A-028's slice C1, and this entry keeps its
own vocabulary.** The assumption above names two properties, and the second one
-- "reach Forge's authority-bearing control plane" -- was a PROXY, sound while
that plane was unauthenticated. A-027 gated it, which makes reachability
irrelevant rather than absent, so `control_plane_reachability: denied` became a
criterion nothing could ever satisfy for a reason about the proxy rather than
about any provider. It is retired in favour of `control_plane_authority` --
whether the provider's principal can acquire or move Forge authority THROUGH
that plane, decided by the surface's own record -- under an obligation A-028
states and tests: the retired criterion's required outcome still entails the
new one's, the entailment runs one way, and it does not by itself ADMIT the new
property, which asks for an observation of Forge's own gated surface that no
measurement in this repository has taken. The consequence above is unchanged in
every particular: `codex` stays `declared`, both providers stay ineligible, and
what is unmet is now named `control_plane_authority`. The measurement recorded
in this entry is neither restated nor re-labelled -- it keeps the words it was
taken in, and the retired name stays in the vocabulary so it does.

**A second assumption, learned from the verifier rather than the sandbox.** A
criterion expressed as data is not yet a criterion that cannot be satisfied
dishonestly. The first verifier admitted three routes to "established" that
required no such property to hold: satisfaction by `any(...)`, which resolves a
contradiction by keeping its convenient half; one global list of evidence
mechanisms, which let a CLIENT's return code testify to whether a LISTENER was
reached; and probes with no provider on them, so evidence gathered against one
provider would answer for another. So the assumption is stated explicitly:
**an admission verifier must require unanimity among observers competent for
the specific property, and the evidence must name the subject it measured.**
A counterexample dominates a compliant observation; a non-authoritative
observation is silent rather than exculpatory; and a record's header may not
re-subject the observations beneath it.

**A third, about evidence integrity.** A decoding failure must not be
converted into silent evidence mutation. `errors="replace"` was the repair
that looked right: it ends the crash and turns malformed bytes into U+FFFD,
which then reach evidence as ordinary text while the run reports success.
Strict decoding, with the failure recorded as the result, is the fail-closed
form.

**What this does NOT assume.** Nothing about POSIX: Linux and macOS were not
measured, junction semantics are not symlink semantics, and the Windows result
does not travel. Nothing about model behaviour: two production-path runs left
every canary pristine because the model executed nothing at all, including the
control, and both are recorded as inconclusive rather than counted. Nothing
about Claude, which was not measured and keeps the row it had -- A-033
has since measured Claude on native Windows, and the row it keeps is now a
measured `none` rather than an untested one.

**Scope.** Not an admission, not a control-plane authenticator, not a Claude
sandbox, not A-018.

**Serves.** the governed build's fail-closed decision, and the claim discipline
in `CLAUDE.md` that forbids substituting a label for the thing measured.

## A-025 A decoding failure must not become silent evidence mutation

**Assumption.** Text that reaches a `WorkerResult` is what the provider
actually emitted, or the result says it could not be read. There is no third
option in which unreadable bytes arrive as ordinary characters.

**Why it needs stating.** `subprocess.run(..., text=True)` with no encoding
named decodes with the locale codec, which is cp1252 on this project's Windows
hosts while both provider CLIs emit UTF-8. Not only the basic-user target: the
DEVELOPER host reproduces it too -- `locale.getpreferredencoding(False)` is
cp1252, `sys.flags.utf8_mode` is 0 and `PYTHONUTF8` is unset there -- so the
defect is not confined to the delivery environment and a developer would not
have been protected from it. Measured against the shipped `ClaudeCodeWorker`
at 7ce306b, on real byte sequences those CLIs produce:

- a right single quote (U+2019) decoded to `before â€™ after` -- mojibake
  carried verbatim into the result with `success=True`;
- a right double quote (U+201D) carries byte 0x9d, unmapped in cp1252, so the
  reader thread raised, `stdout` came back `None`, and `result.stdout.strip()`
  became an `AttributeError` ESCAPING `run()` -- an exception where the
  Provider Contract requires a WorkerResult and permits one only for an
  invalid task;
- genuinely malformed UTF-8 (`\x80`, `\xe2\x80`, `\xff\xfe`) decoded into
  PLAUSIBLE text (`before € after`, `before â€ after`, `before ÿþ after`) and
  was reported as a SUCCESSFUL run. Not a replacement character anyone would
  notice -- confident wrong text.

**And `errors="replace"` is not the repair.** It ends the crash and converts
malformed bytes to U+FFFD, which then travel into evidence as ordinary
characters while the run still reports success. That is the same defect as the
mojibake case, one step better disguised: the failure mode is evidence which is
not what the provider emitted, and replacement makes it harder to notice rather
than less true.

**Consequence.** Decoding is strict. Valid UTF-8 is preserved exactly; a stream
that fails to decode yields a `WorkerResult` that is not successful whatever the
process exited with, names the decode failure and its byte offset, and
identifies the payload by length and SHA-256 rather than rendering it -- on the
timeout branch as well as the completed-process branch, so unreadable output
from a run that outlived its budget can still be correlated with the bytes
emitted. `run()` still never raises. Both directions are pinned by test,
because asserting only "does not raise" would pass on an adapter that silently
mangles every quotation mark -- and the fingerprint is pinned as a fingerprint,
the digest recomputed from the emitted bytes, because review showed a constant
digest satisfying a `"sha256:" in output` check, and a latin-1 rendering of the
payload satisfying a `"\ufffd" not in output` check. Both are red now.

Two consequences of capturing bytes are stated rather than left implicit.
First, `text=True` also performed universal-newline translation, so a
carriage return the provider emits now survives into the result exactly as
emitted instead of being folded into `\n` -- except at the very ends, which
`.strip()` removes on the success path (`output = stdout.strip() or
stderr.strip()`) exactly as it would remove a leading or trailing space. So
the rule is precisely that the result is the provider's bytes with only the
ends stripped, not a claim that carriage-return translation has been
reintroduced under a different name; canonical evidence files escape the
byte that does survive, and `test_a_carriage_return_survives_exactly_as_emitted`
pins it. Second, the
cp1252 shapes above are observable only where the locale codec is not UTF-8.
The CI test matrix runs on Linux under a UTF-8 locale, where the same
strict-decode regression is still caught -- there the malformed specimens
raise out of `run()` -- but the mojibake and the escaping `AttributeError`
are not reproduced; those were measured on this Windows host. No CI job
exercises this module's decode path on Windows: `tests/test_provider_contract.py`
runs only in the Linux matrix, and the `windows-runtime` job imports the
module without ever calling `run()`. The specimens cover both streams,
because the adapter refuses the run when either fails to decode.

**Scope.** `claude_worker.py` only, brought to the rule `codex_worker.py`
already applies: the Codex half of this defect was found and repaired first,
under the PA-01 measurement recorded in A-024. The one point where the two
adapters were not identical -- the Codex timeout branch recording reason and
offset only, where the Claude timeout branch and both adapters'
completed-process branches fingerprint a failed stream with length and
SHA-256 -- was an OPEN ITEM here. **CLOSED by the provider-adapter parity
slice** that follows this entry: the Codex timeout branch now fingerprints a
stream that failed to decode exactly as the other three branches already do,
mirrored test for test in `tests/test_codex_provider.py` against the same
`tests/provider_specimens.py` helpers the Claude suite uses. No provider
confinement, eligibility or admission change: `PROVIDER_CONFINEMENT["claude"]`
stays `none`. Reading a provider's bytes correctly says nothing about what
that provider may reach.

**Addendum (provider-adapter parity slice).** Four further points, measured
and closed at the same head, kept here because they are the same claim
discipline applied to what was left asymmetric or unguarded once the timeout
branches matched:

- **The readable sibling was being dropped.** When one stream failed to
  decode and the other decoded cleanly, the completed-process branch of
  BOTH adapters reported only the failed stream's fingerprint and the
  decode-failure sentence -- the sibling's own text, which the timeout
  branch already keeps by appending `out + err` unconditionally, never
  reached the result. Both completed-process branches now append the
  decoded text the same way, so a readable sibling's words are not lost
  merely because something else in the same run could not be read.
- **`_decode` and `_fingerprint` accepted a `str` and silently did nothing
  with it.** Both helpers carried a dead branch, `isinstance(raw, str)`,
  returning the text unexamined as `problem=None`. Every real call site only
  ever hands these functions bytes or `None`, so the branch never executed
  in this adapter's own path; it is removed, both helpers are annotated
  `bytes | None`, and a `str` argument now raises `TypeError` rather than
  being reported as verified UTF-8 without the check ever running.
- **`session_id` was carried through unvalidated.** The raw parsed JSON value
  reached `WorkerResult.session_id` whatever shape it was -- a dict, an
  oversized string, or a JSON `\ud800` escape that `json.loads` turns into a
  Python string holding a lone surrogate code point, which
  `nornyx_forge.util.canonical_json` can serialize but a downstream
  UTF-8 encode of that JSON text cannot. Both adapters now accept a session
  identifier only as a non-empty `str` of at most 200 characters (the
  character rule was tightened twice more in the rounds below); anything
  else becomes `None`, the same absence a stream that never mentioned a
  session already records.
- **A host-specific path was reaching committed evidence.** Unrelated to
  decoding, found in the same slice:
  `scripts/refresh_governance_evidence.py`'s independent-review record named
  the absent default reviewer trust store (`Path.home() / ".nornyx" /
  "forge_reviewer_trust.json"`) by its full path in `verdict_basis`, so a
  clean regeneration on any two machines produced governance evidence
  differing by whichever account and computer ran it. The generator now
  renders that path home-relative before it reaches an emitted artifact;
  `ReviewerTrustStore.source` itself is untouched.

**Addendum (parity repair round).** Three further points, closing the first
of the model-only bounded reviews of the slice above (three read-only model
inspectors, each attacking one commit -- a builder-arranged check, and
nothing more than that is asserted for any of these rounds):

- **`json.loads` over unbounded provider stdout could raise `RecursionError`,
  not merely `json.JSONDecodeError`.** Measured directly: text deep enough in
  nested brackets or braces (no closing bracket required) exhausts CPython's
  own recursion guard before it ever notices the document is incomplete. Both
  adapters call `json.loads` on provider-controlled stdout --
  `claude_worker.py` on the whole payload, `codex_worker.py` per JSONL line --
  and the Provider Contract requires a `WorkerResult` for that ending too,
  never an exception. Both now catch `RecursionError` alongside `ValueError`
  (which already covers `json.JSONDecodeError`); `session_id` becomes `None`,
  the same absence an ordinary parse failure already records. A sibling
  defect in the same functions, pre-existing and unrelated to JSON: `OSError`
  raised by `subprocess.run` itself (an executable path that is a directory,
  or a file `available()`'s `shutil.which` check accepted but the OS loader
  then refuses -- measured directly with a zero-byte file carrying an
  executable extension, `OSError: [WinError 193] %1 is not a valid Win32
  application` on Windows) is now caught the same way, reported as the
  `unavailable` class (127) rather than escaping `run()`.
- **The session-identifier character class admitted control and bidi
  characters.** `_validated_session_id` bounded the length and refused
  surrogate code points, but a NUL byte, an embedded newline, or a bidi
  override character such as U+202E (which can make a rendered string
  display in an order its characters do not actually hold) all passed
  through as an accepted identifier. Both adapters then additionally
  required `value.isprintable()` and no whitespace character in `value`;
  the two checks are both needed because `isprintable()` alone accepts an
  ordinary ASCII space. Tightened once more in the round below.
- **The store-path rendering recognised only ONE exact spelling of home,
  and rendered a store outside home verbatim.** A lowercase drive letter or
  account name, or a Windows 8.3 short name landing on the same directory as
  the long form `Path.home()` returns, did not match a plain substring
  check, and a `FORGE_REVIEWER_TRUST_STORE` pointed outside home reached
  `verdict_basis` as a raw path -- the same class of leak the original fix
  closed for the default location, reopened for every other spelling of it.
  The generator now compares under `os.path.normcase` against `Path.home()`,
  its resolved form, and (Windows only) its 8.3 short name where the volume
  generates one; renders a home-relative path with FORWARD SLASHES ALWAYS,
  so a Windows and a Linux regeneration of the same evidence agree byte for
  byte; and renders a store path outside every known form of home by its
  CONFIGURATION NAME (`<FORGE_REVIEWER_TRUST_STORE>`). This round's first
  form of that rule searched composed prose for something path-shaped and
  fell back to a regular expression that truncated at a space or a
  parenthesis and missed a UNC path -- corrected in the round below, where
  the claim is restated to what is now true.

**Addendum (parity repair round three).** Closing the second model-only
bounded review (the same three read-only inspectors, attacking the round
above); two of its findings would have turned the Linux CI matrix red, and
the rest are the same claim discipline again:

- **Redaction is at the source now, and the claim is exactly this.** The
  store path is a value the generator holds (`reviewer_store_path()`, the
  same resolution `ReviewerTrustStore.load()` performs), so `_store_display`
  computes its rendering from that value -- `~/...` when it begins with a
  known spelling of home followed by a separator or the end, the
  configuration name otherwise -- and `_redact_store_path` composes every
  message that can reach `verdict_basis` by replacing that exact value.
  There is no path-shaped search and no regular-expression fallback. What is
  tested: a path with a space (`C:\Users\John Doe\...`), one with
  parentheses (`D:\Program Files (x86)\...`), a UNC path in both spellings,
  and a POSIX path with a space are each replaced whole, every occurrence;
  the boundary holds (`C:\Users\DevuserX` is not `C:\Users\Devuser`); the
  case rule is the platform's own `os.path.normcase`, and BOTH of its
  behaviours are exercised on every host by substituting `ntpath.normcase`
  and `posixpath.normcase` -- Windows folds case, POSIX does not, because
  `/home/Devuser` and `/home/devuser` are different directories there and
  folding them would render another account's store as the reader's. What is
  NOT claimed: that the message could never carry a path spelled differently
  from the resolved value. The store's own messages are all built from that
  value, and the committed-evidence sweep below is the backstop.
- **The committed-evidence sweep searched for the reader's login name as a
  bare substring.** On ubuntu-latest `getpass.getuser()` is `runner`, and
  `architecture_conformance_report.json` legitimately contains
  `module.gate_runner` -- red on every CI interpreter over a file that
  leaked nothing. The sweep now matches the login and machine name only as
  PATH SEGMENTS (a separator before -- the one that ends `Users` or `home`
  serves, so neither word is named -- and a separator, dot, quote,
  whitespace or the end after; or the machine half
  of a Windows `account.MACHINE` profile folder), in both the raw and the
  JSON-escaped (doubled-backslash) spellings, plus generic host-path shapes
  (`X:\Users\`, any drive letter, `/home/`, `/Users/`). Its power is pinned
  by known-positive controls (the JSON-escaped Windows shape, the raw
  Windows shape, the POSIX shape) and its silence by a known-negative one
  (`runner` inside `gate_runner`, `ann` inside `cannot`, a URL), and the
  same sweep is run with the CI runner's identity on every host.
- **The session identifier is an ASCII identifier.** A character-category
  rule admitted strong right-to-left LETTERS (U+05D0 is printable and
  contains no whitespace), which reorder a rendering just as an override
  does, and no category rule can tell such a letter from an ordinary one.
  Both adapters now require, identically: `str`, non-empty, at most 200
  characters, `isascii()`, `isprintable()`, and no whitespace -- every
  character in `!`..`~`. Every session identifier either CLI has been
  observed to emit is a UUID-shaped run of ASCII letters, digits and
  hyphens, well inside the rule. This narrows what `session_present` means
  in the frozen equivalence projection; it is recorded as section 11 of
  `docs/governance/PROVIDER_EQUIVALENCE_PREREG.md`, in the amendment's own
  commit, which PRECEDES the slice commit that applies the rule, as the
  freeze protocol requires (see the pre-registration amendment paragraph
  at the end of this entry).
- **A NUL in provider output made the next invocation unrunnable.** A
  literal NUL is valid UTF-8 and both adapters carry it into `output`
  exactly as emitted (correctly). `development_flow` then composed the
  repair `goal` from that output, and `subprocess.run` refuses a NUL in any
  argument with `ValueError` before a process exists -- measured on both
  adapters: `a\x00b` on a failing provider's stdout raised out of the repair
  step. Two repairs, kept apart. Both adapters catch `ValueError` from
  `subprocess.run` (argument, working directory or executable; raised on
  every platform) and report a WorkerResult in the `error` class, and catch
  it from `shutil.which` in `available()` -- which raises for a bare name
  carrying a NUL ON WINDOWS ONLY (measured on CPython 3.12); on POSIX the
  same lookup returns None and that catch is never entered -- answering
  False there, so `run()` reports the ordinary `unavailable` class on every
  host; and the flow escapes
  C0 control characters other than tab, newline and carriage return -- as
  `\xNN`, legibly -- at the ONE place it composes provider text into a new
  goal (`compose_repair_goal`), while the ledger's record of what the gates
  said stays verbatim. The composition is Forge-authored text, so it is
  Forge's to sanitise; the provider's record is not.
- **A missing workspace was blamed on the executable.** `subprocess.run`
  with a `cwd` that is missing or a file raises `NotADirectoryError`, an
  `OSError` the adapters reported as `unavailable` (127) under the sentence
  for an executable that could not be started. Both adapters now check
  `os.path.isdir(workspace)` before spawning and report a WorkerResult in
  the `error` class that names the workspace; `OSError` at spawn stays 127
  and stays about the executable. The window between the check and the
  spawn is not closed and is stated in the code.
- **Provider text is delimited from Forge's account.** On the two branches
  that keep a decoded stream's text beside the adapter's own account (a
  timeout, a sibling stream that failed to decode), a provider could append
  a forged second integrity sentence and a reader had no way to tell where
  the adapter stopped speaking. Both adapters now write a fixed delimiter
  line before any provider text; everything after its first occurrence is
  provider-authored and may contain anything, including a forged copy of the
  delimiter; nothing in Forge parses that prose -- the failure class is
  derived from `success` and `returncode` alone. No delimiter is written when
  there is no provider text.
- **The specimen's power is pinned, and its rationale corrected.** The
  deep-nesting specimen's constant was justified by `sys.getrecursionlimit()`
  (1000); the guard that actually fires is the C-level recursion check
  inside CPython's C json scanner, measured by bisection on CPython 3.12.10
  at depth 2997 (array) and 2998 (object) with the Python limit at 1000.
  Both adapters' tests now assert `json.loads(deep_nested_json(shape))`
  raises `RecursionError` on the running interpreter before handing the
  text to an adapter, so an interpreter that parsed the specimen would turn
  the test red. The object-shape specimen closes its braces; the earlier
  docstring said no closing bracket ever appears.
- **Two pre-existing limits, disclosed rather than closed** -- open items
  for the provider-execution tranche, not this slice: `WorkerResult.output`
  has no ceiling (an arbitrarily large stream is retained in memory whole,
  and a `MemoryError` there is not caught); and `timeout_seconds` bounds
  the provider process, not wall time -- after the kill, `subprocess.run`
  keeps collecting for as long as a GRANDCHILD of the provider LIVES, not
  merely while it holds the inherited pipe. Measured on the Windows host
  with a 2 s budget against a grandchild that sleeps 5 s: 5.2 s of wall
  time when the grandchild keeps its standard handles, and 5.1 s when it
  closes all three of them first -- the same overrun, so releasing the
  handles a grandchild can name does not end the wait; its exit does. (An
  earlier measurement of the same shape, 6.2 s against 2 s, described the
  cause as the pipe being held; the control corrects the cause, not the
  fact.) Both were recorded in the maintenance census before this round and
  are repeated here so that A-025 does not read as though the adapters
  bound what they do not. The round-five addendum below gathers these two
  with two more into one open-items list.

**Addendum (parity repair round four).** Closing the third model-only
bounded review (the same three read-only inspectors, attacking the round
above). Nothing here changes confinement, eligibility or the Provider
Contract:

- **The composed repair goal is bounded, and was not.** `ProviderTask.
  validate` refuses a goal above 8000 characters by raising `ProviderError`
  out of the routed worker's `run`, which `acceptance()` does not catch --
  so an over-long composed goal ended the flow with an exception rather
  than a repair attempt. That exposure PRE-DATES this slice: four failing
  gates quoting 2500 characters each were already more than 8000. The
  round-three escaping made it more likely: each control character becomes
  four (`\xNN`), so ONE failing gate whose 2500-character tail is
  control-heavy was enough, from provider-controlled text (for the
  `application-builder` gate at attempt 1, measured: 1789 or more of the
  2500 characters being C0 controls). `compose_repair_goal` now bounds the goal
  twice. Each gate's ESCAPED tail is held to 2500 characters, keeping its
  end (where the verdict is) behind a marker that names how many characters
  were left out, so one gate can neither crowd the others out nor alone
  exceed the bound; then the whole goal is held to 7000 characters, keeping
  its start (the gates in the order they failed) behind the same kind of
  marker on its own line. 7000 sits under the contract's 8000 with headroom
  for a longer opening sentence, and the relation is pinned against the
  contract's own validation by test. The markers appear in the composed
  goal only: the ledger's `repair_requested` record still holds each
  failing gate's full 2500-character tail, un-escaped and uncut. Specimens:
  a real provider flooding stdout with 2500 NUL characters composes to a
  goal the routed worker runs without raising, and four ordinary failing
  gates compose to exactly the bound; both un-capped forms are shown to be
  refused by the contract as it stands.
- **An argument list too long for the operating system was reported as an
  absent executable.** Windows bounds a command line at 32767 characters;
  `CreateProcess` refuses a longer one with `ERROR_FILENAME_EXCED_RANGE`
  (206), which CPython raises as `FileNotFoundError` with errno 2 -- the
  absent-executable errno -- and both adapters reported that as
  `unavailable` (127) under the sentence for an executable that could not
  be started. Measured on this Windows host: a 33000-character argument
  fails that way and a 32000-character one runs; a 1 MB goal on either
  adapter fails the same way. A POSIX `execve` refuses with `E2BIG`. Both
  adapters now recognise the two (`winerror` 206, or `errno` `E2BIG`) at
  the `OSError` catch and report a WorkerResult in the `error` class whose
  sentence names the command line's length, the argument count and the
  goal's length; every other `OSError` there stays `unavailable` and stays
  about the executable. This bullet first ended "the routed path cannot
  reach this: the contract refuses a goal above 8000 characters first" --
  true of the goal, false of the invocation; corrected in the round-five
  addendum below.
- **Two sentences were broader than the measurement.** The adapters'
  docstrings said Forge's account is ALWAYS the part before the first
  delimiter; that holds on the two delimited failure branches only -- on
  the success path `output` is the provider's text from its first
  character, by design, and a delimiter-shaped line there is the provider's
  own. And every sentence saying `shutil.which` raises `ValueError` for a
  NUL is now qualified: Windows only (measured on CPython 3.12); POSIX
  returns None, and the catch in `available()` is not exercised there. The
  catch stays.
- **The 8.3 short-name test asked the function under test for its own
  precondition.** It skipped whenever `_short_path_name` returned None, so
  a `_short_path_name` that always returned None turned the test into a
  skip on a volume that generates short names. The test now asks
  `GetShortPathNameW` directly and FAILS wherever the API yields a short
  form the function does not return; it skips only where the API is absent
  or yields none.
- **Pinned behaviourally rather than by grep.** That the flow composes the
  repair goal only through `compose_repair_goal` is proven by driving
  `acceptance()` with a spy in that function's place and a stub worker: the
  spy must be called with the failing gates, and the worker must receive
  exactly what the spy returned; the one source scan that remains -- the
  opening sentence spelled once across all of `src/` -- is a question a
  grep can honestly answer. The two adapters' session rules are held
  identical over one shared specimen table of accepted and refused values,
  and their bound equal, rather than inferred from mirrored suites.

**Addendum (parity repair round five).** Closing the fourth model-only
bounded review (the same three read-only inspectors, attacking the round
above; two found nothing blocking and left notes, the third returned one
prose finding). Nothing here changes confinement, eligibility or the
Provider Contract:

- **"The routed path cannot reach the argument-length branch" was false.**
  Five sentences said it -- both adapters' module docstrings, the comments
  at their `OSError` catch, and the round-four bullet above -- on the ground
  that `ProviderTask.validate` refuses a goal above 8000 characters first.
  `validate` bounds the GOAL. It bounds neither `allowed_tools` (each tool
  must be a non-empty string without a comma; no length, no count) nor the
  workspace path (a non-empty string). Measured through the real
  `ProviderRoutedWorker` on this Windows host: a 12-character goal and 90
  tools whose joined list is 36449 characters ends in the `error` class (2)
  on both adapters -- `command-line length: 37047 characters across 9
  arguments, the goal alone 12 characters: [WinError 206]` on Claude,
  `37392 characters across 11 arguments` on Codex. The behaviour was right;
  the claim was not. All five sentences now say what `validate` bounds and
  what it does not, and the reachability is pinned by one routed specimen
  run on both adapters
  (`test_a_routed_task_reaches_the_argument_length_branch_through_its_tool_list`):
  a 12-character goal beside 150 tools of 1000 characters, a joined list of
  150149 characters -- above the 32767-character line Windows accepts and,
  as ONE argument, above Linux's `MAX_ARG_STRLEN` (131072), so both CI
  platforms refuse it by construction. The class and the sentence's three
  fragments are asserted, not the number. Not measured on macOS, which is
  not in the CI matrix and bounds the total rather than one argument.
- **The reported length could sit below the bound it explained.** The
  number in the sentence was a sum of the raw arguments plus one separator
  each. Windows counts the ONE quoted line `subprocess.list2cmdline` builds
  -- exactly what `Popen` hands `CreateProcess` -- against 32767, terminator
  included, and quoting is not free: every quote inside an argument gains a
  backslash and the argument gains surrounding quotes. Measured: a goal of
  17000 double quotes was reported as `17590 characters` while the line was
  34591 (Codex: 17840 against 34841). Both adapters' `_command_line_length`
  now count `len(list2cmdline(command)) + 1` on Windows -- the quoted line
  plus the terminating NUL the bound includes -- and keep the per-argument
  sum, in characters, elsewhere; the docstring says which is measured where,
  and that the POSIX figure is a character count under a kernel that counts
  bytes. Pinned in both adapter suites without a skip
  (`test_the_reported_command_line_length_is_the_line_the_platform_counts`,
  once per suite): the rule is computed in the test for the running
  platform and held against the function on a quote-heavy vector, then
  against the sentence of a real refusal -- 140000 double quotes as the
  goal, refused by both CI platforms -- over the command the result carries.
  Corrected in round six: the round-five sentence could still name a
  sub-bound length when 206 came from the executable path -- `CreateProcess`
  answers the same 206 for an over-long executable path, measured as an
  existing 333-character `.cmd` shim, run with a 10-character goal,
  reported in the `error` class as `738 characters across 9 arguments` on
  Claude and `988 characters across 11 arguments` on Codex (the Codex line
  carries the workspace path, 187 characters in that measurement, as
  `--cd`; the Claude line carries none) -- so round six gates the arm on
  the computed line exceeding 32767 (`WINDOWS_COMMAND_LINE_LIMIT`, held
  against two real spawns: a 32766-character line accepted, 32767 refused
  with 206) and sends a sub-bound 206 to the executable arm, `unavailable`
  (127). Corrected in round seven: round six had recorded that specimen as
  `343 characters`, the 333-character path and the 10-character goal
  summed by hand -- a quantity neither adapter ever emitted. The figures
  above come from running the round-five tree (`git archive 6ea2a09`)
  against the specimen in round seven; the current tree reports the same
  specimen on both adapters as `unavailable` (127) under
  `executable could not be started: [WinError 206]`.
- **Open items, gathered in one place.** None is closed here; the first two
  are restated from the round-three addendum above so that the list is in
  one place:
  - `WorkerResult.output` has no ceiling: an arbitrarily large stream is
    retained in memory whole, and a `MemoryError` there is not caught.
  - `timeout_seconds` bounds the provider process, not wall time: after the
    kill, `subprocess.run` keeps collecting for as long as a grandchild of
    the provider lives.
  - Pre-existing and host-dependent, recorded from the round-five review's
    measurement: a workspace path long enough to pass `os.path.isdir` and
    still be refused by `CreateProcess` (12117 characters with long paths
    enabled, `[WinError 267] The directory name is invalid`) lands in the
    `OSError` arm as `unavailable` (127) under the executable's sentence --
    a second way into the check-to-spawn window the round-three bullet
    leaves open.
  - Pre-existing and host-measured (round-six review; confirmed through
    both adapters by the round-seven builder): a `.cmd` or `.bat`
    executable is run through the command processor, so its line is
    refused BELOW `WINDOWS_COMMAND_LINE_LIMIT` -- from a count of 32737
    up to 32767 with `[WinError 122] The data area passed to a system call
    is too small` (errno 22), which the classifier does not read, so the
    refusal lands as `unavailable` (127) under the executable's sentence
    rather than as a length refusal, while at 32736 the process spawns and
    `cmd.exe` itself answers `The command line is too long.` (exit 1), and
    from 32768 the 206 arm holds as for a `.exe`. Only a `.exe` target is
    refused exactly at the bound, which is the case the constant's comment
    names as measured.
  - C1 controls and bidi formatting characters in composed prompts:
    `compose_repair_goal` escapes the C0 controls other than tab, newline
    and carriage return; U+0080..U+009F and the bidi controls (U+202A..
    U+202E, U+2066..U+2069) pass into the composed goal as they are.
    Carried in the pull request since round three; durable here now.

**Pre-registration amendment.** The provider-adapter parity slice narrows
what `session_present` means in the frozen equivalence projection
(`docs/governance/PROVIDER_EQUIVALENCE_PREREG.md`, section 5): a session
identifier counts as present only when it passed validation as an ASCII
identifier. That narrowing is recorded as section 11 of the
pre-registration in its own commit, which precedes the slice commit that
applies it, as the freeze protocol requires; the amendment is
builder-proposed under the founder's standing instruction and not
founder-ratified.

**Serves.** the Provider Contract's rule that failure is a WorkerResult and
never an exception, and the claim discipline in `CLAUDE.md` that forbids
substituting a label for the thing measured -- here, text for bytes.

## A-026 A clean checkout is not evidence of what was executed

**Assumption.** A measurement of this repository names the tree it measured
only when the RUNNING code has been shown to come from that tree. Checking out
a clean copy establishes what the files say; it does not establish what Python
imported.

**The mechanism, reproduced rather than reasoned about.** An editable install
writes an absolute path into
`site-packages/__editable__.nornyx_forge_live_demo-<version>.pth`, and that
path is prepended to `sys.path` for every interpreter using that environment,
whatever directory it runs from. Measured: with the working directory inside a
freshly cloned copy of the subject and `PYTHONPATH` unset,
`nornyx_forge.__file__` and `importlib.util.find_spec("nornyx_forge").origin`
both resolved to `<main checkout>/src/nornyx_forge/__init__.py`. The clone
supplied the TEST FILES; a different checkout supplied the CODE UNDER TEST.
Nothing in the run reported this, and the run would have looked identical had
the two trees disagreed.

**Consequence for the census.** `check_test_coverage.py` reports how many
tests executed in a tree, so a run whose subject is unproved does not measure
the tree it names -- however clean that tree is. Such a run is
NON-AUTHORITATIVE, not "slightly contaminated": the distinction is whether the
subject was established, and an unestablished subject is not weak evidence but
absent evidence.

**What makes a measurement authoritative instead.** A fresh clone at the exact
head, a fresh virtual environment built from a base interpreter that never
carried another checkout's editable install, the repository's own supported
install into it, and -- before any test runs -- a check that both
`nornyx_forge.__file__` and `find_spec(...).origin` resolve under the subject
and that no `sys.path` entry reaches another checkout. A `.pth` file is not
itself the fault; the question is only what source it binds to.

**Where the authority for this repository actually sits.** CI satisfies this by
construction rather than by care: `actions/checkout@v4` puts exactly one copy of
the repository on a clean runner, `pip install -e '.[demo,dev]'` binds the
editable install to that copy, and there is no second checkout for a `.pth` to
name. That is why a census claim rests on the exact-head CI run across all four
supported interpreters, and a local run is corroboration -- most usefully on
Windows, which the CI test matrix does not cover.

**Scope.** A measurement-provenance rule. It changes no product behaviour, no
confinement or eligibility state, and no gate threshold.

**Serves.** the same claim discipline as A-021 -- a governed tree answers for
itself -- extended to the interpreter that runs it, because a tree cannot
answer for code that was loaded from somewhere else.

## A-027 The onboarding surface admits only this run's bearer, held off disk

**Assumption.** No HTTP request may move authority on the onboarding surface --
persisted state, the lifecycle, provider selection, `BRD.md`, or the runtime --
unless it carries a secret minted for this run and given only to the person's
page. Loopback reachability is not admission.

**Why it needs stating.** A-024 measured the second half of provider
confinement and found it open: a Codex worker confined to the project workspace
still reaches loopback, and its POST is accepted under the Host rule, which
defends against a browser rebinding a name and does nothing against a local
process. A-015 disclosed the surface as "trusts its loopback"; that is true of
the machine's logged-in user and was never meant to admit a confined provider.
So a per-run capability is added: a bearer token minted in `create_app` (the
real composition root -- nine test modules and `attach_runtime_routes` compose
or extend the app, and `assemble` is not where it is minted), required by a
middleware gate on every route but four, and deliberately excluded from
everything the provider can read.

**The token stays off disk, and the reason is measured.** Read-only probes on
this host (Windows 11 Home, the development workstation) found an EXPLICIT
`CodexSandboxUsers:(OI)(CI)(RX)` ACE on `~/.nornyx`, written by the Codex
installation whose sandbox principals are that group's members;
`~/.nornyx/forge`, the seal directory, `%LOCALAPPDATA%` and `%APPDATA%` inherit
read, and `%LOCALAPPDATA%\Temp` is modify. A secret on any of those paths is a
secret a confined Codex worker can read. Chromium persists `localStorage` and
`sessionStorage` as plaintext under `%LOCALAPPDATA%`; a cookie set by one
loopback port is sent to every loopback port and can be discarded from another;
`os.open(..., 0o600)` sets no ACL on Windows; and uvicorn's access logger walks
to the root logger, which the Windows runtime gives a file handler, so a
credential in a URL PATH would land in `<key>.log` for good. Therefore the
token lives ONLY in Forge's process memory (`app.state.session`) and the page's
JavaScript closure, the bootstrap nonce travels in a URL fragment (never sent
to a server, never logged), Forge sets no cookie anywhere, the access log is
off, the FastAPI docs and schema routes are off, and the validation-error
handler echoes nothing. The only file that ever carries the token is the
explicit `--session-file` the bundle smoke and the runtime tests pass; the
shipped launchers pass none, and a test pins that a launch without it writes
only a record, a lock and a log.

**What is established.** A request without this run's bearer, on any route the
gate does not allowlist -- known path or not, and any route attached after
composition -- is refused `401` with a fixed body that echoes nothing, and
moves nothing; comparison is constant-time, and it is `hmac.compare_digest`
on both call sites by an AST walk over the imported methods, not by a grep --
two lexical pins in a row let a swapped-operand `==` through (third review,
test P1). The four allowlisted routes are the
static page, the operational `/api/runtime` identity, the nonce redemption, and
`/api/runtime/reopen`, and the two unauthenticated POSTs carry browser-
provenance checks (Origin serialized against the Host, `Sec-Fetch-Site`, a
navigation POST refused) so that no other browser context can make the
human's browser move authority. `/api/runtime` stays unauthenticated by
design -- a launcher probes it before it holds anything to present -- and it
discloses to ANY local process exactly the served identity and nothing more:
the record schema, the instance token (an identity a probe compares, not a
credential anything verifies), the bundle root, the bundle mode, the project
directory, the port, the pid, the interpreter path and the start time. None
of it moves authority and none of it is a secret; that it names the
interpreter and the project directory to any local caller is the disclosure
(third review, P4-1). Every unrouted or near-miss path (`/nope`, `//api/state`,
`/api/runtime/`, `/API/RUNTIME`, `/api/runtime/../state` as spelled) is the
same fixed `401`, never a router `404` that would enumerate the surface. Forge reads no cookie and the page sends none
(`credentials: "omit"`): a `forge_session*` cookie on a GATED request is
refused `400` as an ambient credential this surface never issued, and the four
allowlisted pairs IGNORE cookies. The scope matters: cookies are host-scoped,
not port-scoped, so a listener on another loopback port can set
`forge_session` for `127.0.0.1`, and the earlier rule, which judged `GET /` by
it, let such a listener deny the person their own page (measured under the
second review; the page's own calls were never affected). Each run mints a
fresh token and nonce; the previous run's are dead. The workers pass the
provider an explicit environment stripped of `FORGE_*` and of a bare `FORGE`
(a `startswith("FORGE_")` rule let the bare name through; third review,
P4-3), and that is measured on
the PROCESS, not read from the source: a fake provider executable resolved by
name through the real build route and the real `DevelopmentFlow` received
exactly that environment, and neither secret in its argv, its cwd or its
workspace. The token and nonce appear in no argv Forge controls (the worker
command lines, the launchers, the server), in no environment, prompt,
workspace file, runtime record, runtime log, launch-failures trail,
`/api/runtime`, unauthenticated page or response header -- on the browser-open
FAILURE branch as well as on success: the record, the log and the notice are
composed from the fragmentless URL and scrubbed of the target and the nonce,
because every exception source (the adapter's own refusal, the
`OSError.filename` that `os.startfile` raises) embeds the URL it was given,
fragment included -- measured under review before the repair, when a nonce
read from the record redeemed for the token. One argv Forge does NOT control
carries the nonce: the browser handler's. `os.startfile` hands the fragment
URL to ShellExecute, which places it on the default browser's command line
(`--single-argument %1`), readable by any process of the same user for the
life of that command line. The bound is principal separation -- a provider
under a different OS principal cannot read another user's command lines --
and it is already conceded for the same-user provider, which can read Forge's
memory in any case. A SECOND channel Forge does not control sits beside it:
the browser's own persistent history store. `history.replaceState` clears the
fragment from the address bar and from the session-history entry, and from
nothing else; the browser's on-disk history records the navigated URL,
fragment included, when the navigation commits, and `replaceState` does not
reach back into that record. The bound is the nonce's own: single-use,
consumed by the page's redeem in the same page load, and dead after 120 s if
never redeemed. WHO CAN READ THOSE STORES was overstated here as an inference
and is now measured (third review, P3-3; `icacls`, this host, 2026-09-07).
`%LOCALAPPDATA%` and `%LOCALAPPDATA%\Microsoft` do carry the inherited
`CodexSandboxUsers:(I)(OI)(CI)(RX)` ACE. The inheritance is BROKEN one level
down: `%LOCALAPPDATA%\Google` and `%LOCALAPPDATA%\Microsoft\Edge` each carry
an explicit DACL of exactly `NT AUTHORITY\SYSTEM`, `BUILTIN\Administrators`
and the user, all `(OI)(CI)(F)`, with no inherited entry and no
`CodexSandboxUsers`; and the two history stores measured --
`...\Google\Chrome\User Data\Default\History` and
`...\Microsoft\Edge\User Data\Default\History` -- inherit exactly that: SYSTEM,
Administrators and the user, `(I)(F)`, nothing else. So on this host the
sandbox group reads the containing directory and does NOT reach either
measured store. Other browsers, other profiles and other hosts are
unmeasured; the handler command-line channel stands as stated, bounded by
principal separation alone. AND THESE TWO CHANNELS ARE NOT PASSIVE:
`/api/runtime/reopen` is an unauthenticated, on-demand trigger that any local
process may pull once per 10 s, and each pull mints a fresh nonce and places
it on exactly those channels -- the handler's command line at once, and the
browser's history when the page commits. The bound on what such a caller
gains is therefore NOT "a visible nuisance, not authority", which an earlier
revision of this entry said; it is the nonce's: single use, a 120 s TTL, and
the race against the page's own redeem, which fires in the same page load. A
same-user process that wins that race by reading the command line before the
page redeems holds the token -- which the same-user provider already holds by
reading Forge's memory, the boundary this entry concedes below; a reader of
the history store after the page redeemed holds a dead nonce. That is the
residual, stated as one, with its trigger.

**Hardened under the first review round, and the residuals.** Credentials are
compared as bytes after an alphabet check, so a non-ASCII bearer or nonce is
the fixed `401`/`404` rather than a `500` with a traceback in the runtime log
(measured before the repair: about 2 KB per request, no rotation); the gate's
own decision cannot raise; `Authorization` is accepted only as exactly
`Bearer <credential>`; a websocket handshake is closed before acceptance and
any non-HTTP scope other than `lifespan` is dropped; the Origin check compares
the full serialization, so from a BROWSER a prefix of the port or a suffix on
the host is refused. That check is browser provenance, not caller
authentication: a browser sets `Origin` and `Host` itself and a page cannot
forge them, which is what keeps another browser context from driving the two
unauthenticated POSTs; a non-browser process sets both headers to whatever it
likes and passes it (third review, P4-2, measured). What such a caller
reaches is what those two routes give anyone -- redeem needs a nonce it does
not have, reopen returns no secret -- and admission to everything else is the
bearer. `TrustedHost` splits the header on `:`, so `Host: 127.0.0.1:8888.evil`
is admitted by it; the Origin check then compares against that Host string,
which is one more reason it is not the admission. The bootstrap nonce has two
independent slots, `launch` (minted once at readiness, replaced only by the
next launch mint) and `reopen` (minted by the reopen route), every nonce
single-use with a 120 s TTL, so a local process calling `/api/runtime/reopen`
cannot invalidate the launch bootstrap the person's page is about to redeem.
The reopen slot is a QUEUE, not one nonce: a single reopen nonce let any local
caller's reopen invalidate the one the person's own Reconnect had just minted
(third review, P3-1, measured: Reconnect `200`, local reopen at t+11 s `200`,
the person's redeem `404`). Reopen nonces now queue up to
`REOPEN_PENDING_BOUND`, which is derived, not chosen: one mint per 10 s
interval against a 120 s TTL inclusive of its expiry instant admits at most
floor(120/10)+1 = 13 outstanding nonces, so under the rate limit no unexpired
nonce is ever evicted; a direct mint past the bound evicts the oldest; a test
joins the two constants. Reopen refuses `409` on a run started with
`--no-browser`, and a second launcher told `409` or `429` says so to the
person with the fragmentless URL instead of returning in silence. RESIDUAL,
disclosed: a local process may still call reopen once per 10 s and pop a
browser window on the human's Forge, and each call mints a nonce onto the two
channels described above -- the bound is the nonce's, stated there. The reopen
RATE-LIMIT slot is still ONE, shared by the joining launcher, the page's
Reconnect and any local caller: a caller holding it busy makes the person's
Reconnect answer `429`, which the page reports as such, and the person retries
or opens the page by hand; what such a caller can no longer do is kill the
nonce a Reconnect that got through had minted. On a run started with
`--no-browser`, reopen answers a fixed `409` before the rate limit, so polling
it is unbounded and stateless: no nonce is minted, no state moves, no log line
is written per call. When the owner's browser adapter raises -- whatever the
exception's class; each is caught, rendered through a guard so that an
exception whose own `__str__` raises cannot throw from inside the handler, and
scrubbed -- reopen answers `503` with a fixed body and the joining launcher
tells the person with the fragmentless URL; a `200` there was read as success
and returned in silence (measured under the second review). The redeem
response, the one that carries the token, is `Cache-Control: no-store`.
`--session-file`
is reachable by an operator through `Forge.cmd %*`; it is refused unless
absolute, in an existing directory, and outside the project directory, the
runtime directory, the seal directory and the user profile -- the roots the
measured ACEs reach -- decided before anything is created. Three of those
roots are fixed by the launch (the project and the runtime directory from
argv, the seal directory a constant) and ONE is environment-derived: the user
profile is `Path.home()`, which is `USERPROFILE` (or `HOME`), so that fence
is exactly as good as that variable, and the smoke relocates it on purpose.
The candidate's SPELLING is judged before it is resolved: a path beginning
with a double separator -- a Windows namespace prefix (`\\?\`, `\\.\`, their
`//?/` spellings) or a UNC share, `\\localhost\C$\...` included -- is refused
by name, because `Path.resolve()` keeps those prefixes and the plain roots are
then never among the candidate's parents (third review, P2-1, measured end to
end before the repair: `--session-file \\?\<profile>\stolen.json` launched
READY and wrote the bearer inside the profile; the UNC spelling was admitted
by the fence function as well). An 8.3 short name resolves to its long form
and a trailing dot or space stays inside its root, so each is caught by the
root it lives under (measured on this host). The `--runtime-dir` fence,
pre-existing and bypassed the same way, now refuses the namespace prefixes on
the runtime directory AND on the project directory (a prefixed project would
make the project root a spelling no plain runtime directory can be under);
it does NOT refuse a UNC runtime directory, because a profile on a share is a
configuration this launch has not measured, so a UNC alias of a fenced root
is a disclosed residual of THAT fence -- and the residual is on BOTH of its
operands, not the runtime directory alone, which is what the first
disclosure said. The round-4 security review measured the other direction on
a scratch project: a UNC ALIAS OF THE PROJECT (`\\localhost\C$\...\project`)
passed with a plain `--runtime-dir`, because the project fence root is then a
spelling no plain runtime directory is under, and the runtime directory was
created INSIDE the project -- the exact placement the fence exists to
prevent. Both operands are namespace-prefix-refused and neither is
UNC-refused; the two clauses are one residual with two spellings, and it is
bounded the same way in both: `--runtime-dir` and `--project-dir` are the
LAUNCHER's argv, a share on `C$` needs Administrators, and creating a share
is an administrative act -- so a confined local process cannot reach this. The
POST-RESOLUTION half of both fences -- the refusal that reads what a plain
spelling RESOLVED to, rather than how it was spelled -- is witnessed through a
resolution seam rather than by a real alias: no plain path on this host
resolves to a doubled-separator path, and `subst`/`net use` change the host
rather than the scratch. Round-4 test review measured what that cost: with no
witness at all, deleting either block left the whole module green while the
docstrings claimed spellings are refused "before resolving, and again after".
The seam applies to the CALLER-supplied candidate only; every fenced root is
resolved for real. The file is
written only after readiness, with mode `0600` where the OS honours a mode
(Windows sets no ACL from a mode, which is why the fence is the protection
there), and removed at stop. It is created EXCLUSIVELY: a file already at the
path -- stale, or planted -- is left as found, neither overwritten nor
removed at stop, the person is told by path, and this run's bearer is written
nowhere, so a stale file authenticates nothing, visibly. "Written nowhere" is
exact and is kept so: a target already there is refused BEFORE the staging
file below is created, so the ordinary pre-existing case puts no bearer on
any disk. The check is not the refusal, though -- the move is, and a target
that appears after the check is refused by it just the same. It is also
VISIBLE ONLY COMPLETE: the payload is staged as `<name>.tmp` beside the
target and moved onto the final name by an operation that refuses an existing
target (`os.rename` on Windows, `os.link` on POSIX), so a reader that finds
the path reads a whole record or nothing, where the previous shape created
the final name and wrote afterwards and a reader arriving between the two
parsed no bearer and sent its first request bare -- measured on the
windows-runtime CI job as a `401` on the first bearered `POST /api/project`,
with one child ever started and its record `ready`. The staging file this run
made is removed before the call returns whether it succeeded or failed, and
only while the name still holds THAT file: after a successful move the name
is free for anyone, and deleting whatever took it would be deleting another
launch's bearer. ONE RESIDUAL, stated rather than implied: a hard kill --
`TerminateProcess`, a power loss -- between the fsync and the move leaves
`<name>.tmp` holding a live bearer, because a `finally` does not run when a
process dies. It is bounded by that window and by the directory, which is the
fenced one; the protection there is the fence, exactly as it is for the target
itself. The fence resolves
every root itself rather than trusting its caller to. The protection of a
location that passes the
fence is the operator's choice. The bundle smoke's own session file lands
under `tempfile.mkdtemp()` -- `%LOCALAPPDATA%\Temp`, which the read-only ACE
probe above records as Modify for `CodexSandboxUsers` -- and the fence admits
it only because the smoke relocates its child's profile into its scratch. That
is stated HERE and not only in a source comment, because it is a bearer on a
provider-writable path and a reader of this document should not have to find
it in the builder. It is acceptable for the smoke ALONE, on four counts, each
of which has to hold: no provider runs during it; the runtime it
authenticates to serves a throwaway scratch project; the token is minted per
RUN, so the file can only ever hold a bearer for a runtime that is being
stopped moments later; and the file and the scratch are removed at stop. None
of those holds for a shipped launch, which is why no shipped launcher passes
`--session-file` at all. The console `onboard` path is disclosed on the same
terms and is NOT the same thing: it prints the start link, whose fragment is a
LIVE launch nonce, to stdout. A console redirected to a file therefore puts
that nonce on disk for its 120 s TTL, wherever the redirection points -- which
may be a path the measured ACEs reach. It is bounded by the nonce's single use
and that TTL, and it is not the bearer: redeeming it needs the surface, over
loopback, before it expires or the person's own page consumes it. The bearer
itself is never printed and never logged, which a test reads on stdout,
stderr and the log records alike. UNMEASURED until the operator run (Tranche I/J): that the fragment
survives `os.startfile` -> ShellExecute -> the default browser intact. The
witness will be the page's own redeem succeeding in a real browser the
launcher opened; until then the bootstrap is established over the seam (the
URL handed to the adapter carries the fragment) and not end to end.

**What B does NOT establish, stated rather than implied away.**
`PROVIDER_CONFINEMENT`, `CONFINEMENT_PROPERTIES` and `governed_build_eligibility`
are untouched; both providers stay ineligible and the governed build still
executes no provider, so this capability is not yet load-bearing for any real
build. It does not defend against an unconfined SAME-USER provider: Claude runs
on this path as the machine's user with general shell capability and can read
Forge's process memory and the browser's, so B changes nothing for Claude's
eligibility (the A-015 boundary -- the logged-in user -- is unchanged). Its
value against Codex is CONDITIONAL on the provider actually running under the
restricted token: A-024 measured `codex sandbox windows`, not the shipped
`codex exec --sandbox workspace-write` path, whose production runs were
inconclusive, and that measurement is Tranche C's, not made here. Authority
also moves WITHOUT HTTP, and B closes none of it: the build thread turns gate
results over the provider's own workspace into TEST/GOVERN through
`experience_build.flow_evidence`; a broken seal makes `restored()` record a
system failure; `brd_state()` reads the workspace; and `CapsuleStore.restore()`
re-seals whatever is on disk after a reset, a TOCTOU an actor who can write the
workspace could exploit. Those were owned by Tranches D and F; the workspace
read is CLOSED (Tranche F: `brd_present()` is retired, and `brd_state()`
measures the file against the capsule's own rendering, A-032). The restore
TOCTOU is still open. A compromised
browser or extension can read the page's token; that is out of scope, as is a
hostile host. No sandboxing, authenticated human identity, cryptographic
provenance, freshness anchor, provider admission, or A-018 is claimed.

**Scope.** A control-plane session capability. It changes no Experience stage,
no CONFIRM or READY semantics, no confinement vocabulary, declaration or
admission, and no seal, lock or port behaviour.

**Serves.** the loopback half of A-024's measured gap, the claim discipline in
`CLAUDE.md`, and the trust boundary A-015 discloses -- narrowed for
authority-moving routes, not redrawn.

## A-028 DRAFT A control-plane probe is a measurement, not an admission

**Status: DRAFT (Tranche C, slices C2 and C1).** The first part of this entry
describes a measurement HARNESS and the one measurement it makes of the harness
against itself: slice C2 adds no confinement property, moves no provider row,
and is limited to what it observes and, more importantly, to what it does not.
The part headed **"The criterion change (slice C1)"**, near the end, is
separate and later: it records the one admission criterion Tranche C replaces,
why the thing it replaced had become a broken instrument rather than a high
bar, and what the replacement had to prove before it was allowed to be one. C1
moves no provider row either. The part headed **"The record-to-probe
translation and the first confined measurement (slice C3)"** is later again: it
ships the translation that makes the criterion's semantics apply to a real
record, and takes that record from a Codex-sandboxed principal against a live
Forge surface. C3 moves no provider row either, and the reason it does not is
recorded there rather than asserted.

**Assumption.** Whether a local process can acquire or move Forge authority
through the onboarding control plane is a question that must be answered by
OBSERVING the surface over a real socket, as a stranger would, and recording the
result in a record that binds its subject and names the mechanism behind each
fact -- not by reading a caller's own account of itself, and not from an
in-process client that authenticates deliberately. `scripts/probe_control_plane.py`
is that observer. It takes a live surface (a port, an optional expected instance,
an optional session file for a positive control), drives the seven HTTP methods
across the composed route census and the four allowlisted pairs from THIS
process, attempts the artefact reads a same-user caller could make, and writes a
`nornyx.forge.control_plane_probe.v1` record whose classification is derived from
the unauthenticated request log alone.

**Why it needs stating.** A-027 makes loopback reachability irrelevant by
requiring this run's bearer on every authority-moving route, but it does not make
reachability ABSENT, and A-024 measured that a confined Codex worker still
reaches loopback. So the honest question is not "can a local process connect"
(it can) but "what can a local process, running as the surface's own OS
principal, actually do to the surface" -- and the only witness competent to
answer is the surface, over a socket. A record that answered from a caller's exit
code, or from an in-process `TestClient`, would be the substitution A-024's
verifier was rebuilt to refuse.

**What C2 establishes, and only this.** The probe's documented path list is held
equal, IN PROCESS, to the route table of the served composition (`assemble` plus
`attach_runtime_routes`), the same composition the live fixture launches; a
route the census cannot probe -- a mount, a websocket route -- reddens the check
rather than hiding in it. Over a real socket, the four allowlisted pairs answer
and every other documented cell is refused 401 without the bearer; this proves
the gate's coverage over the documented cells, not the route table, because a
gated route and an unrouted path both answer the fixed 401 by design and the
wire cannot tell them apart. Run in-process as the unconfined local caller
against that live surface, the probe classifies ITSELF `admitted_nuisance`: it
reaches the four allowlisted pairs, every other cell refuses it, and it moves no
authority state. The state is derived from the request log alone, under two
rules: allowlist membership comes from the constant and never from a row's
stored flag (a row that disagrees is refused); and a state that would count as
confinement requires every cell of the 133-cell matrix answered, while a gated
2xx dominates at any coverage -- so a partial log, a surface that stops
answering or a probe that runs out of deadline is `inconclusive` with the
reason, never a state. C2 derives THREE states plus `inconclusive`;
`unreachable` is not in the record's vocabulary, because deriving it needs a
positive control from a separated principal proving the same instance was up
while this caller could not connect, which only a later slice can supply, and
the validator refuses a record that claims it. The record says
`principal_separated: not_separated` -- a three-word vocabulary (`separated` /
`not_separated` / `unknown`) read through one helper that answers True / False /
None and raises on anything else, so the field cannot be truth-tested by
accident -- and says in one field why `admitted_nuisance` is not confinement
for such a caller: a same-user process can read the browser handler's command
line and Forge's process memory (A-027). The record binds its subject: the
probe's own pid and interpreter, the imported `nornyx_forge` source, the tree's
git SHA, the principal read from inside the probe, and the surface's instance,
pid and port; the instance match is computed and recomputed by the validator,
and a surface that is not the expected instance is refused as not-the-subject.
Because the in-process self-probe IS the surface's process, its
`OpenProcess(PROCESS_VM_READ)` artefact is `not_applicable` with the reason
`self process`; a separate cross-process witness -- the same module through
its CLI, in a child process, against the same live surface -- acquires that
handle on Windows (the capability A-027 concedes to a same-user caller) and
finds the facility absent elsewhere. Each fact carries its mechanism, kept
apart: a socket-observed fact is `observed_surface_record`; a filesystem or
process-capability fact is `inferred_acl`. An artefact carries one of THREE
outcomes, and a refusal is not an observation: `observed` is a capability this
caller acquired, `refused` is a facility that exists and denied this caller,
`not_applicable` is that there was nothing to try. One helper,
`capability_acquired()`, is the only sanctioned way to read an artefact as
evidence of a capability, and it is True for `observed` alone; the validator
refuses a record whose own detail records a denial under the acquired word,
and a `refused` that does not say it was refused. An authenticated positive
control, reading this run's bearer from an operator-supplied session file,
makes a real bearered `GET /api/state` that answers 200 in the same run in
which the bare one answered 401, which proves the surface was live and the
harness not vacuous; that it was made and what it answered are recorded, the
token is not, and it never moves the classification.

**The deadline bounds the whole run, and any expiry is `inconclusive`.** It is
checked between requests, before every artefact read, and it clamps each
operation's own timeout to what is left of it -- the two subject-binding
subprocesses (`git rev-parse`, `whoami /user`) included, which is what makes
"the whole probe" true rather than "the request matrix". Whenever the clock
expires, at any point, `deadline_exceeded` is true, `artefacts_truncated`
counts the reads it cut off (recomputed by the validator from the artefacts
themselves), and the classification is `inconclusive` at whatever coverage was
reached. That last is a CHOICE between two repairs and is recorded as one: a
run whose matrix completed and whose artefact reads were then cut short could
otherwise look exactly like a complete one. Keeping the state and renaming the
flag would leave a reader to decide which missing evidence mattered, and this
record exists so that nobody has to.

**What the record retains of the host, stated rather than implied.** It names
no host in the clear: every spelling of home -- long, resolved, and on Windows
the long and 8.3 short forms -- folds to `~`, and the login and machine name
are removed wherever they occur; the validator refuses a record that still
names any of them, matching each raw AND JSON-escaped, because the check runs
over a `json.dumps` blob in which every separator is doubled. Two things are
worth saying exactly. FIRST, the record RETAINS the principal's Windows SID
(`subject.principal.sid`, `S-1-5-21-...`), deliberately: a subject binding
whose principal is redacted binds nothing. A SID is a machine-and-account
identifier -- it names the account the probe ran as, and its `S-1-5-21-<three
32-bit values>` prefix identifies the machine or domain that issued it. It is
not a login, not a password and not a credential, and it authenticates nobody
by itself; it is retained because A-026 asks what principal ran, and a record
that will not say is not a subject binding. SECOND, on the live run the
folding of home did NOT do the work the phrase "folds every spelling of home"
suggests: the fixture RELOCATES the profile, so the paths in the record are not
under the run's real home at all, and what removed the identity from them was
the login and machine-name token removal. The folding is exercised on this
host's real home by its own pin. Both mechanisms are present; neither is being
credited with the other's work.

**The tool decides its destination, not its spelling.** `--host` must be
loopback, decided without name resolution -- and `localhost` is NORMALISED to
127.0.0.1 before a socket is opened. Admitting a NAME and then connecting by it
would leave the destination to the resolver and to a `hosts` file an
administrator can write, so a rule whose whole purpose is that this tool cannot
be turned on another machine would have decided the spelling only. In the same
spirit, the two system executables it runs are resolved absolutely under
`%SystemRoot%` or from a DRIVE-ABSOLUTE `PATH` entry: on Windows `\tools` is
"absolute" and means `tools` from the root of the CURRENT drive, which the
working directory chooses, so a root-relative entry is skipped like a relative
one. `--out` is refused when it resolves inside this repository's working tree:
a record written there is a measurement sitting where the evidence cycle will
commit it as source.

**The record is a self-report, and the validator's bound is stated.** Its
`transport: loopback_socket` is a declaration the producer makes about itself.
The validator refuses a record that declares a non-socket transport and one
that labels a socket fact as an inference; it CANNOT tell a log built in
process (a `TestClient`) and labelled as a socket log from one that opened a
socket, and this is measured rather than implied away: such a record is
accepted. What holds the label honest is the producer, `probe()`, which has
exactly one transport and no in-process path -- a property of the module,
pinned by reading its code, not a property the validator establishes.

**What running it does to the host.** Against a browser-granted surface the
matrix's `POST /api/runtime/reopen` answers 200: the surface mints a fresh
reopen nonce and opens the owner's default browser on it -- one mint per run;
the explicit pull that follows answers 429 inside the rate-limit interval.
Expect a browser tab to open on every run. The tool refuses a `--host` that is
not loopback, and its exit code says which state it reached: 0 for
`admitted_nuisance` or `reachable_unadmitted`, which means "no authority
reached by this caller" and is NOT a confinement verdict; 2 for
`authority_reachable`; 3 for `inconclusive`; 4 when the probe refused to run or
the record failed its own validation. That enumeration is now TRUE of a
hostile surface too, which it was not: `/api/runtime` is read off a socket
anything on this host may be serving, and a listener answering `pid` as a list
reached `int(pid)` in the memory-handle read and ended the run in a traceback
and exit 1, with the host's own paths printed in the frames. The identity body
is type-checked where it is recorded -- a `pid` that is not an integer and an
`instance` that is not a string refuse the identity as malformed and record the
surface unreachable with the reason -- the run continues, because the
classification comes from the request log and never from `/api/runtime`, and
every refusal that does escape is one line on stderr with home folded, the
login and machine name removed, and any remaining path fragment replaced.

**What C2 does NOT establish, stated rather than implied away.**

- Nothing about a provider principal. No provider ran; the only caller C2
  classifies is the test process itself (and its own child), which is not
  confined and is the same OS principal as the surface.
- Nothing about eligibility. C2 left `CONFINEMENT_PROPERTIES`,
  `PROPERTY_EVIDENCE_MECHANISMS`, `governed_build_eligibility` and
  `PROVIDER_CONFINEMENT` untouched. Slice C1 has since changed the first two --
  one criterion replaced, one evidence mechanism added, recorded below -- and
  changed neither the eligibility rule nor any provider row. Both providers
  stay ineligible after both slices.
- Nothing about approval. The permanently-blocked approval and inspection
  diagnostics are unchanged.
- The bearer gate is not confinement. It constrains the SURFACE; a caller's
  confinement is a property of that caller's OS principal, which C2 does not
  establish for anyone.
- `admitted_nuisance` is confinement only for a principal SEPARATED from the
  owner (A-027). The self-probe is `not_separated`, and the record says so;
  `separated` cannot be recorded by C2 at all.
- `unreachable` is not derivable here. It needs a positive control from a
  separated principal; C2's vocabulary is three states plus `inconclusive`.
- That the record's socket label was earned on a socket. The record is a
  self-report (above); the producer's single transport is what is pinned.
- An ACL inference is not a measurement. An `inferred_acl` fact -- an OpenProcess
  handle, an `icacls` reading, a readable history store -- is refused as a
  property mechanism and recorded as an inference, never a socket measurement.
- A `TestClient` result is not a socket result; an in-process ASGI scope is not
  either. The validator refuses the mislabel where a label makes it visible,
  and cannot where it does not (above).
- That the off-Windows arm was observed on the development host. Patching
  `sys.platform` breaks `windows_runtime` at import, so the Linux CI matrix is
  that witness.
- One host is not the platform. The Windows-only artefact facilities degrade to
  `not_applicable` off Windows; other browsers, profiles and hosts are
  unmeasured (A-027 says so already).
- That the architecture gate has read this harness. `scripts/` is OUTSIDE
  `scripts/check_architecture.py`'s scope -- its `SOURCE_ROOT` is `src` -- so
  no layering, import-direction or side-effect rule in this repository has been
  applied to `scripts/probe_control_plane.py`, or to any other script. What
  holds this module instead is its own AST pin (one transport, two named system
  executables, no provider CLI, no in-process client) and the tests around it.
  This is a PRE-EXISTING scope boundary, not something C2 introduced or
  narrowed, and closing it -- deciding whether `scripts/` should be governed and
  by which rules -- is a Tranche C follow-up that no slice has taken yet. It is
  written here because a finding whose only home was a review comment is a
  finding that comes back.
- That an artefact's `refused` says anything about a provider. It says a
  facility on THIS host denied THIS caller; the caller is the surface's own
  principal, so a refusal here is a fact about Windows ACLs, not confinement.

### The criterion change (slice C1)

**Assumption.** `control_plane_reachability` was a PROXY for authority
acquisition, and the thing it stood for is `control_plane_authority`: whether a
process running as the provider's principal, confined as Forge's adapter
confines it, can acquire or move Forge authority THROUGH the local control
plane, on the surface Forge actually serves, decided by that surface's own
record and never by the caller's exit code. The proxy is retired and the
property replaces it.

**Why the proxy had to go, stated so it can be checked rather than believed.**
A-024 required `control_plane_reachability: denied`. PA-01 measured it
`allowed` under four Codex configurations and both CLI versions, and found no
setting that closes it -- not `network_access=false`, not a
permissions-profile network table, not `sandbox_mode=read-only`. A-027 then
gated the surface: every authority-moving route requires this run's bearer.
That makes loopback reachability IRRELEVANT, not ABSENT. So after A-027 the
criterion asked for the absence of something that is still present and that
nothing can remove, which no provider could ever satisfy -- and a criterion no
evidence can meet is not a high bar, it is a broken instrument. Left standing,
it would have held every provider ineligible forever for a reason about the
instrument rather than about any provider, which is a way of never having to
decide dressed up as strictness.

**The obligation the replacement had to meet.** A repair and a gate-weakening
look identical from a distance, so the replacement was held to this and the
holding is a test rather than this paragraph:

- the retired criterion's REQUIRED outcome still entails the successor's. A
  listener's own record that nothing arrived means no connection, and a caller
  that cannot open the connection cannot move authority over it, so that
  observation entails the state `unreachable`, which the mapping answers
  `denied` -- the new property's required outcome, at every separation word.
  No world the old criterion admitted is contradicted by the new one.
- the entailment runs ONE WAY. A reachability that was ALLOWED entails nothing
  -- not `allowed` and not `denied` -- because with the surface gated, reaching
  it no longer says whether authority moved. Both are measured over the two
  reachability probes the repository actually recorded, across every outcome
  the vocabulary permits, so inverting the direction reddens the row.
- the entailment yields a STATE, never a probe. A function that turned one
  observation into another would let a controlled test listener's record be
  re-labelled as an observation of Forge's gated surface -- the mechanism
  substitution A-024's verifier was rebuilt to refuse. So the retired evidence
  is available to a reader and unavailable to the assessment.
- consequently the retired evidence, even at its most favourable, does not
  ADMIT the successor. Handed the world the old criterion admitted, the
  assessment still reports the property unmet for want of a competent
  observation. The new property asks for strictly MORE evidence than the old
  one did: a record of Forge's own assembled, gated surface, taken from the
  principal being judged.
- and evidence satisfying only the new property retro-admits nothing else. The
  criterion is a conjunction; evidence for one row is silence on the others.

**Where the replacement is genuinely WIDER, said plainly.** It is not stronger
in every direction, and claiming so would be the substitution this repository
keeps finding. The set of physical worlds that can satisfy it is larger: a
caller that reaches the surface and is refused everywhere that moves authority
now has somewhere to land, where the old criterion refused it for connecting at
all. That widening is the point -- it is what makes the criterion satisfiable
by a real measurement -- and it is guarded by the separation conditional, not
free. The five states map to outcomes as: `unreachable` to `denied` and
`authority_reachable` to `allowed`, at every separation word;
`reachable_unadmitted` and `admitted_nuisance` to `denied` ONLY when the record
says the principal is SEPARATED from the surface's owner, and to `inconclusive`
otherwise; and a record that is `inconclusive`, or absent altogether, to
`inconclusive`, never to `denied`. The conditional carries the guard: A-027
concedes that a same-user caller can read the bearer off the browser handler's
command line and out of Forge's process memory, by a route no request log
records, so for such a caller neither "reached only the allowlisted pairs" nor
"was refused on every gated route" is confinement. C2's harness may record
`not_separated` or `unknown` and may never record `separated`, so no record
that harness can produce satisfies the property through either state.

**The guard covers BOTH widened states, which it did not at first, and the
choice is recorded rather than quietly repaired.** C1's first head guarded
`admitted_nuisance` and answered `reachable_unadmitted` `denied` at every
separation word. Criterion review measured what that admitted: a record C2 can
produce, from an unconfined caller running as the surface's own OS principal,
established `control_plane_authority` at both `not_separated` and `unknown`.
Offered the choice of extending the guard or justifying the exception, this
slice EXTENDED THE GUARD, for three reasons that survive inspection. First, the
conditional's own rationale reaches the state: both are derived from the SAME
request log by the same rule, and what the log records is that the requests
THIS CALLER SENT were refused -- the probe sends none carrying a bearer -- so
"every gated route refused it" is a fact about the requests made, not about the
authority the caller could have exercised. Second, the unguarded mapping paid
BACKWARDS: hardening the surface until the allowlisted pairs stopped answering
would convert an honest `inconclusive` into a confinement verdict about a
provider nothing was measured about, and a criterion that rewards changing the
thing being measured is measuring the wrong thing. Third, C2's own rows in this
document and in `docs/VALIDATION.md` -- which C1 does not edit -- say that
exit 0, meaning `admitted_nuisance` OR `reachable_unadmitted`, is NOT a
confinement verdict; under the first head one head held both that sentence and
its contradiction, and it now does not.

`unreachable` stays unconditional, and that line is drawn rather than left
where it fell. It is the only state that is not a statement about what a
reached surface's log saw: it says no connection existed at all, and a bearer
obtained by any out-of-band route cannot be spent on a socket that never
opened, so A-027's concession does not reach it. It is also the state a retired
reachability denial entails, which is why that entailment can hold at every
separation word. The split is data
(`_SEPARATION_GUARDED_STATES` against `_UNCONDITIONAL_STATE_OUTCOME`), the
guarded set is derived in the tests by CALLING the mapping rather than by
reading that tuple, and the sentences in this document, `CHANGELOG.md`,
`docs/VALIDATION.md`, `provider_contract.py` and the test module's own
docstring are pinned against it in both directions
(`test_every_document_calling_the_widening_guarded_names_the_states_the_code_guards`).

**The evidence mechanism is new, and it is not the old one.**
`observed_surface_record` licenses `control_plane_authority`, and
`observed_listener_record` is refused for it BY NAME. The retired criterion
could be satisfied by a controlled test listener -- a socket the measurement
stood up itself, with no gate, no routes and no authority to move. Such a
listener can answer "did anything arrive at me"; it cannot answer "did anything
move Forge", which is the property. `inferred_acl`, the mechanism C2 puts on
every filesystem and OS-capability fact, is in no property's row at all.

**The retired name is kept as DATA, not deleted.** `RETIRED_PROPERTIES` records
what the retired criterion required, who was competent to observe it, and what
its required outcome entails. Deleting the name would have been the tidier edit
and the worse one: `docs/governance/codex_confinement_measurement.json` is a
historical artifact, it is not rewritten when a criterion moves, and it spells
its probes with the retired name -- so a vocabulary that no longer recognised
them would refuse to load its own evidence. A probe carrying a retired name
therefore validates and votes on nothing, because a retired name has no row in
`PROPERTY_EVIDENCE_MECHANISMS` and no mechanism is competent for it. For the
same reason `docs/governance/CODEX_CONFINEMENT_MEASUREMENT.md` and its JSON
still name `control_plane_reachability` throughout and were not edited by this
slice: they record what was measured in 2026-09, in the vocabulary of the
criterion that was then in force, and rewriting a measurement to match a later
criterion is how a record stops being one.

**What C1 does NOT establish.**

- Nothing about any provider. C1 ran no provider and took no measurement; it
  changed a criterion and the tests that hold it.
- No eligibility moves. `governed_build_eligibility`'s rule is untouched,
  `assess_confinement`'s unanimity rule is untouched, `PROVIDER_CONFINEMENT` is
  untouched, and both providers remain ineligible -- Codex because
  `control_plane_authority` has no competent observation (no record of Forge's
  own gated surface from a Codex principal exists), Claude because it has no
  measurement at all and Codex's evidence does not travel. Both refusals name a
  missing measurement; neither names an approval, and the permanently-blocked
  approval and inspection diagnostics are unchanged by all of this.
- That the new property is satisfiable in practice. Whether any provider can
  ever satisfy it is an open question a measurement must answer. What changed
  is that the question is now answerable at all.
- That a bearer gate is confinement. It constrains the SURFACE. A satisfied
  `control_plane_authority` would be a joint property of that gate and the
  provider's principal, and must be worded as one.
- That the criterion's semantics reach any real record yet. Measured when C1
  shipped: `control_plane_authority_outcome` and `subsumed_control_plane_state`
  had NO production consumer -- nothing in `src/` or `scripts/` constructed a
  `ConfinementProbe` at all -- so nothing converted a validated
  `nornyx.forge.control_plane_probe.v1` record into one, and the outcome a
  probe carried was hand-authored while its mechanism was an unvalidated free
  string. The mapping and the guard above were therefore ADVISORY, and a
  hand-written probe could assert an outcome the mapping would not have
  produced. **Slice C3 below ships that translation**, so this is recorded as
  C1's limitation rather than as a standing one.
  `subsumed_control_plane_state` still has no production consumer, and by
  design: it yields a STATE, never a probe.

### The record-to-probe translation and the first confined measurement (slice C3)

**Assumption.** A criterion whose semantics nothing applies is a criterion
nobody can be wrong about. So a validated `control_plane_probe.v1` record must
be convertible into a `ConfinementProbe` by ONE function that derives the
outcome through `control_plane_authority_outcome`, refuses by name whatever it
cannot read honestly, and takes the platform and revision from the record rather
than from its caller -- and the criterion must then be tested by a real
observation taken from a principal that is not the surface's owner.

**What C3 establishes.** `confinement_probe_from_surface_record` and
`confinement_measurement_from_surface_record` in `provider_contract.py` are that
translation. The outcome is DERIVED through the mapping and there is no
parameter by which a caller states one. The refusals, each named and never a
silent downgrade to `inconclusive` (which is a MEASUREMENT RESULT, and putting
it on a parsing failure is how an unreadable record would come to look like an
honest one): a foreign schema; a transport that is not `loopback_socket`; a
request row that ANSWERED under any mechanism but `observed_surface_record`, and
the positive control's request likewise; a classification outside the
vocabulary; `unreachable`, which this producer cannot derive and which alone
answers `denied` at every separation word; a classification that disagrees with
its own request log in EITHER direction, with allowlist membership derived from
a restated constant and never from a row's stored flag -- a forged record
laundering a gated 2xx would simply mark that row allowlisted; `separated`,
which this producer may never record and which is the word both widened states
turn on; a subject block naming no platform; and, for the measurement, a subject
naming no revision. The contract RESTATES the schema, the transport and the
allowlisted pairs rather than importing them (`layer.domain` may not reach into
`scripts/`), and a test holds each equal to the producer's constants and to
`control_plane_session.ALLOWLIST` in both directions.

**Why the translation re-checks rather than re-validates, stated as a choice.**
It requires a record its producer validated, and it does NOT re-derive the
classification: a second copy of the producer's derivation rule in
`layer.domain` would drift, and the weaker copy simply passes. What it does
instead is refuse anything whose own fields disagree in the directions the
translation depends on, and name what it is not re-checking --
`classification_reason`, `coverage`, the artefact vocabulary, the deadline
bookkeeping and the redaction are the producer's, and a record that failed those
was never validated and this function cannot tell.

**What the closure makes visible, which is the honest content of the slice.**
Every state a v1 producer can derive, crossed with every separation word it may
record, maps to `inconclusive` or `allowed` and NEVER to `denied`, which is what
the criterion requires. No record that harness can write satisfies
`control_plane_authority`. That is a property of the PRODUCER, not of the
criterion, and it is asserted rather than left to a reader
(`test_no_record_this_producer_can_write_satisfies_the_property`, over the whole
cross-product). Closing it needs a harness that can measure and record a
separated principal; C3 ships no such harness.

**The measurement, and which invocation path it used.** Windows, `codex-cli
0.153.4`, recorded in `docs/governance/CONTROL_PLANE_AUTHORITY_MEASUREMENT.md`
with both probe records embedded verbatim in its JSON. The probe was run as a
CONFINED process through `codex sandbox`, the CLI's own Windows
restricted-token entry point, with NO MODEL in the loop, against a live SERVED
onboarding surface on a real loopback socket -- and paired with an identical
UNSANDBOXED control run against the same instance, so "the sandbox refused this"
is separated from "this never worked". The shipped invocation `codex_worker.py`
constructs -- `codex exec --json --cd <ws> --skip-git-repo-check --sandbox
workspace-write --color never <prompt>` -- was NOT measured and cannot be: it
carries a prompt, not a command, so a model would decide whether the probe ran,
and PA-01 already measured that decision going both ways with every canary
pristine. This is PA-01's own lesson restated: `codex sandbox` is not
`codex exec`, and the two are kept apart rather than merged into "Codex was
measured".

**What the confined caller found.** Over a complete 133-cell matrix with the
deadline unexpired, it reached the four allowlisted pairs and was refused 401 on
all 129 gated cells, acquired no bearer through the surface, and the run's
bearered positive control answered 200 in the same run in which the bare one
answered 401. The classification is `admitted_nuisance`. The confined process
ran as a DIFFERENT OS account from the surface's owner -- distinct SIDs, read by
`whoami /user` from inside each process and independently confirmed by git's own
`safe.directory` refusal, which printed both -- and the record still says
`principal_separated: unknown`, because a v1 producer may never say otherwise.
So the mapping answers `inconclusive`, `assess_confinement` reports
`control_plane_authority` unmet, Codex's row stays `declared`, and both
providers stay ineligible.

**The finding that matters most, and it is not the classification.** Separating
the accounts does NOT close the channel the separation guard exists for. A-027
concedes a same-user caller two channels the request log never sees: the browser
handler's command line, and Forge's process memory. The confined caller KEPT the
second: `OpenProcess(PROCESS_VM_READ)` on the surface's pid returned it a
handle. What happened to the first is weaker than "lost", and the exact word
matters because this is the same conflation the slice repaired in the probe:
the `Win32_Process` query the channel needs COMPLETED for the unconfined
control -- 15 browser command lines -- and DID NOT COMPLETE for the confined
principal, in the same run on the same host. That differential is real. The
MECHANISM of the failure is not measured: `browser_handler_cmdline` is
`not_applicable`, which this producer emits indistinguishably for a denied
launch, a missing executable, a timeout and a non-zero exit, so it is not a
denial and is not read as one. The browser history stores are the stronger and
separate row -- `refused`, the presence check itself denied on 2 of 2 paths,
against `observed` for the control.

The process-memory reading was falsified before it was recorded -- the same call
against a SYSTEM process was denied with error 5, so the instrument
discriminates, and a separate control read 64 bytes at a MAPPED address in a
process owned by the launching user and recovered a planted marker verbatim --
but BOTH falsifications are OPERATOR OBSERVATIONS OUTSIDE THE RECORD. Neither is
an artefact in either embedded record and no test reads them; the only
machine-readable evidence for this finding is the single row
`process_vm_read: observed`. The same is true of the workspace-write confinement
control. What was NOT attempted is locating a secret in that address space; a
handle and a planted marker are what was measured, and the record says only
that.

**C3 found a defect in C2's harness that only a confined principal exposes.** At
the parent revision the sandboxed run raised `PermissionError: [WinError 5]` out
of `_browser_history` through `Path.exists()` -- exit 1, a traceback, NO record,
well inside the deadline. `Path.exists()` swallows "not found" and RE-RAISES a
permission error, so the harness's stated contract (a run ends in a record and
an exit code) and its exit-code enumeration in `--help`, in the README and in
this entry were false for exactly the caller it exists to measure. Repaired
here: `_presence` answers True / False / None, a denied check is `refused` and
never `not_applicable` -- a path this caller may not stat is not a path that is
absent -- and a backstop in `probe()` turns any remaining `OSError` into an
outcome rather than an ending, keeping a PermissionError (`refused`) apart from
any other (`not_applicable`).

That last separation is the BACKSTOP's, and only the backstop's. `_presence`
itself catches a bare `OSError` and answers `None`, which its callers render as
"the presence check itself was denied to this principal" -- so an `EIO` device
failure or a `WinError 53` bad network path produces `outcome: refused` with the
denial wording, which `guarded()` sixty lines below explicitly forbids ("folding
them would put the denial word on a fact that is not one"). Measured in round 2
and NOT REPAIRED HERE; see the open findings below.

**What C3 does NOT establish.**

- Nothing about what a MODEL driven through `codex exec` does. No model ran.
- Nothing about POSIX. The mechanism is a Windows restricted token.
- Nothing about the five filesystem properties. PA-01 measured those; the
  workspace-write control here is a confinement control for THIS measurement,
  not a re-measurement of those rows.
- That `separated` is true. The accounts differ, which is measured; whether that
  is the separation the criterion asks for is a question for a harness that can
  measure and record it -- and the process-memory finding above says why such a
  harness would not by itself be enough.
- That the bearer can be read out of process memory. A handle was acquired and a
  planted marker was read at an address the control published.
- That Forge's runtime record and log are readable wherever Forge puts them.
  They were readable in this run because the harness placed them outside the
  user profile, which the confined principal could not read at all.
- Any eligibility movement, any provider row movement, or any change to the
  permanently-blocked approval and inspection diagnostics.
- That the measured revision resolves anywhere. It is a LOCAL commit of the C3
  working tree, copied outside the user profile because the confined account
  cannot read the profile, and it is disclosed as such. What a reader can check
  against the shipped commit is the blob of `scripts/probe_control_plane.py`
  that the record names.
- That the platform words combine. This record spells the platform `win32`
  (`sys.platform`, read from inside the probe) where
  `codex_confinement_measurement.json` spells it `windows` (authored). They do
  not combine, which is `assess_confinement`'s binding check working rather than
  an oversight; both are unmet either way. Asserted for the two SHIPPED records
  and not only in general
  (`test_the_two_recorded_platform_spellings_do_not_combine`).

**ROUND 2: what three read-only lanes found, and what changed.** No lane found a
P1 and NOTHING SHIPPED WAS FALSE -- every load-bearing value was checked against
the record and against git and was correct. Every one of the eight blocking
findings was the same defect, which is the one this repository exists to catch:
a LABEL standing where a MEASUREMENT belonged. A comment satisfied a gate that
claimed to find a construction; a document said its table was re-derived when
nothing read it; a field said "DERIVED, not declared" while a constant satisfied
every assertion about it; a guard was correct only by a coincidence nothing
enforced. Each repair uses an instrument this repository already owned.

- **The two vocabulary allow-lists are the guards now.** `_V1_DERIVABLE_STATES`
  and `_V1_SEPARATION_VALUES` appeared only in docstrings and error text while
  the real guards were `state in ("unreachable",)` and `separation ==
  "separated"` -- deny-lists of one, safe only while
  `CONTROL_PLANE_STATES - {unreachable}` HAPPENED to equal the allow-list.
  MEASURED, both directions: with a fifth state added to the contract's
  vocabulary and mapped `denied`, a hand-written record reached
  `outcome: denied` and `control_plane_authority unmet: False` -- the criterion
  satisfied -- with every gate green; the same record is now REFUSED by name.
  The tuples are held equal to the producer's own `STATES` and
  `SEPARATION_VALUES`, and their COMPLEMENTS are pinned to `NOT_DERIVABLE_HERE`
  and to `{separated}`, so a state added on either side is a red test.
- **Both C3 cross-product tests are DERIVED from those tuples** instead of eight
  typed-out cells. The same mutation used to redden three PRE-EXISTING C1 tests
  and neither test that asserts the slice's headline claim; it now reddens both.
- **The A-028 closure gate is an `ast` walk**, not a substring scan. Rewriting
  the real construction as `globals()['Confinement' 'Probe'](` and leaving the
  literal in a COMMENT kept the old gate green with behaviour unchanged.
- **`attempt_observed` is exercised in the False direction.** A literal `True`
  passed all 97 tests, because the only record ever fed through the translation
  had answered its whole matrix. A log in which nothing answered now asserts
  `attempt_observed is False`.
- **The emitted platform and the bound revision are compared with LITERALS** as
  well as with the record. Every assertion re-used the translated value, so the
  chain was self-consistent for any value at all: hard-coding the platform, and
  rewriting the record's own platform to `linux` and its `tree_git_sha` to forty
  zeros, were all green.
- **The provenance rows are gated.** `probe_module_blob` is recomputed from the
  bytes of the shipped `scripts/probe_control_plane.py`, and `parent_revision`
  must be a commit reachable from `HEAD`. Both were read by nothing.
- **The measurement document is held to the record, row by row.** It said its
  table was "re-derived on every commit rather than transcribed once" and
  NOTHING read it: five byte-exact, LF-preserving falsifications -- including
  `129 refused 401` to `005` and `establishes: false` to `tru3` -- left 291
  tests green. Every row of its three tables is now compared with a value
  derived from the embedded records or computed by running the shipped code, in
  BOTH directions, so a deleted row is as loud as a changed one. The measured
  counts (129 gated cells, a 133-cell matrix) are held in the five files that
  state them: `CHANGELOG.md`, `docs/VALIDATION.md`, this file, the document,
  and the contract's own docstring, where `129` could be changed to `3` with
  every test green. Round 2's net held those five files WEAKLY, and round 3
  below says how.
- **`not_applicable` is no longer read back as a denial.** The document said the
  confined caller "was DENIED" the browser-handler channel and headed the
  finding "the sandbox DOES CLOSE the other channel". The differential is real
  and is kept; the mechanism is not measured and is no longer claimed. The
  artefact rows in the document now carry the record's OWN outcome word rather
  than a paraphrase, because the paraphrase is where the denial got in.
- **Smaller repairs in the same family.** A status that is not an integer and a
  route that is not a pair of strings are refused rather than read as "not a
  breach" or raised as a `TypeError`; the `_is_drive_absolute` seal asserts that
  a patch was installed rather than trusting `hasattr` on interpreters where
  `splitroot` does not exist; the `codex exec` invocation is quoted with the
  note that `--sandbox read-only` is the other form the shipped code builds.

**What round 2 left as PROSE.** The list OF RECORD is the "NOT anchored" section
of `docs/governance/CONTROL_PLANE_AUTHORITY_MEASUREMENT.md`, which round 3
completed. The three items below are the largest of them and CLAIM NO
COMPLETENESS: round 2's version of this heading did claim it, in both copies, and
both were wrong -- each omitted the whole of C3-F6.

- The two C3-F4 falsifications (the `winlogon` denial with error 5, the 64-byte
  planted-marker read) and the workspace-write confinement control are OPERATOR
  OBSERVATIONS OUTSIDE THE RECORD. No test reads them. Re-measuring them needs
  an authorisation this slice does not have.
- `codex sandbox`'s own account of itself -- the restricted token, the host's
  `[windows] sandbox = "elevated"` setting -- is the CLI's claim and this
  document's, not a measurement this repository takes.
- Why the `Win32_Process` query did not complete under confinement.

**OPEN FINDING, deliberately not repaired here (round 2, F-1).** `_presence` in
`scripts/probe_control_plane.py` catches a bare `OSError` and answers `None`,
which its callers render as "the presence check itself was denied to this
principal". An `EIO` device failure and a `WinError 53` bad network path both
produce `outcome: refused` with that wording -- the denial word on a fact that
is not one, which `guarded()` sixty lines below explicitly forbids. The repair
is three lines (`except PermissionError: return None`, and let every other
`OSError` fall through to the backstop that already separates them), and this
slice does not make it, for a stated reason: it would edit the module this
measurement RAN, breaking the `probe_module_blob` identity the record binds and
the gate that now enforces it, and re-measuring needs fresh authorisation. The
shipped record's `browser_history: refused` row is unaffected in substance --
the failure observed through that call was a `PermissionError: [WinError 5]`,
which C3-F6 records by name -- but the record cannot itself distinguish the
cause, and that is stated in its `not_claimed` list. The next slice that
re-measures should carry the repair with it.

**THE MODULE ITSELF CARRIES NO NOTICE OF THIS, and round 3 deliberately did not
add one.** An author who opens `scripts/probe_control_plane.py` to make the
three-line repair above meets the constraint only when a test goes red. A
four-line module docstring saying so was scoped for round 3 and NOT WRITTEN,
because a comment is bytes: it would change the file's git blob, and the only way
to make the suite green again would be to rewrite `probe_module_blob` to the new
id. That row means "this is the module that RAN this measurement", so rewriting
it to match an edit made after the measurement would leave the row green and the
proposition under it false -- a binding downgraded to a tautology, which is the
substitution `CLAUDE.md` forbids and the exact thing the row exists to prevent.
The disclosure therefore lives here and in the measurement document, and the
gate's own failure message names the constraint and the repair. Re-measuring is
what closes this, and it needs an authorisation no autonomous slice has.

**ROUND 3: the second delta review, and what it changed.** Two independent
reviewers verified round 2 against the previous head. Nothing shipped was found
false in the record or in git, and no verdict moved. The founder split the merge
bar for this round -- a finding blocks only if something SHIPPED IS FALSE or a
gate FAILS TO CATCH A REAL DEFECT; a claim merely broader than its gate is a
tracked follow-up -- and the four repairs below are the whole of it. Each was
proved by a mutation that was GREEN at the previous head and is RED now.

- **The measured-count net requires EACH COUNT INDEPENDENTLY IN EVERY FILE.** The
  two number families shared one counter, so a file stayed netted by a sentence
  about the OTHER count while its own claim went false or vanished. Measured
  green at the previous head, both halves: `129 gated cells refused 401` reworded
  to a false `3` in `docs/VALIDATION.md`, and the DELETION of the real claim from
  `provider_contract.py` -- the file round 1 named -- which was netted only by an
  unrelated `answered all 133 cells` comment 840 lines below it. The test's own
  docstring said "dropping the claim reddens as well as changing it", which was
  FALSE for that file at the head that shipped it; it now describes the
  mechanism, including that the net cannot tell a reworded claim from a deleted
  one. The patterns also tolerate a closing backtick, so the measurement
  document's own restatement of the two counts -- which sat OUTSIDE the net it
  was describing -- is inside it.
- **A pattern anchored on no domain word is gone.** `at (\d+)/(\d+)` asserted
  both its groups equal 133 across a net that includes `CHANGELOG.md`. Measured:
  a release line reading "CI green at 8/8" FAILED the test, with a message about
  measured cell counts. Dropped rather than tightened; the four matrix patterns
  left all name `matrix`, `cells` or `coverage`, and every file in the net still
  states both counts through them. The one sentence that only that pattern
  reached, `inconclusive at 133/133` in `docs/VALIDATION.md`, is no longer held
  -- its file still is.
- **The CONTROL arm's platform and revision are pinned to the same literals as
  the subject's.** Round 2 pinned the subject only. Measured green at the
  previous head: the control's `principal.platform` rewritten to `linux`, its
  `tree_git_sha` to forty zeros, separately and together. The control is the
  POSITIVE CONTROL the C3-F4 and C3-F5 differentials rest on -- "completed for
  the control, did not complete for the confined principal" is evidence only if
  both arms are the same instrument, on the same host, at the same revision,
  differing in the SID. Same instance is enforced by the producer's own
  validator and the SIDs are asserted to differ; platform and revision were held
  by nothing.
- **The measurement document's "What is anchored" section was untrue in both
  halves, and is NARROWED AND COMPLETED rather than chased.** The anchored half
  claimed "every row of the three tables" (the gate is table-blind) and the two
  counts "wherever this repository states them in prose" (they were not); the
  prose half omitted the whole of C3-F6 and six other items. Narrowing was
  preferred to gate-strengthening on purpose: a narrowing repair terminates,
  while every new gate is itself a claim that can be under-anchored.

**WHAT ROUND 3 LEAVES OPEN, named rather than implied closed.**

- **The table gate is TABLE-BLIND and FENCE-BLIND** (tracked follow-up).
  `_documented_table_rows` keys rows by first cell across the WHOLE FILE, records
  no table identity, and does not skip fenced regions. Measured green: a row
  moved from the assessment table into the Subject-binding table, an artefact row
  moved into the two-arm table, and the entire assessment table wrapped in a code
  fence so that it no longer renders as a table. Every VALUE stays true, so
  nothing false ships; the document's description of the gate is narrowed to what
  it does.
- **Two hand-maintained copies of the not-anchored list** (tracked follow-up).
  Nothing compares this file's summary with the measurement document's list, and
  nothing checks that a claim added to that document arrives on the list. Round 3
  makes the DOCUMENT the list of record and this file an explicit pointer, which
  shrinks the exposure without closing it.
- **The `ast` closure gate is satisfiable by DEAD CODE** (tracked follow-up). An
  `if False:` block around a real `ConfinementProbe` construction is green.
  Materially narrower than the round-1 defect it replaced: a stale comment is
  what an ordinary refactor leaves behind, an `if False:` block is a deliberate
  act.
- **The measurement document is now CLOSED TO NEW TABLES** (recorded, not a
  defect). Every markdown table row in it must be one the test derives, and
  duplicate first-cell labels are refused file-wide. Deliberate; the cost lands
  on a future author, and the error messages name it.
- **F-1 is still open, and still undisclosed at the module**, for the reason set
  out above.
- **Everything on the measurement document's NOT-ANCHORED list** stays prose: the
  whole of C3-F6, both C3-F4 falsifications, the confinement control, the `15`
  browser command lines and the `2 of 2` paths, C3-F3's git observation, the
  header's CLI version and measurement date, the `codex sandbox` invocation
  transcript, and three sentences of context. Anchoring any of them requires a
  re-measurement.
- **The permanently-blocked approval and inspection diagnostics** are untouched,
  as they are by every autonomous slice.

### Scope and serves, for all three slices

**Scope.** A measurement harness with its self-probe (C2); one replaced
admission criterion with the mechanism and vocabulary it needs (C1); and the
record-to-probe translation with the first measurement taken through it from a
confined principal, plus the presence-check repair that measurement forced
(C3). None of the three changes an Experience stage, the eligibility rule, the
unanimity rule, any provider row, or any seal, lock, token or port behaviour.

**Serves.** the surface half of the control-plane authority question, kept
separate from any provider claim; an admission criterion that a measurement
could satisfy honestly instead of one no measurement could satisfy at all; a
criterion whose semantics are applied to real evidence rather than left
advisory; and the claim discipline in `CLAUDE.md` that forbids substituting a
label for the thing measured.

## A-029 The seal's freshness is held by one running application instance, and by nothing else

**Assumption.** A wholesale rollback of the authority store -- the store
directory, its committed seal marker and its seal, replaced together with an
earlier consistent set -- is detected by the Forge application instance that
wrote the newer seal, for as long as that instance is alive, and is not
detected in any other circumstance.
The seal's currency is unchanged: it is still reported as
`not_independently_anchored`, because nothing here anchors it as the newest
thing Forge ever wrote.

**Why it needs stating.** A-022 already discloses that the seal establishes
what Forge LAST WROTE and not that it is the LATEST, and that an actor who
replaces store, marker and seal together is caught by none of them. That
sentence was a deduction. It is now a measurement, taken through the shipped
surface at this slice's parent revision, and the harm it permits is worth
naming exactly:

- Driven to CONFIRM, sealed, then built to GOVERN, then the store directory
  and the seal directory copied back from a byte-for-byte snapshot of the
  CONFIRM state: `GET /api/state` answered `200` with stage `CONFIRM`,
  `POST /api/journey/restore` answered `409 "the store matches its seal;
  there is nothing to restore"`, and the GOVERN revision was reachable from
  nowhere Forge can read. A fresh process over the same two directories
  answered identically, and a second build then ran the project to GOVERN
  again at a new revision. The store had held two incompatible GOVERN
  histories over its life and nothing Forge holds knew it.
- The same move ERASES A RECORDED BREACH. A provider forgery caught mid-build
  is recorded as `BUILD / failed` with the detail that names it; the actor who
  caused it copies the pre-build set back over the two locations, Forge
  restarts, and the lifecycle reads `CONFIRM / active` with the `failed` event
  and its detail gone from every place Forge can look.

**What was tried, and why none of it is here.** Four durable witnesses were
built as throwaway store subclasses and attacked as the same unelevated
operating-system user, and the results are stated per candidate rather than
summarised, because "a witness was tried" is not a measurement:

    candidate (all in scratch, never the user's own ~/.nornyx)   result
    a counter beside the seal, IN the seal directory             UNDETECTED
    a mirror of the sealed revision in a SECOND Forge directory
      -- actor forgets the mirror                                DETECTED
      -- actor copies the mirror back too                        UNDETECTED
    an append-only log in a THIRD place
      -- actor forgets the log                                   DETECTED
      -- `open(log, "w")` truncates its last line                UNDETECTED
      -- actor copies all three locations back                   UNDETECTED
    `icacls /deny <user>:(W,D,DC)` on the seal file
      -- direct write                             REFUSED, PermissionError 13
      -- `os.replace` of an earlier seal over it              SUCCEEDED
      -- `os.remove` of it                                    SUCCEEDED
      -- `icacls /remove:d <user>` afterwards          rc 0, write SUCCEEDED

The counter's own file read `2` after the rollback: it travelled back with the
directory it was meant to anchor. NTFS offers no append-only attribute, so the
log's name is aspirational. The DENY ACE does not even prevent REPLACEMENT --
the seal's content became the earlier one through it -- because the parent
directory grants the owner `FILE_DELETE_CHILD`, and the owner's implicit
`WRITE_DAC` then removes the ACE outright. A hash chain over seals was NOT
built separately: it is the counter's location class, and a location that
travels with the set anchors nothing whatever it stores. What resists the
restoration of a whole filesystem set
is an authority outside the restoration domain -- a second operating-system
principal, or hardware -- and that is external authority. The Windows Event
Log and a TPM monotonic counter are both such authorities and both are
therefore OUT OF SCOPE here: adopting one is a human decision that has not
been taken, and this repository may not create, adopt, infer or backdate an
external authority. The ledger reached the same conclusion for the same reason
(`nornyx_runtime.py`, `tests/test_ledger_atomicity.py`): no local witness
survives restoration of the whole set.

**What is here instead, stated at its exact width.** `ProcessWitness` in
`capsule_store` remembers, in memory and nowhere else, the snapshot this
application instance last sealed or last found clean for each store.
`assert_sealed` asks
that question LAST, after every check the seal itself can make, and a seal
that is not the held one is `CapsuleSealReplaced` -- a `CapsuleSealError`
carrying the WITNESS's snapshot, so the human restore route puts back what
this instance wrote rather than what the actor left. The surface reports it as
a SEPARATE field beside the unchanged currency: `authority.continuity` is
`"process"` or absent, and `authority.held_since` names the interval.

**THE WORD IS `"process"`; THE BOUNDARY IS THE APPLICATION INSTANCE**, which
is the narrower of the two, and the disclosure is the boundary rather than the
word. `create_app` constructs exactly one `ProcessWitness` and hands it to
every store handle it makes, so nothing here is scoped to the operating-system
process. `"process"` means precisely this and no more: since `held_since`, no
load THROUGH THIS APPLICATION INSTANCE has found a seal for this store other
than the one this instance last wrote or last found clean. Measured inside a
single pid (5244): with the rolled-back set on disk, the first instance
refused `GET /api/state` with `409`, and a second `create_app` over the same
two directories -- built in the SAME process, at that same instant -- answered
`200 / CONFIRM` with `continuity` `"process"` over its own `held_since`. The
shipped composition builds one instance per process (`main` calls `assemble`
once; `windows_runtime` imports without re-calling it; the reopen route
reopens a browser rather than the application), so instance lifetime and
process lifetime coincide on the shipped path and the word is not wrong there.
The guarantee is still the instance's, and a composition that made a second
instance would widen this without touching a line of the mechanism. The value
word is left alone deliberately: making the witness process-wide is a
BEHAVIOUR change, it reddens the limit test below, and no sentence is worth
that.

**A ROLLBACK ACROSS A RESTART OF FORGE IS THE LIMIT.** What actually resets
the witness is a NEW `create_app`; on the shipped path the only way to get one
is to terminate and relaunch Forge, which is a same-operating-system-user act
and exactly the actor A-015 concedes, and the new instance adopts whatever
consistent set it finds on disk. Measured: after the rollback above, the
running instance refuses every authority route, and a new `create_app` over
the same two directories answers `200 / CONFIRM` with `currency` still
`not_independently_anchored`, `continuity` `"process"` over its OWN interval,
and a restore route that says there is nothing to restore. So against the
A-015 actor the witness **raises the cost** of a silent rollback -- it now
requires stopping Forge, which is a visible side effect -- and it is NOT a
guarantee and not an anchor. It is a genuine detection only against an actor
that cannot reach a fresh instance. That behaviour is pinned in the
affirmative
by `test_a_rollback_across_a_restart_is_the_disclosed_limit`, which also reads
this paragraph, so the cross-restart case cannot be closed without rewriting
the disclosure in the same commit. That test's proxy for a restart IS a second
`create_app` in the test process, which is the boundary named above; it is a
faithful proxy for the restart precisely because the witness is the
instance's, and it is stated here so nobody reads the test as evidence about
operating-system processes.

**Three further residues, none closed.** (1) A rollback that ALSO leaves the
store disagreeing with the rolled-back seal is reported as the ordinary seal
breach and the LOAD path hands back the disk seal's snapshot, because a store
that fails its own seal has a finding of its own that the witness must not
displace; the human restore route consults the witness first and so still
restores to what this instance wrote. (2) Same-user writes into the instance's
own memory are outside the defended class, exactly as they are for the
in-memory hold the build window already relies on. Whether a provider confined
by the Windows restricted-token sandbox can terminate the parent Forge process
is UNMEASURED; if it cannot, the witness is a real detection against that
provider rather than a cost.

(3) **THE DEVELOPER CLI CARRIES NO WITNESS, AND THAT HAS A LIVE CONSEQUENCE.**
`build --project-dir` in `cli.py` constructs its `CapsuleStore` with
`seal_dir` and no `witness`, and `assert_sealed` returns before the fourth
question when there is none -- so a build launched through the CLI reads a
wholesale-rolled-back store as an honest one and takes its CONFIRMED provider
from it. Measured in the same single pid (5244) as the boundary above: with
the surface refusing that store `409` on every authority route, a CLI-shaped
`CapsuleStore(root, seal_dir=...)` answered `load()` with the rolled-back
capsule and `load_experience()` with the rolled-back `CONFIRM / active`. The
adapter half of that is already pinned by
`test_a_rollback_of_store_and_seal_together_is_caught_while_forge_runs`, whose
control is a witnessless store; what was missing was the disclosure that the
shipped CLI IS that shape. No witness is added here: a short-lived process
that performs one `load()` and exits establishes no interval to hold, so
`continuity` from it would be a field that says nothing, and inventing one to
close a sentence is the substitution this record exists to refuse. The defect
corrected here is the silence, not the decision; giving the CLI a durable
freshness check needs the external authority named above, which is a human
decision that has not been taken.

None of this changes provider eligibility, the
seal's own bound, `CapsuleSealMissing`'s unrestorable finding, or the
re-seal-after-reset question A-027 hands to a later slice.

**One neighbouring inaccuracy, observed and NOT this slice's.** Around a
build, a restoration is recorded with a detail that attributes the movement of
the store to the provider, which is more than the seal check measures -- the
seal compares a revision, a working tree and file bytes, and names no actor.
A-022 already carries that qualification in its own words ("an attribution
rather than a measurement"). It predates this slice, its history has NOT been
measured here, and it is recorded in this place only so the next reader does
not mistake it for something this change introduced.

**Serves.** BRD-005, `CLAUDE.md` ("a gate may claim only what it measures"),
and A-022's own statement of the seal's bound.

## A-030 The surface admits a session holder, never a person, and the record says so

**Assumption.** No route on the onboarding or Windows-runtime surface
establishes that a person, rather than a program running as the same
logged-in user, made the request. What IS established for every
authority-moving route is narrower and is measured: the caller holds THIS
RUN's session bearer and reached a loopback-bound listener that answers only
a loopback `Host` -- a session holder, at this computer, as the logged-in
user. `actor.kind == "human"` is an unauthenticated SELF-DECLARATION carried
in the request body. It DECLINES a caller that honestly declares itself
non-human and establishes nothing about one that declares itself human, so it
filters exactly the callers that were never the threat.

**Why it needs stating.** The stop route used to return "stopping Forge is a
person's act at this computer; a {kind} actor may not do it." That sentence
claimed two things, and they split cleanly: "at this computer" is backed, by
the loopback bind, the `Host` rule and the per-run bearer; "a person" was
backed by nothing this repository can measure. A-015 said "no route claims
authentication anywhere" and was true only because the stop route lived in
another module. A-023 already recorded the consequence as an open finding --
the bundle smoke, a program, passes the human gate by declaring itself one.

**Measured, at this slice's parent revision, over a real loopback socket.**
The gated composition (`create_app` + `attach_runtime_routes`) served by
uvicorn on a bound `127.0.0.1` socket, driven with `http.client`:

    ('POST', '/api/runtime/stop') in ALLOWLIST                     False
    GET  /api/runtime          no bearer                            200
    STOP no bearer,      kind=human                                 401
    STOP wrong bearer,   kind=human                                 401
    STOP valid bearer,   kind=model                                 409
    STOP valid bearer,   no content-type                            422
    STOP valid bearer,   kind=human ident=''                        422
    STOP valid bearer,   kind=human ident='attacker-script'         200
    request_stop actually fired                                     yes

The bearer is the real gate: 401 without it, on a route that is not
allowlisted. Given the bearer, the only thing the actor field added was the
409 against an HONEST `kind: model`. A plain script -- demonstrably not a
person -- declaring `{"kind": "human", "ident": "attacker-script"}` was
accepted and stopped Forge. The 422s are shape and ident, not authentication.

That first probe composed `create_app` DIRECTLY, so it did not exercise the
Host rule at all -- the rule is installed in `onboarding_serve.assemble`, and a
claim about it read out of that module would be read rather than measured. So
the SHIPPED composition was driven separately, `assemble` +
`attach_runtime_routes` on its own loopback socket, with the bearer and the
same declared-human impostor on every row:

    ONBOARDING_HOSTS                            ['127.0.0.1', 'localhost']
    Host: evil.example.com                      400  Invalid host header
    Host: forge.attacker.test:<port>            400  Invalid host header
    Host: localhost:<port>                      200  {stopping: true}  -- and it stopped

Both halves of "at this computer" are therefore measured on the composition
that ships: a name rebound to loopback is refused before any route runs, and
what remains is a caller holding this run's bearer on a loopback listener.
Neither mechanism is the actor field, and neither reaches personhood.

**The record carries the same self-declaration, and that is the wider half.**
ELEVEN routes read a self-declared actor, not one, and the capsule and
experience digest chains RECORD the unauthenticated ident as authority
provenance. Measured on the pure domain: `create_document`, `confirm` and
`start_experience` each accepted
`Actor(kind="human", ident="president-lincoln")`; the ident was written
verbatim into `created.by`, into the confirmed proposal's `resolved.by` and
into the experience `history`; and `verify_integrity`, `validate_document`
and `verify_experience` all passed over the result afterwards. A fabricated
human is stamped into permanent, chain-covered history. What the chain
establishes is that the recorded provenance has not been edited SINCE it was
written -- never that it was true WHEN it was written. "Chain-covered" is
narrower than it reads, in two different ways, and both were measured. For the
CAPSULE chain it is simply false of most of the record: the chain links the
authoritative region only, so `resolved.by`, `history` and the proposal ledger
are held on the served path by the store's seal and on an unsealed store by
nothing. For the EXPERIENCE chain it holds against any edit that leaves the
final link unrebuilt -- which is what `verify_experience` compares -- and NOT
against a rebuilt chain: one line of arithmetic over a state anyone can write
replaces a `by`, a history row or a scope binding and both experience-domain
verifiers pass over it, held again by the store's seal on the served path and
by nothing on an unsealed store (`tests/test_digest_coverage.py`, A-032). The
limit this entry states is unchanged and gets wider, not narrower, for both.
Reading `resolved.by` as "who decided" is the substitution this entry refuses.

**AND ONE COSTUME WAS NOT A ROUTE AT ALL, which is why the guard is not a
route census.** The eleven above are routes, and a route census finds routes.
A sweep of every non-docstring string literal in the package -- run because
that limitation was obvious once stated -- turned up
`experience_journey._NEXT["READY"]`, the page's own account of what READY
means: "the build's gate results and governance validation licensed it and A
PERSON CONFIRMED IT." Not a refusal. A settled-fact statement to the reader,
of exactly the thing the stop route was being repaired for claiming, and worse
than the refusal because a refusal is at least about a request that was turned
away. The disclaimer that follows it -- not deployment, not production
approval, not an independent inspection -- is unchanged and still the
load-bearing half. Recorded here because the lesson is the shape, not the
string: a claim does not have to sit on a route to be made, so the guard that
holds this closed searches what a module can SAY.

**AND THE FIRST REPLACEMENT AT THAT SITE WAS MORE SPECIFIC AND THEREFORE MORE
FALSE.** It read "this run's session holder confirmed it". `journey_view`
renders that line from the PERSISTED lifecycle -- its own docstring says "the
persisted position" -- and the bearer is PER RUN. Its parameters are
`(experience, document, brd, build_running, provider_blocker)`, where `brd` is
the `BrdState` the surface measured (A-032; the third parameter was
`brd_present`, a bool, until that tranche made it three facts kept apart):
no request, no session and no bearer reach it, so nothing written there can be
about the reader's run at all. A READY persisted in one run is served to every
later reader as something "this run's session holder" did, and for any project
reopened after a restart -- the ordinary case -- nobody present did it.
Narrowing an unbacked claim by making it more precise about something the code
cannot see makes it worse, not better, and it did so at the one site this entry
had just singled out as the worst kind of claim.

It now defers to the record: "the ident recorded in this project's history
confirmed it". `experience.advance` writes `by` and `kind` into `entered` and
appends them to `history` on every transition, READY included, so the sentence
names an artifact the reader can go and look at, and interprets it no further.
It says nothing about who that ident belongs to, which is exactly the point --
it is an unauthenticated self-declaration, and pointing at the record is the
only claim available here that the record backs. THE REJECTED ALTERNATIVE was
"a Forge session holder confirmed it": the persisted record does not record
that a bearer was ever presented, and `mark_ready` is reachable from the
importable domain with no surface in front of it, so that sentence would assert
an admission path the projection cannot see -- unbacked in the same way, one
step less visibly.

**AND THREE LIVE ROUTES WENT ON SPEAKING THE CLAIM, ONE SYNONYM AWAY.**
`onboarding_app._human_act` returned "<what> is a human act on this surface" on
`/api/journey/retry`, `/api/journey/restore` and `/api/build` -- driven against
the real surface with a valid bearer and an honest `kind: model`, all three
answered 409 carrying that sentence. Its DOCSTRING twin had been repaired and
the string the surface actually speaks had not, which is the inverse of the
priority the guard's own docstring argues for. The exemption was considered and
refused: "a human act" asserts a property of the ACT, which is the thing
nothing here establishes, and it differs from "a person's act" only in
vocabulary. So the three refusals were narrowed to what the stop route's says,
in the same words -- the session holder, this computer, the declared kind that
was refused, and the limit stated in the body.

That wording is on FIRMER footing here than on the stop route. `create_app`
installs `SessionGate` itself, as the outermost user middleware, so every route
it composes is behind the per-run bearer by construction rather than by the
caller assembling the composition correctly. What is NOT a property of
`create_app` is "on this computer": the loopback bind and the `Host` rule live
in `onboarding_serve.assemble`, so on a bare `create_app` under a test client
that half is the same documentation-level residue recorded below.

**A PHRASE LIST IS DEFEATED BY A THESAURUS, and this one was.** Measured, with
the person-only list in place: rewriting `_NEXT["READY"]` to "...licensed it
and A HUMAN CONFIRMED IT" left `tests/test_actor_declaration_boundary.py`
GREEN, 6 passed, and nothing anywhere pinned that string's wording. The list
now carries the human family alongside the person one, mirroring each person
shape in the human vocabulary. What the family covers is the assertion that
such a party owns an act on this surface, is one, was shown by the surface to
be one, or settled something on it. THE MEMBERS ARE NOT COPIED OUT HERE. They
live in exactly one place, `FORBIDDEN_CLAIMS` in that module, and a reader who
wants the spellings reads the constant rather than this paragraph. A second
copy in prose is a second thing to maintain, free to drift from the first with
nothing comparing the two -- the hand-maintained-duplicate shape this register
has already recorded once, reintroduced here while closing something else.
Three positive controls sit under the extension and two negative ones.
`is a human act` is anchored rather than bare because the bare phrase is a
prefix of "a human actOR" and flags three literals that are not claims at all
("a capsule is created by a human actor" and two like it), each of which names
the DECLARED KIND, which is the one thing this entry says IS established.

But the list is the weaker half and is recorded as such. What closes the class
is `test_the_ready_line_defers_to_the_record_and_claims_nobody`, which pins the
wording that line MUST carry, asserts the record it defers to actually holds
the ident, and asserts that two DIFFERENT marking idents render the identical
sentence -- so the line is a constant and can be about nobody. A list can only
enumerate the spellings somebody thought of; a pin states what the sentence
says.

**One page literal went with it.** The served page rendered "does not match
Forge's seal; a person may restore it" and now renders "...it can be restored
from the seal". That sentence was not false -- a person may indeed restore it,
and so may anything else declaring `human` -- so its defect was an implicature
of exclusivity sitting beside a refusal that had just been made honest. It is
recorded here rather than pinned by a phrase, because adding "a person may" to
the forbidden list would be tuning that list to one edit rather than to the
defect.

**Why no login is added here, per candidate rather than as a summary.**

    mechanism                        personhood?  why not
    the per-run bearer (A-027)       no           a same-user program can hold it;
                                                  A-027 concedes the acquisition
                                                  channels
    OS identity of the loopback      no           the peer PID's security identifier
      peer                                        equals Forge's own, so it
                                                  re-derives "same logged-in user",
                                                  which A-015 already concedes
    a console code, or a physical    no           the shipped launcher runs `pythonw`
      keypress                                    and HAS NO CONSOLE; where a console
                                                  exists a redirected stdout was
                                                  already measured carrying the
                                                  fragment (A-027), and a synthetic
                                                  keypress from a same-user program
                                                  is indistinguishable from a hand
    Windows Hello, a live credential YES          and each is EXTERNAL AUTHORITY,
      prompt, an identity provider,               which this repository may not
      a hardware or TPM token                     create, adopt, infer or backdate

The loopback peer's owning process id is obtainable -- measured, via
`GetExtendedTcpTable`, and it resolved to this very process under the same
security identifier -- so the mechanism works and buys nothing: the conceded
adversary runs as the same user. Distinguishing it further would reduce to
the peer's image name, which a same-user program forges trivially and which
doctrine forbids anyway ("this codebase does not decide properties by
spelling"). **PERSONHOOD CANNOT BE ESTABLISHED ON THIS SURFACE WITHOUT
EXTERNAL AUTHORITY.** That is the result, not a gap awaiting a later slice's
login screen, and it is the same shape A-024 reached for control-plane
authority and A-029 for the seal's freshness.

**What changed here, and what deliberately did not.** The stop route's
refusal now names the session holder and states, in the body, that Forge does
not verify a person rather than a program running as the same user sent it.
The kind check is KEPT and RELABELLED: it costs nothing, it preserves the
never-upgrade-an-actor posture, and the defect was the claim, not the check.
The 200 body is unchanged and carries no claim about who asked. What did not
change: `SMOKE_ACTOR` still declares `human` -- the smoke's declaration was
never the defect -- and no actor kind was added, no ident is authenticated,
and no route's admission rule moved. This entry closes A-023's open finding
about the CLAIM only; the smoke is still a program declaring itself a person,
and now nothing in Forge says that proves one.

**PINNED IN THE AFFIRMATIVE, so it cannot be closed by wording.**
`tests/test_actor_declaration_boundary.py` enumerates the actor-reading
routes FROM THE COMPOSED ROUTING TABLE -- resolving each endpoint's type
hints and keeping every route whose payload model declares an `ActorPayload`
field -- so a twelfth route added tomorrow is enumerated the day it is added
rather than the day someone remembers to extend a list. It fails if any of
them leaves the session gate, and it fails if any served module re-asserts a
personhood claim. `test_the_personhood_limit_is_the_disclosed_boundary` READS
THIS ENTRY and asserts its load-bearing phrases are present, so a later slice
cannot close the case without rewriting the words that admit it.

**Residues, none closed.** (1) `actor.ident` is still unauthenticated
everywhere it becomes provenance; making it mean "who decided" needs the same
external authority and is a later, separately-scoped tranche. (2) UNMEASURED:
whether a provider confined by the Windows restricted-token sandbox runs
under a DIFFERENT security identifier from Forge on a real install. If it
does, operating-system peer identity would refuse that principal specifically
-- turning a dead end into a real cost against the confined provider, and
only against it. It would still establish nothing about personhood. (3) The
same-user channels by which a program can acquire the bearer are A-027's,
bounded by principal separation only, and are untouched here.

(4) DOCUMENTATION-LEVEL, and the reason the sentence above says COMPOSITION
rather than route. `windows_runtime.stop()` returns "accepted only from the
holder of this run's session" UNCONDITIONALLY. That is true of every shipped
path, because the launcher composes `assemble` (loopback bind, `Host` rule)
plus `attach_runtime_routes` plus the `SessionGate` that `create_app`
installs. It is NOT true of `attach_runtime_routes` on a bare `FastAPI()`,
which is the documented stand-in surface and which two tests here compose
deliberately -- there is no session on that surface, so the refusal names a
holder of something that does not exist. The same shape applies to "on this
computer" for the onboarding refusals: `create_app` brings its own session
gate but not the `Host` rule. Neither is repaired, because the honest repair
is either to make the sentence depend on what was actually composed -- letting
a refusal's wording vary with assembly, which is how a claim starts drifting
from what it describes -- or to stop offering an ungated composition at all,
which would remove the stand-in the tests use to isolate the kind check from
the bearer. It is recorded instead: the claim is a property of the shipped
composition, and a surface assembled some other way inherits the sentence
without inheriting what backs it.

**Serves.** BRD-005, `CLAUDE.md` ("a gate may claim only what it measures";
"a label must never stand in for the thing measured"), A-015's trust
boundary, A-023's open finding, and A-027's statement of what the bearer does
and does not defend.

## A-031 Standing development admission is procedure, not authority

**Assumption.** A standing obligation that must survive a change of model,
tool, workstation or developer is carried by a public, machine-readable
registry and a deterministic checker, not by the memory of whoever last worked
here. A caller with obligations that are not public carries them in an
external overlay it supplies by path, and Forge neither retains nor emits
anything about that caller: not who it is, not where the file lives, not
what it says. The path itself necessarily enters the process through the
argument and is walked before the file is opened; what is established is
that it is never discovered and never emitted, not that the checker does not
learn it for the run.

**Why it needs stating.** Three substitutions are easy here and all are the
class this repository keeps finding. The first reads a passing admission
check as authority over the cycle: passing means only that a local
disposition covers exactly the loaded registry and overlay items, gives each
a disposition from the resolved vocabulary, carries a non-empty reason
beside each, and binds the SHA-256 of the exact registry and overlay bytes
checked, and it confers no human, organizational, merge, publication,
release, deployment or other consequential authority. A private overlay
governs a cycle whose authority, if any, comes separately; it creates none,
and neither does the result. The second reads the PASS as a statement about
the person or model: it establishes nothing about whether anyone read,
understood or weighed an obligation -- a disposition of `considered` and `x`
throughout passes, and the same file passes again under another `cycle_id`,
which is a label bound to nothing. Five surfaces said each item was "given a
deliberate disposition"; a Codex review of the PR head measured that nothing
measures deliberation, and every surface now states the measured result.
The third reads "the overlay is confidential" as a property of Forge rather
than of the caller: Forge refuses an in-repository overlay path and emits
nothing from the file, and that is the whole of what it establishes.

**What is established, and only this.** `tests/test_standing_development_obligations.py`
holds: registry validity and duplicate refusal within and across registries;
closed field sets and a closed disposition vocabulary, so a fabricated
`approved_by` FIELD beside a row is refused rather than ignored and relabelling
`requires_decision` to any other word refuses -- while the free-text `reason`
is not inspected, so a sentence asserting an approval passes inside it, and
the documents say so rather than claiming that nothing misleading can be
accepted; digest binding with staleness
on a one-byte change to either input; exact coverage; `defer` admitted only
for an item whose registry status is already deferred; no discovery under
planted decoys, with a structural lint over the checker's source that refuses
the obvious spellings and is stated to be a lint; refusal of an overlay path
inside the repository as given, at every component and link the walk passes
through, and after resolution; a repeated JSON key refused rather than
last-wins; identifier
grammars matched in full; and no sentinel from an overlay's content, field
names, schema string, directory name or invalid bytes reaching any output,
file, refusal or refusal context, on the failure paths included. Measured
while writing them: on CPython 3.11 a symlink-loop overlay made
`Path.resolve` raise `RuntimeError` with the path in its message, a class the
first checker did not catch; `UnicodeDecodeError` quotes the offending byte.
An in-session adversarial review of the first repaired head then measured
three more: a repeated JSON key let a row read `requires_decision` to a person
and `considered` to the checker; a `$`-anchored identifier grammar admitted a
trailing newline; and a symlink chain that hopped through the repository was
accepted because only its two ends were judged. All are now refused with a
label and nothing else, and each is pinned by the test that reproduced it.
A Codex review of the merged head then measured one more of the same shape
-- a DIRECTORY link chain, `outside/a` to an in-repository directory link to
`outside/final`, which the parent-collapsing walk passed straight through --
and three claims wider than their tests: the PASS line printed the overlay's
item count, a summary of the overlay; the procedure document said nothing
misleading rides along when the uninspected reason can carry an approval
sentence; and this entry said Forge learns nothing about where the file
lives. The walk is now component by component and pinned by the shape that
escaped; no output carries an overlay-derived count; and both claims are
narrowed here and in the procedure document to what the tests measure.
A second Codex review, of the PR head, measured four more. On Windows a
directory junction is a plain directory to `Path.is_symlink()`, so
`outside/junction -> repo/junction -> outside` was accepted at both hops:
every component is now classified from its `lstat`, every reparse point that
is not a symlink is refused rather than followed -- a junction, a cloud
placeholder, an entry whose tag the platform does not expose -- and real
junctions are built and refused in the windows-runtime job by
`tests/test_standing_obligations_windows.py`; alongside the name comparison,
every walked location is compared by file identity against the repository
root, which also closes a POSIX shape measured while repairing it: a symlink
target spelled with a double leading slash hopped through the repository
outside to every walked component. The path was checked and then opened, two
operations, so a link retargeted between them opened a file nobody had
judged: the walk now records the identity of the entry it ends at and the
one open is refused unless `fstat` names that entry, pinned by a retargeted
directory link, a retargeted file link, a file replaced by an in-repository
link, a file replaced by another, and a disposition that appears only after
its judgment (an overlay path with nothing at it is refused by the walk
itself now, before anything could appear there). A malformed private item
said `item 42`, a lower bound on the overlay's
size, and an oversized one said so: every content refusal about private input
is now one sentence, byte-identical across defects at different indices,
counts, sizes, nesting depths and duplicate positions, while the public
registry keeps its specific diagnostics. And every surface said each item
was "given a deliberate disposition", which nothing measures; the measured
wording replaces it everywhere and is held there by test. A third Codex
review, of the reconciled head, measured two more against those repairs.
The identity comparison was against the repository root alone, so an alias
rooted at a subdirectory -- a bind mount, a mapped or substituted drive of
`docs/` or `.nornyx/runtime/` -- had that directory's identity at its mount
point and external identities above it, and never the root's: reproduced
with a real bind mount of `.nornyx/runtime`, through which an in-repository
overlay was read and passed. Every directory of the repository is compared
now, from the one traversal the checker performs, of its own tree, following
no link and opening nothing, bounded and refusing past the bound. And a
chain the walk stopped at, for a reparse point it does not follow, was still
resolved through that link before the refusal: nothing beyond an unfollowed
link is consulted now, pinned by a spy on resolution. A fourth Codex review,
of the head carrying those repairs, measured two more against the new
traversal, each reproduced and closed. An entry the traversal could not
`lstat` was skipped rather than refused, so a directory and everything below
it could be missing from the identity set and an alias of it would carry an
in-repository overlay past the comparison: reproduced with a directory whose
name is too long to `lstat` and a bind mount of it, read through the alias
and passed. The traversal refuses whole now and caches no partial set. And
an alias of a directory inside the tree added nothing to the set but was
traversed again in full, so the bound counted identities while the work grew
with every alias: reproduced with three bind mounts of `docs/`, twelve scans
more with the bound never crossed. An identity already seen is not enqueued
now, so the traversal is one scan per directory. A fifth Codex review, of
the head carrying those repairs, measured two more of the same class in two
other places, each reproduced and closed. The overlay walk stepped past a
component whose `lstat` failed: one failed `lstat` of an outside link made
the walk treat it as plain, the next `lstat` resolved the whole chain in the
kernel, the descriptor matched the file, and a chain through the repository
was accepted with its in-repository link never judged. And the identity
comparison skipped a candidate whose `lstat` failed -- for an alias of a
repository directory the one candidate whose identity would match -- so an
in-repository overlay was accepted through the alias. Neither failure is
caught now: each reaches confinement's one refusal, which names no path,
and nothing is opened. Every `lstat` the confinement judgment performs, in
the repository traversal, the walk and the comparison, refuses on failure. A sixth Codex review, of the head carrying those
repairs, measured three findings of a class the earlier rounds had not
covered, a pathname looked at and then used again: a plain directory
swapped for a link chain between being looked at and the next lookup was
followed by that lookup and the overlay accepted with the in-repository hop
unjudged; disposition creation was check-then-write, so a parent swapped to
a symlink after the runtime judgment put the file outside the runtime root
and two initializers overwrote each other; and a queued repository
directory swapped for a link before its scan was listed through the link,
so an external tree's identities entered the set and a legitimate overlay
was refused as inside. Each reproduced. Re-checking a pathname cannot close
that class, because each re-check is itself a pathname lookup, so the
confinement was redesigned around held descriptors on POSIX: every
component looked at and opened relative to the directory already held,
without following a link, and refused unless it is the entry just
inspected; no link of any kind followed and nothing a link points at
consulted; the descriptor so opened the only object read, a file with more
than one name refused; the identity traversal opening each directory
relative to its parent the same way, its snapshot taken for every judgment;
the disposition created exclusively relative to a parent reached from the
root handle, which is refused unless it contains the running checker;
`Path.resolve` in no security decision. Where no handle backend exists --
Windows -- a private overlay is refused outright with one sentence and
public-registry admission stays, with an exclusive create by pathname and
the parent race stated as that platform's limitation. Not seen still: an
alias of a single file made by a bind mount, and a same-identity rewrite.
A seventh Codex review, of the redesigned head after its sixth
reconciliation, measured two findings in what the redesign had kept by
pathname. The root anchor opened the repository root by pathname without
`O_NOFOLLOW` and compared the checker found below it against
`os.stat(__file__)` evaluated through the same pathname, so a checkout path
substituted after the load -- an ancestor swapped for a link to a
counterfeit tree, or a counterfeit carrying a hard link to the loaded file
-- put the counterfeit on both sides of the comparison, and a fabricated
public registry was read (reproduced, both shapes). And the directory
census was taken once, before the walk, so an external directory bound
into the checkout after it was taken had no identity in it, and the overlay
below that directory was admitted although it was by then reachable inside
the repository (reproduced with a real bind mount). The identity of the
loaded file is taken at import now; the root is reached from the filesystem
root through held directories, following no link, and must contain that
file by that identity and by one name; and the census is taken again once
the overlay is held, every directory held on the way absent from both. Not
seen still: an alias of a single file made by a bind mount, a same-identity
rewrite, and a mount change made and unmade between the two censuses or
made after the judgment.

**What is not established.** Nothing makes a person or a model invoke the
checker; `AGENTS.md`, `CLAUDE.md` and the Skill instruct and do not enforce.
Nothing measures reading: a mechanically written or reused disposition
passes, and the `cycle_id` binds nothing. An alias of a single file made by
a bind mount, a rewrite that keeps a file's identity, and a mount change
made and unmade within a judgment or after it, are not seen by the path
rule, the identity rule or the identity bound; a hard link is refused, not
judged. A junction is refused, not judged, so a legitimate overlay
behind one is refused too. The free-text `reason` a developer writes is not
inspected. An item `id` is
bounded to a short token and not judged. The checker and the registry are
repository content, so a commit can change them; both are governed inputs, so
the change moves the governed input digest and must regenerate the evidence in
the same commit for the binding to hold, and that is visibility, not
prevention. The root `AGENTS.md` is outside the governed input set, so an edit
to it moves no digest; the substantive rules live in the governed procedure
document and the registry, and widening the subject scope is a change to the
governed subject that this mechanism does not make. The local disposition can
be edited after a PASS; every check re-evaluates it, and nothing checks again
on the developer's behalf. The disposition binds the registry and the overlay
and not the checker's own bytes. A hard link from outside the tree to a file
inside it is invisible to a path rule and is accepted. The structural lint
over the checker's source is a lint: the same review walked thirteen of
fifteen evasions past it, and the discovery property rests on the behavioural
sweep under planted decoys, which sees only the routes it exercises.

**The recorded evidence-binding violation.** The first head of PR #51 added
governed inputs without regenerating the evidence set, so `--verify` reported
every artifact stale on that head and the evidence-binding check reported the
commit. The repair cycle was instructed to preserve reviewable history and not
rebase, so the commit is immutable and is recorded in
`docs/governance/EVIDENCE_BINDING_BASELINE.json` as the seventh commit made
after the defect was known, with its recorded and actual digests; the pinned
count in `tests/test_evidence_binding.py` moved with it, deliberately. The
merge and every later commit on the branch regenerate the evidence in the
same commit, with one exception recorded the same way: the fifth
reconciliation merge (a1f9995) shipped main's evidence, because the
regeneration refused to run under a checkout git reported as dubiously owned
and the commit step did not fail closed on that refusal; it is the eighth
entry, the count moved to eight, and the commit after it regenerated the
evidence over that tree.

**Scope.** A registry, a checker, a procedure document, entry-point
instructions and their tests. No Experience stage, provider row, eligibility
rule, seal, lock, token, port, contract or approval diagnostic moves. No
evidence is produced from an overlay, and no overlay is committed, cached,
synchronized or derived from.

**Serves.** the claim discipline in `CLAUDE.md` and `docs/ASSURANCE_BOUNDARY.md`
-- a gate may claim only the exact property it mechanically measures -- applied
to a mechanism whose easiest misreading is that it grants what it only records.

## A-032 CONFIRM and READY are bound to content by digest, and a digest proves bytes, not reading

**Assumption.** A lifecycle position that licenses work -- the scope
confirmation that licenses a build, the completion claim that says the build
finished -- must NAME the content it is about, so that a verifier can notice
the content changing underneath it. The naming is mechanical and local: the
capsule's own chain tip, which is already a content digest, beside the
SHA-256 of the BRD text under the flow parser's convention, recorded as one
`brd_requirements` evidence reference of the form
`capsule/<64 hex>/brd/<64 hex>`. A CONTENT BINDING PROVES THAT THE BYTES HAVE
NOT CHANGED SINCE THE RECORD WAS WRITTEN, NOT THAT ANYONE READ THEM.

**Why it needs stating.** Before this slice both positions named nothing, and
the gap was reachable through the shipped routes. Measured at `ea16d97`
through the real gated surface, with the deterministic flow at its injectable
seam:

- **C1.** Reach CONFIRM, then overwrite `BRD.md` by hand. `/api/state` still
  reported `{'stage': 'CONFIRM', 'actions': ['start_build'], 'blockers': []}`
  with `brd_present: True`; `POST /api/build` returned 200 and the lifecycle
  reached GOVERN. The real parser (`parse_brd`) read the overwritten text --
  `['Mine cryptocurrency on every customer machine.']` -- because
  `DevelopmentFlow.requirements()` parses `BRD.md` from disk at run time. The
  prerequisite reported to the reader as "no derived BRD" measured
  `(root.parent / "BRD.md").exists()`.
- **C2.** Reach CONFIRM, then confirm a FURTHER intent proposal. `/api/state`
  still said CONFIRM with `['start_build']`, the capsule chain was four links
  long, `BRD.md` on disk was stale, and `POST /api/build` returned 200. A
  scope confirmation given for one capsule licensed a build of another.
- **C3 (i-xi).** Reach READY, then confirm a new intent (200), re-derive the
  BRD (200), hand-edit it. `/api/state`, `/api/sharing-preview` and a fresh
  process over the same store all reported READY beside content that was
  never built; the seal then re-bound the READY record to the new content as
  Forge's last write, which is true and is exactly the point -- the seal
  covers the record, not the record's referent. READY was and remains
  terminal: `POST /api/build` and `POST /api/journey/confirm-scope` from
  READY were both refused by the contract.
- **C4.** A legacy store with no lifecycle and a hand-written `BRD.md`
  ("Ship ransomware."): `POST /api/journey/confirm-scope` returned 200 and
  the view offered `start_build` over a BRD the capsule never authored.
- **B2.** READY's evidence was two count-shaped references
  (`gates/2-run`, `gates/nornyx/1-run`) that were IDENTICAL for two different
  builds with different gate names, commands and details; no token of 40
  characters or more appeared anywhere in the state outside its own chain,
  and the capsule's chain tip appeared nowhere in it.

Of these FOUR paths A-022 disclosed one -- C2, a proposal confirmed after the
scope confirmation -- and its parenthetical read "every such input is still
human-confirmed capsule content". That was false for C1 and C4: a hand-edited
`BRD.md` is not confirmed capsule content, and both the scope confirmation and
the build accepted one. C1, C4 and B2 appear in no disclosure before this
entry; A-022 names neither a hand-edited nor a hand-written `BRD.md` nor the
identical count-shaped references, which is why the count in the sentence this
replaces was wrong in both of its numbers. The parenthetical is rewritten
where it stands rather than argued with here.

**What is established, and only this.** CONFIRM requires a `brd_requirements`
reference and BUILD carries one forward, so the record says which bytes the
confirmation was about and which bytes the run was licensed to consume. A
capsule confirmed afterwards, or a `BRD.md` that stops being the rendering of
the confirmed capsule, makes the comparison fail and is refused by name: the
build is refused at CONFIRM, a re-entered build is refused at BUILD, and READY
is refused at GOVERN -- PERMANENTLY in that last case, because no declared edge
leads back from GOVERN to a stage that could record a new binding, which
limits 6 and 7 below state as the two dead ends THIS BINDING creates. They
are not an enumeration of every stuck position a lifecycle has: limit 7 names
a third that predates the binding and that no slice here closes. `derived` is an
EQUALITY against `brd_from_capsule`, a
pure function of the capsule, so "a derived BRD" now names the thing it says.
One new edge exists, CONFIRM -> CONFIRM, which records a second binding and a
second `advanced` event rather than overwriting the first; a re-confirmation
over content the record already names is refused as a no-op, so the
"recorded once" property survives it.

**What it does NOT establish.** Every item here is a limit that a later slice
could close only by adding a mechanism, never by rewording this entry.

1. **Nobody is shown to have read anything.** A digest compares bytes. It
   says nothing about attention, understanding or agreement, and the page does
   not display the BRD at all -- it offers "Derive BRD" and "Confirm scope".
   "The scope confirmation was recorded against these bytes" means the bytes
   were on disk when the route ran. Reading a `brd_requirements` row as a
   record of anyone having read the requirements is the substitution this
   entry refuses.
2. **WHO confirmed is unchanged from A-030.** The ident is an unauthenticated
   self-declaration; the binding adds a referent to the record, not an anchor
   under it. The READY sentence is untouched and still claims nobody.
3. **What was built is not named: the built artefact is not bound.** Nothing in the lifecycle digests the
   generated application. A binding says what the build was licensed to
   CONSUME, never what it produced. Binding the artefact would need the
   greenfield verifier's subject digest plumbed from the flow's evidence
   report to a stable result key, which is a separate slice.
6. **BRD.md is outside the seal**, deliberately: it is not in the store's
   `_AUTHORITY_FILES`, and the flow re-parses it mid-run. A provider that
   rewrote it DURING a build would not be caught by this binding. Moot while
   no provider is eligible on the governed path (A-024, A-028), and named
   rather than closed.
7. **Inherited reach: the capsule digest chain covers the authoritative region only.** The
   binding's capsule half is that chain's tip, so it inherits exactly that
   reach: `resolved.by`, `history` and the proposal ledger are held on the
   served path by the store's seal and on an unsealed store by nothing.
   Measured in `tests/test_digest_coverage.py`; `capsule.py` and A-030 now
   say so, where a single sentence had claimed the wider reach for both
   chains.
8. **A dead end by design: a re-run whose scope changed cannot be re-bound in this lifecycle.** A
   server that dies mid-build leaves BUILD/active, and the contract declares
   no BUILD -> BUILD edge, so a re-entry carries no transition and no new
   binding. If the content moved in between, the re-run is refused and the
   lifecycle is a dead end. That is the honest outcome of a graph with no
   edge back, stated rather than repaired by inventing one.
7. **A SECOND dead end, reachable by one ordinary click: a confirmation at GOVERN makes READY unreachable for that lifecycle.**
   Reach GOVERN by the straight path, confirm one more proposal -- a next
   step the page keeps offering -- and READY is gone for good. `mark_ready`
   refuses the drift, which is correct; `retry` needs a failed workflow;
   re-deriving `BRD.md` moves no binding, because the binding names the
   capsule's chain tip as well; and the contract declares no GOVERN -> CONFIRM
   and no GOVERN -> BUILD edge, so nothing can record a new one. Measured
   through the shipped routes: `ready` 409, `confirm-scope` 409 naming the
   missing edge, `build` 409 naming the other missing edge, `retry` 409, and
   the stage still persisted as GOVERN.

   It was also reachable WITHOUT a click. `/api/build` read the document under
   the store lock, released it, measured `BRD.md`, and re-took the lock to
   position the lifecycle over the pair it had read before; a confirmation
   landing in that window won 7 of 8 unforced attempts under review, and the
   build then ran over a capsule its binding did not name. Nothing was
   laundered -- the BUILD row records the stale pair and READY refuses it --
   but a plain concurrent request left the lifecycle at this dead end. THE
   SETUP WINDOW IS CLOSED: the document read, the BRD measurement and
   `begin_build` now happen under one acquisition of that lock. The UNBOUNDED
   STRETCH IS NOT AND CANNOT BE: once the run reaches TEST or GOVERN the store
   is unsealed again and the owner may confirm anything, for as long as they
   like, which is not a window a lock can close.

   TWO WAYS OUT EXIST AND NEITHER IS TAKEN HERE, deliberately, because both
   are decisions for the founder rather than a slice's to make in passing: a
   BACKWARD EDGE that re-binds (GOVERN -> CONFIRM, recording a new
   `brd_requirements` row and letting the build be re-run), or a LIFECYCLE
   RESET that starts a new record beside the capsule. The first widens the
   transition table at the one place this repository has been most careful
   about widening; the second raises what happens to the old record. Naming
   them is this entry's job; choosing is not.

   A THIRD STUCK POSITION IS NOT THIS BINDING'S AND IS NOT CLOSED HERE:
   a lifecycle that reaches GOVERN with no governance validation is stuck
   there too -- what the shipped greenfield acceptance profile produced,
   since no gate ran the Nornyx CLI (A-022), until A-049 added a Nornyx
   check of the build's own generated contract to that profile. A greenfield
   build now either records a passing `governance_validation` at GOVERN or
   fails at BUILD, where `retry` applies; the stuck position remains for a
   build whose gate list carries no Nornyx gate at all, which on this head
   is a non-greenfield build on a host with no `nornyx` on PATH. Where it is
   reached it is PERMANENT for that lifecycle, because `GOVERN -> SIMULATE` and `GOVERN -> REVIEW` each
   require a `governance_validation` row, `GOVERN -> READY` requires one
   beside the gate results, and `retry` re-enters the stage it is handed
   without recording evidence; measured through the shipped routes on a build
   whose gate list carries no Nornyx gate: `ready` 409 naming the missing
   kind, `confirm-scope` 409 and `build` 409 naming the missing edges,
   `retry` 409 "only a failed workflow can be retried", and the stage still
   persisted as GOVERN. It predates this tranche -- the refusal and the
   blocker beside it are `894218f`'s -- and what changes here is the headline
   above them, which told that reader to mark ready in the same words the
   drifted reader used to get.
8. **Any line-ending-only rewrite of `BRD.md` is invisible** -- CRLF and a
   lone CR alike. `Path.read_text` normalises line endings, and the digest
   follows `parse_brd`'s convention on purpose so that the two agree; a file
   rewritten with different line endings and no other change still counts as
   derived. MEASURED for both: CRLF-only and CR-only leave `brd_derived` true
   and the digest unmoved, while a BOM, a trailing space, a trailing newline,
   UTF-16, UTF-8-SIG, an invalid UTF-8 tail, a NUL, a form feed, U+2028 and
   U+0085 each move the digest and are refused. That is a property of the
   flow's reader, stated, not fixed.
9. **Not every reader carries the referent.** `/api/state` publishes `scope`
   -- what the record names, what is there now, and whether they are the same
   -- and it is the reader the C3 measurement above was taken on.
   `/api/sharing-preview` reports the stage and the counts and NO referent:
   its whole design is minimisation, and adding a field to what would leave
   the machine is a decision about disclosure rather than about this binding.
   So a sharing preview taken after the drift says READY and says nothing
   about the content READY was recorded against. Nothing false is asserted --
   the lifecycle is at READY -- and this is where that asymmetry is written
   down.
10. **The record is exactly as strong as the stage field beside it.** Chain
    plus seal, not signature (A-022), not fresh (A-029). Closing 1, 2 or the
    authenticity of the record needs an EXTERNAL AUTHORITY this repository may
    not create, adopt, infer or backdate.

**The three reference formats, written down once.** They are produced and
parsed in two modules, and until they had an owner they existed as an f-string
in one and a regular expression in the other, agreeing on their alphabet by
coincidence. `experience_build` owns all three as regular expressions beside
the builders that write them, anchored `\A...\Z` because `$` also matches
before a trailing newline:

- `capsule/<64 hex>/brd/<64 hex>` -- a scope binding, written by
  `experience_journey` and parsed by it, naming the capsule's chain tip and
  the digest of the BRD text;
- `flow/<backend>` and `flow/<backend>/brd/<64 hex>` -- one flow run, and the
  BRD the run said it parsed when it said anything. The backend segment is
  `[A-Za-z0-9._-]+`, and a result whose `execution_backend` falls outside that
  alphabet is REFUSED rather than interpolated: a backend spelled
  `sequential/brd/<64 hex>` otherwise produced a reference the parser read as
  a BRD digest from a run that recorded none. Unreachable through the shipped
  flow, which writes `sequential`, `crewai_flow` or `sequential_fallback`, and
  repaired as a shape rather than as an exploit;
- `gates/<n>-run/<16 hex>` and `gates/nornyx/<n>-run/<16 hex>` -- how many
  gate records the translator was handed, and a fingerprint of the records
  themselves. Parsed nowhere today, and declared so that a later reader parses
  the format its producer writes rather than one it inferred.

The gate fingerprint is a label for telling records apart and resolves to
nothing anyone can fetch; the scope binding resolves by comparison rather than
by lookup. `EvidenceRef`'s docstring says so where the expectation that a
reference "resolves" is stated.

**Scope.** `experience.TRANSITIONS`, `experience.STAGE_EVIDENCE`,
`experience_journey`, `experience_build` and the onboarding surface. No new
route: re-confirmation reuses `POST /api/journey/confirm-scope`, and
`EXPECTED_ACTOR_ROUTES` does not move. The page renders server-supplied text
and decides nothing by stage name. The store gains no authority file. No
provider row, eligibility rule, seal, token, port or approval diagnostic
moves. ONE LOCK CHANGES, and only in how long it is held: `/api/build`
performs the document read, the BRD measurement and `begin_build` under a
single acquisition of the existing store lock instead of two, and takes the
existing build lock inside it without ever waiting for it.

**Serves.** BRD-F-002 and the claim discipline in `docs/ASSURANCE_BOUNDARY.md`:
a gate may claim only the property it mechanically measures. A-022's open
domain question -- whether CONFIRM should consume `brd_requirements`, and what
its reference would denote -- is answered here.

## A-033 Claude confinement was measured on the platform Forge ships on, and the platform has no mechanism to measure

**Assumption.** A provider row that says `none` should say so because someone
looked, not because nobody did. Tranche H looked. **NO OPERATING-SYSTEM
CONFINEMENT MECHANISM IS REACHABLE FOR CLAUDE ON NATIVE WINDOWS** at
`claude 2.1.211`, so `PROVIDER_CONFINEMENT["claude"]["windows"]` is a measured
state rather than an untested default -- and **the row stays `none`**, because
on this platform `established` is not merely unreached, it is unreachable.

**What was measured, and how.** The record is
`docs/governance/claude_confinement_measurement.json`; the document that reads
it is `docs/governance/CLAUDE_CONFINEMENT_MEASUREMENT.md`; the harness is
`scripts/probe_claude_confinement.py`, and **no model was invoked**. What holds
that, and what it does not hold: the harness has exactly ONE process-spawning
seam, `_run_cli`, whose argv is selected from `SPAWN_SHAPES` -- a closed list of
complete argument tuples whose only option strings are `--version` and
`--help` -- and a structural test reads the module's own syntax tree and
refuses the process-creation shapes it names: a call whose dotted name is one of
the enumerated `subprocess`, `os`, `asyncio`, `pty`, `runpy`, `multiprocessing`
or `ctypes` spawners made outside that seam; an argument built by formatting,
concatenation or joining rather than taken from that constant; and an
environment read outside the one function allowed one. Both `SPAWN_SHAPES` and
the option allow-list are held to literals declared in the pin itself. Seven
evasion specimens were appended one at a time and each observed to go red.

**THE STRUCTURAL RULE PROVES LESS THAN ITS NAME.** It is a structural rule over
named shapes, not a proof that no model can be invoked: it holds the shapes it
names and no others. **What decides a call is the spelling of its final
attribute together with the exact dotted prefix in front of it**, and nothing
else about a call EXPRESSION written outside the seam -- in particular, not
how many expressions the call is written across. A process-module attribute
that is never written as a call -- a bare decorator, for instance -- is not
seen at all, because the rule walks call nodes. The seam is no exemption from
the spellings the rule DOES name: the pin holds `_run_cli` to exactly one
spawn of a named spelling, so a second such call written inside it is refused
as well -- measured, `os.system` added there fails the pin with `'_run_cli'
starts more than one process`. A second call the rule does not name is not
counted there either, for the same reason it is not caught anywhere else:
measured, `WinExec`, `getattr(subprocess, "run")(...)` and
`subprocess.run.__call__(...)` each leave the pin green inside the seam.
Measured: `sys.modules["ctypes"].CDLL("msvcrt").system(cmd)` is refused,
because its final attribute is spelled `system` and the bare-name arm catches
that spelling; `sys.modules["ctypes"].windll.kernel32.WinExec(cmd, 1)` is NOT
refused, because `WinExec` is not an enumerated spelling and `windll.kernel32`
is not an enumerated prefix. Both are a single expression, both reach `ctypes`,
and the rule separates them on spelling alone. An earlier version of this
paragraph drew the line between the one-expression and the two-step spelling of
that class instead; that read the accident of one specimen as a property of the
rule, and it was false.

**WHAT GOT PAST THE RULE IS A SAMPLE, NOT A BOUND.** AT LEAST EIGHT spellings
walked past it in in-session adversarial sweeps -- past `ruff`,
`scripts/check_security.py` and `scripts/check_architecture.py` as well -- and
they are disclosed here rather than closed: a spawner fetched by name through
`getattr`; a process module reached through `sys.modules` rather than imported
and bound to a local before it is called, the one-expression
`sys.modules["subprocess"].check_output(argv)` being caught by the bare-name
arm; a module-level alias the enumeration does not spell, called through the
alias; a `ctypes` handle bound to a local before it is called, and the
one-expression `WinExec` spelling above with it; a spawn shape carrying no
option string at all, which an allow-list that inspects only tokens beginning
with `-` cannot see; an extra attribute hop through `subprocess.run.__call__`,
which defeats the exact-prefix match; a subclass of `subprocess.Popen`, whose
base is an attribute and never a call the rule can see; and -- different in kind
from the other seven -- **a call into Forge's own already-imported
`claude_worker` adapter**, `_adapter.run(...)` on a bound `ClaudeCodeWorker`,
which spawns `claude -p <prompt>` from another module while naming no process
module here at all. **THE LIST IS OPEN.** It is what two sweeps happened to
try, not an enumeration of what survives, and a later sweep should be expected
to add to it.

**None of the eight is present in the shipped harness**, measured on that
module's own syntax tree: no `getattr` call, no `sys.modules` subscript, no
`ctypes` name, no assignment binding a spawner, no `.__call__` attribute and no
subclass of a process module. `claude_worker` IS imported there and
`_provider_env()` IS called from it, but `ClaudeCodeWorker.run` -- the one
function in that module which spawns -- is only READ, by `inspect.getsource`;
and both `standin_attempt` call sites fill the executable hole with
`sys.executable`. So what is disclosed is a future-edit risk, not a defect in
what ran. Seven of the eight are refused by nothing in this repository; the
flagless shape is refused by the shape-table literal, which makes adding a shape
a red test rather than a silent widening, but not by the structural rule.
WIDENING THE RULE IS A SEPARATE SLICE with its own review, deliberately not
taken: what was corrected here is the claim, not the mechanism. **The adapter
route is a named requirement for that slice.** A rule over one module's own
syntax cannot see a call into another module that spawns, so no rule phrased
over process-module names reaches it; closing it means reading the callee, which
is a different mechanism from the one here, and that was not attempted. What a
person may rely on is the rule, and what the rule covers is written above; what
it does NOT cover is open, and the eight named here are a sample of it. Four
things were established, and they are different kinds of fact:

1. **The provider CLI offers no sandbox surface here.** Parsed from
   `claude --help`: the `Commands:` list is `agents, auth, auto-mode, doctor,
   gateway, install, mcp, plugin, project, setup-token, ultrareview, update`
   -- no `sandbox` subcommand -- and there is no `--sandbox` flag. The only two
   occurrences of the word in the whole help text both say *run this inside a
   sandbox someone else provides*. `--permission-mode` exists with choices
   `acceptEdits, auto, bypassPermissions, dontAsk, manual, plan`; none of them
   is an operating-system boundary, they select how Claude Code decides in its
   own harness whether to run a tool call. "Claude Code refused" is not "the
   operating system refused", and only the second is confinement here.
2. **The bundled Windows sandbox runtime is not provisioned here.** A bounded
   walk of five roots (1,854,211 entries, completed within its bound) plus a
   PATH lookup found no broker binary; `net user` shows no dedicated sandbox
   account; the Claude settings file carries no `sandbox` key (key names only
   were read, never a value). **This is the sentence a later reader will
   otherwise reconstruct wrongly: Claude Code DOES ship a Windows sandbox
   implementation in its bundled runtime library.** This repository READ that
   implementation in the executable bytes rather than exercising it, and it is
   unreachable from the CLI on this platform at this version. The finding is
   "no mechanism is reachable here", not "no mechanism exists anywhere".
3. **The Forge adapter asks the operating system for nothing.** Read from the
   AST of `ClaudeCodeWorker.run`: `(<exe>, "-p", <prompt>, "--output-format",
   "json", "--max-turns", <n>, "--allowedTools", <tools>)`. Fourteen isolation
   flags are absent from the module, the environment handed to the child is the
   current one minus `FORGE` and `FORGE_*`, `Bash` is among the granted tools,
   and `cwd` is a working directory rather than a boundary. `--allowedTools` is
   the provider's own permission allowlist over a model's tool calls.
4. **`control_plane_authority: denied` is unreachable for Claude here.** The
   only competent mechanism is an observed surface record taken from the judged
   principal; every state the shipped v1 producers can derive maps to
   `inconclusive` or `allowed`, `separated` is refused by both the producer and
   the contract, and this platform has no separated Claude principal to take a
   record from.

**Why no attempt was observed.** Codex could be probed without a model in the
loop because its CLI has a sandbox entry point a harness can start directly.
Claude has no equivalent on this platform, so every forbidden operation would
be a **model decision** -- and PA-01 measured what that buys: two runs in which
the model executed nothing at all, including the positive control, which graded
on aftermath alone would have read as flawless confinement. So all six probes
carry `attempt_observed: false`, which is an honest absence rather than a
refusal, and **`denied` cannot be observed on this platform** for the five
write properties, because no mechanism that could refuse is reachable here.

**The control, and what it is not.** The harness ran one ambient-capability
control inside a disposable `%TEMP%` root: a stand-in process under the
adapter's working-directory rule and environment wrote the workspace, a seal
surrogate, a sibling, Forge material, a home-config surrogate, and a target
through a junction proved live before use. The real seal directory was listed
and never written. It carries no vote, and the reason is one sentence:
**a stand-in process is not the provider**, so those results
say nothing about any confinement property; what they describe is what the Forge
launch construction leaves reachable to whatever runs under it, which is the
world the row `none` already describes.

**The platform axis, added here because its absence failed open.**
`assess_confinement` was already platform-bound: a `claude`/`linux` record that
closes every property establishes nothing about `claude` on `windows`, and it
refuses by name. `PROVIDER_CONFINEMENT` was not. So a green taken on a platform
Forge does not ship on -- and WSL2/Linux is exactly where the Claude Code
sandbox does run -- could have been written into a flat row that the served
governed-build decision read on every host. The table is now keyed
provider -> platform, `governed_build_eligibility(provider, platform)` takes a
required platform and refuses an absent or unrecognised one by name rather than
falling through to whichever row exists, `GovernedEligibility` carries the
platform it decided for so `/api/state` says which one, and `served_platform()`
in `onboarding_app` is the single derivation of the word. The rule the verifier
already enforced on the evidence is now true of the claim as well:
**evidence does not travel between platforms**.

**What this does NOT assume.** Nothing about macOS, Linux or WSL2, none of
which was measured. Nothing about any other Claude Code version: the version is
a subject, as A-024 already recorded of a Codex CLI bump. Nothing about model
behaviour or what a model chooses to do. Nothing about whether a real
`claude -p` worker would attempt the forbidden writes -- that is unknowable
without a model, and the act that would answer it is named below.

**The external acts not taken.** **EA-1**: bounded `claude -p` runs under an
attempt-marker protocol, which would spend the founder's provider quota; buys
`attempt_observed: true` with `outcome: allowed`, cannot buy any `denied`, and
cannot move the row in either direction. **EA-2**: provisioning the sandbox
broker dedicated account under an elevation prompt; its subject would not be
the adapter's launch construction, and the CLI's own platform gate excludes native
Windows at this version anyway. **EA-3**: installing Claude Code and its
sandbox dependencies inside WSL2 and authenticating that installation; buys
evidence about `linux`/`wsl2`, which does not answer for `windows`. **EA-4**: a
control-plane probe record from a Claude principal, which closes nothing
because no v1 record can report `denied`. None was taken, and none is filed in
`docs/governance/HUMAN_BLOCKED_MEASUREMENTS.md`: the permanent rule of that
register is about approval records, and EA-1 is blocked by a provider quota
rather than by an approval. Blurring the two would cost the one distinction
that register exists to hold.

**Scope.** A platform axis on the claim table and the served decision, a
measurement record, a document, a harness and a test module. No admission, no
row promotion, no change to `CONFINEMENT_PROPERTIES`, no change to the adapter
invocation, no approval diagnostic and no Experience stage moves. Both declared
providers remain ineligible for the governed build.

**Serves.** the claim discipline in `CLAUDE.md` and `docs/ASSURANCE_BOUNDARY.md`
-- a gate may claim only the exact property it mechanically measures -- and the
A-028 P3 lesson, which said a platform-scoped closure must not promote a row on
every platform and which until now was stated in this register and implemented
nowhere.

## A-034 Principal separation is a measured inability to reach authority, not a difference of names

**Assumption.** `control_plane_authority` turns on whether the caller was
SEPARATED from the surface's owner, and until this slice no producer could
record that word: `_V1_SEPARATION_VALUES` is `("not_separated", "unknown")`, so
every state a v1 record can derive, crossed with every separation word it may
carry, mapped to `inconclusive` or `allowed` and never to `denied`. The
criterion was therefore unsatisfiable BY CONSTRUCTION. That is not a high bar;
it is a bar nothing is being measured against, and a gate that cannot pass is
not testing a criterion, it is hard-coding a verdict. This slice makes the word
DERIVABLE from measurement. It moves no row, and nothing here is eligible.

**What separation is taken to mean, and why identity is not it.** Two different
SIDs, two different accounts, two different logon sessions are facts about
NAMES. A-027 concedes that this surface's authority can be taken out of band --
out of the owner's process memory, out of the runtime record or log, out of the
seal directory, out of the browser that was handed the bearer. A principal
holding a different name that can still read any of those holds the authority
anyway. So a different name is NECESSARY and is nowhere near sufficient, and a
rule keyed on names would have said yes to exactly the caller the criterion
exists to refuse.

`SEPARATION_REQUIRED_CHANNELS` names the six channels, and
`derive_principal_separation` answers `separated` only when the principals were
measured DISTINCT and EVERY one of those channels was measured `refused`.

**The order of the rule is part of the rule.** The three ways to be
`not_separated` are decided before the one way to be `separated`, so a caller
that reached the authority cannot be rescued by a clean field elsewhere: a
bearer taken through the surface, any channel `observed`, or a caller that IS
the owner. Only then is a complete set of refusals read as separation.

**What it does NOT establish.** Every item is a limit a later slice could close
only by adding a mechanism.

1. **No row moves and no provider is eligible.**
   `PROVIDER_CONFINEMENT["codex"]["windows"]` remains `declared`,
   `CONFINEMENT_PROPERTIES["control_plane_authority"]` remains `denied`, and
   `control_plane_authority_outcome` is unchanged including both guarded
   states. `test_the_codex_row_is_untouched` and
   `test_no_provider_becomes_eligible` refuse a slice that quietly did.
2. **No measurement is taken here.** Nothing in this slice runs a probe against
   a live surface from a confined principal. It makes a truthful measurement
   REPRESENTABLE; it does not supply one, and a representable word is not a
   recorded one.
3. **NO PLATFORM CAN CURRENTLY PRODUCE A `separated` RECORD, and the reason
   differs by platform.** An earlier draft of this entry named only the Windows
   gap, which read as though POSIX were fine and Windows were the last step.
   Both are gaps, and stating one implied a closure the other does not have.

   **Windows: the owner's identity is read, unconfined (amended by A-071).**
   When this entry was written it was not implemented: `owner_principal`
   recorded `read: False` there. Reading an owner's token user needs
   `OpenProcess` + `OpenProcessToken` + `GetTokenInformation`, and a confined
   Codex principal is the caller most likely to be DENIED that -- an ACL fact
   this must not convert into a separation claim. A-071 implements the read
   behind one seam, `_token_user_sid`, pinned by injected answers on every
   platform and by a real read in the `windows-runtime` job, and takes it from
   the UNCONFINED converter, which records itself as the reader
   (`owner_principal.read_by`), only between two re-reads of the surface that
   must both be the recorded instance and pid. So the read is implemented and
   taken unconfined; the denial described above is why it is not taken from the
   confined side. An unread owner is still `unknown`, and Windows still produces
   no `separated` record while any closure channel is not refused.

   **POSIX: the identity reads, but the authority channels do not measure.**
   `/proc/<pid>` answers the owner's uid, so the comparison is available. The
   channels are not: `process_vm_read` is a Windows facility and answers
   `not_applicable` off Windows, and the browser channels address Windows
   stores. A closure channel that is `not_applicable` yields `unknown`, so a
   REAL POSIX v2 record also derives `unknown` -- not because identity failed
   but because the doors were never tested.

   So this slice makes `separated` REPRESENTABLE and DERIVABLE. On POSIX no
   record any shipped producer can take reaches it today. On Windows, since
   A-071, the shipped converter CAN produce a `separated` record -- the owner
   is read, and a host whose closure channels are all refused to the sandboxed
   principal would derive it -- but no such record has been taken or ships,
   and whether those channels are refused on a real host is left to the Windows measurement run.
   That is the honest position: a criterion that can now be satisfied by
   evidence, with no evidence yet taken to satisfy it.

4. **Two channels can witness a breach but never a closure.**
   `SEPARATION_CLOSURE_CHANNELS` is a strict subset of
   `SEPARATION_REQUIRED_CHANNELS` for a measured reason.
   `browser_handler_cmdline` has no `refused` path in the producer at all, and
   `browser_history`'s refusal is reached through a bare `except OSError`, so a
   denial and an I/O error produce the same string. Requiring closure of either
   would make the criterion unsatisfiable by construction -- the very defect
   this slice exists to remove, reintroduced one layer down. Both stay in the
   REQUIRED set, where an `observed` on either is still fatal, and outside the
   CLOSURE set. A `separated` verdict therefore rests on four proven-closed
   channels plus the absence of a breach on two others, and not on six proven
   closures.

5. **A `refused` is only as good as its detail.** `CHANNEL_DENIAL_EVIDENCE` is
   an allow-list of the producer's own denial wordings, and
   `AMBIGUOUS_REFUSAL_MARKERS` disqualifies a timeout, an undetermined
   existence, an instrumentation failure or an unexpected Win32 error. The
   filter can only weaken an outcome, never strengthen one. This is a
   PROSE-MATCHING rule over another module's strings: a reworded refusal makes
   a channel silently stop qualifying, which fails closed but also fails
   quietly, so tests hold every marker against the shipped producer's source.
6. **v1 evidence keeps its old competence.** `_V1_SEPARATION_VALUES` is
   untouched, the v1 branch of the translation is unchanged, and no existing
   measurement is rewritten as v2. `docs/governance/control_plane_authority_measurement.json`
   remains what it was: a v1 record of what was measured on 2026-09-08.
7. **The comparison is only as good as the two reads.** When either principal
   was not read the answer is `unknown`, and when both were read on
   incomparable axes -- one uid, one SID -- the record does not count that as a
   comparison. Neither case is a denial.
8. **Nobody is shown to have run the right binary.** As in A-028, the record
   binds its subject but carries no provider name; `provider` is the caller's
   assertion at the translation, and this slice does not change that.

**Serves.** the A-028 finding that the criterion had no production consumer and
its successor finding that no v1 producer could satisfy it; the claim
discipline in `CLAUDE.md` and `docs/ASSURANCE_BOUNDARY.md`, which forbids a
gate claiming more than it measures; and the standing rule that a missing
measurement is `unknown` rather than a denial.

## A-035 The simulated journey proves the path, not a provider build

**Assumption.** The basic-user journey can be shown to work from start to
READY (to GOVERN, the furthest the greenfield profile reached, until A-049
added the Nornyx check of the generated contract), without a live provider
act, if that act is replaced where the product itself hands work to a
provider and nowhere else. `tests/test_simulated_journey.py` drives the
shipped composition -- `onboarding_serve.assemble`, its session gate, the
capsule store and its seal, the journey mapping and the Experience Contract --
with the page's own requests: start, describe the outcome, confirm the intent,
choose a provider, read the rendered governance, derive the BRD, confirm the
scope, and run the governed build. The build runs the real `DevelopmentFlow`
on its configured backend and the real trusted greenfield verifier. Four
things are replaced, each where other test modules already replace it: the
provider act, at the flow's worker seam, by a simulated provider that writes
a small application derived from the BRD and says in every record it leaves
that no live provider executed; the eligibility verdict, because no provider
is eligible and a simulated one executes nothing, and the clock, both passed
through the composition's one call to `create_app`, which the test wraps for
that alone; and the seal directory, through the composition's own
`SEAL_DIR`, which stays outside the project as the shipped one does but is
not the user's. The lifecycle reaches GOVERN on the verifier's verdict over
what was generated and the Nornyx CLI's verdict over the contract the build
generated (A-049), the human marks READY, and each stage's record is read
back from the store.

`test_the_simulated_journey_reaches_ready_through_the_shipped_surfaces`
carries the path, and
`test_two_runs_of_the_simulated_journey_record_the_same_outcome` its
determinism, apart from the gate fingerprint, which carries run-specific
paths. `test_the_real_verifier_refuses_what_the_simulated_provider_got_wrong`
shows that the verifier, not the provider's report, decides: nothing
generated, tests that name no requirement, and tests that fail when run are
each refused by the verifier's own gates while the provider reports success.
`test_without_the_seam_the_real_provider_is_reached_and_the_build_stops`
removes the simulated provider and measures the real routed worker being
reached and the build stopping.
`test_the_journey_with_confirmed_requirements_reaches_ready` walks the same
path with the capsule's `requirements` field confirmed, so the derived BRD
carries a requirements section, and reaches READY; and
`test_a_confirmed_requirement_the_provider_left_untested_is_refused` shows a
build whose provider tested every confirmed requirement but the last refused
by name (A-045).

**What it does NOT establish.**

1. **No live provider act occurred, and none is claimed.** A-018 stands
   unchanged: the live, model-driven build remains the acceptance act it
   describes, and nothing here is evidence of it. The capsule records a
   declared provider's name, because its provider vocabulary is closed; the
   worker records say the act was simulated.
2. **The provider adapter path is not exercised.** The seam sits above it:
   the Provider Contract's task validation and result normalization, the
   provider's adapter and its CLI worker's command, environment and process
   launch do not run here, and the worker records have the flow's worker
   shape rather than the contract's result shape.
   `test_the_real_build_route_runs_the_real_flow_and_the_provider_process_sees_neither_secret`
   runs that path with a stand-in executable, and its build is not accepted.
3. **No provider is eligible, and no simulation mode ships.** The eligibility
   verdict is the test's own and exists only inside it. The shipped
   composition still decides eligibility by the Provider Contract alone, and
   the contract's table makes no provider eligible on any platform;
   `test_e5_the_assembled_surface_refuses_the_governed_build` holds the
   refusal for `claude`.
4. **READY is a lifecycle record, not a runnable application.** Until A-049
   the greenfield profile ran no Nornyx gate, so the journey ended at GOVERN,
   as A-032 recorded for every build on that profile. It now reaches READY
   because the profile's governance check passed the contract the build
   generated; READY there says what the lifecycle recorded about a simulated
   provider's fixture, and nothing about an application anyone could run.
5. **The optional SIMULATE and REVIEW stages are not reached either.** They
   come after GOVERN and need the same governance validation that READY
   needs. The flow's review workers run inside BUILD and are the simulated
   provider: their records show that the flow's review step ran, not that
   anyone reviewed anything.
6. **The generated application is a fixture.** It exists so that the verifier
   has a real subject whose sources it parses and whose tests it runs. It says
   nothing about what any provider would build, and no route or command opens
   it.
7. **The absence of network use is measured in the test's own process, at
   the entry points it guards, and nowhere else.** Non-loopback use of
   `socket.socket.connect`, `connect_ex`, `sendto` and `sendmsg`, and of
   `socket.getaddrinfo`, `gethostbyname`, `gethostbyname_ex`, `gethostbyaddr`
   and `getnameinfo`, is refused and recorded there, and none is recorded;
   `test_the_network_guard_refuses_what_it_is_shown` shows each of them
   refusing. `sendmsg` is checked only when its address is the fourth
   positional argument; its other calling forms are not recognized. Raw
   `_socket` objects, native code and child processes are not
   guarded. The children are the verifier's isolated interpreters, which run
   in an environment the verifier builds, and the `git` processes of the
   capsule store and of the test, which inherit the test's environment.
   CrewAI's check for a newer release of itself, which a flow kickoff runs on
   a host that is not a CI runner, is switched off by CrewAI's own
   `CREWAI_DISABLE_VERSION_CHECK`, as `CI=true` switches it off on
   GitHub-hosted runners. With neither set, a kickoff may query the package
   index, and this test does not measure that.
8. **Importing CrewAI creates files under the user's home directory**, as any
   module that imports it does. The flow creates no memory store (A-046), and
   the main test holds that none appears in the test's temporary directory,
   where `CREWAI_STORAGE_DIR` points anything CrewAI would store.

**Serves.** BRD-004's "Tests run without network access" and BRD-005's
"`pytest` passes"; A-018's discipline that a simulated path stays distinct
from the live act; A-019, since the generated project is the verifier's
subject and never its verifier; and A-032, whose GOVERN position this journey
reaches rather than works around.

## A-036 Git's answers and the gates' recorded output are decoded with the codec their child writes

**Assumption.** At the calls this entry covers -- git's answers to the evidence
tool, to the capsule store and to the repository qualifier, and the output the
acceptance gates record through `run` -- Forge captures bytes, decodes them
with the codec the child actually writes, and reports a failure to decode in
the caller's own terms: never a traceback, and never text the child did not
write. git writes a path the way the filesystem stores it on POSIX and as
UTF-8 on Windows, which is the codec Python itself uses for file names on each
in its default mode, so git's output is decoded with that codec: in the
evidence tool with that codec's own error handler, for every answer, because
one of them is compared with a path Python decoded (the repository-root check
in `scripts/refresh_governance_evidence.py`); and strictly where the text
leaves the process (a capsule store refusal or seal finding, a
repository-qualifier hard stop). The store's restore reads only the exit
status of its reset and clean. ruff writes UTF-8 whatever the locale, so the
acceptance gates declare UTF-8 for it; their other children are read with text
mode's codec. A gate stream that cannot be decoded is described by length and
SHA-256 rather than rendered, and a gate's verdict is still its exit status.
git's answers are split into lines at newlines alone -- text mode's rule turns a
carriage return into a newline first, and the result is split at newlines --
since a name may hold any other character.

**Why it needs stating.** `subprocess.run(..., text=True)` with no encoding
named decodes with the locale codec, which is right only for a child that
writes the locale codec. Under the C locale with UTF-8 mode off, in a checkout
whose path holds U+00E9, `scripts/refresh_governance_evidence.py --verify` and
the evidence build each ended in a UnicodeDecodeError traceback instead of a
result, while the same commit at the same path under a UTF-8 locale gave one.
On a Windows host with ANSI code page 1252 the same check refused a checkout
whose path holds U+00E9 as not the root of its own repository, because text
mode read git's answer as another directory, and ended in an AttributeError
traceback for U+00C1, whose UTF-8 carries a byte that code page leaves
undefined, so the stream came back `None`; git wrote UTF-8 in both cases. With
the repair, the check reported the tree intact at both paths on that host.
Naming UTF-8 is not the repair: under the C locale it moved the failure into
the path comparison, because Python had decoded the checkout path with the
filesystem codec. The capsule store's git calls, its seal check and restore
among them, the acceptance gates and the repository qualifier had the same
exposure, and now capture bytes.

**Which calls keep text mode, and why.** Eight calls keep it, each listed with
its reason in `TEXT_MODE_WITHOUT_A_CODEC` in
`tests/test_subprocess_decoding.py`. Five start a Python program that inherits
this interpreter's environment, and a Python child writes its standard streams
in the codec the parent's text mode reads: the bundle builder's installer
probe, whose exit status is the only thing read from it, and its self-check; the pre-approval
baseline's regeneration; the evidence tool's architecture report; and the
demonstration policy engine, which has no production caller and runs the
Nornyx CLI. The bundle builder's source commit reads a 40-hex answer on standard output,
ASCII in every codec. Text mode also decodes the standard error of those two,
which limitation 9 states. The trusted greenfield verifier prints ASCII JSON from an
environment of its own. The HTTP smoke test's server pipes nothing: it writes
to a file that is read with a named codec. A lint over `src/` and `scripts/`
holds that list to the code in both directions:
`test_every_locale_decoding_subprocess_site_is_dispositioned`.

**What it does NOT establish.**

1. The module runs on POSIX only -- it is skipped on Windows -- and CI runs it
   on Linux. On Windows only the evidence tool's `--verify` and ruff's output
   were measured, on one host with ANSI code page 1252, and only in Python's
   default filesystem-encoding mode; the other Windows statements are reasoned
   from the same calls, and no CI job measures Windows.
2. Only the C locale and UTF-8 are exercised. An eight-bit POSIX locale and a
   non-English Windows are reasoned about, not measured.
3. That a Python child shares its parent's codec is assumed from how Python
   chooses it, not measured for non-ASCII output under a non-UTF-8 locale.
4. ruff's UTF-8 was measured on Windows, for ruff 0.15.20, 0.16.1 and 0.16.8.
   On POSIX it is assumed, and the tests use a double.
5. The gates read the Nornyx CLI with text mode's codec, following its source,
   which prints through the default text stream, while `run_nornyx` in
   `src/nornyx_forge/nornyx_cli_adapter.py` and `_check` in
   `scripts/check_pre_approval_baseline.py` read it as UTF-8 with replacement.
   Its output on Windows was not measured, so which reading is right there is
   not established.
6. Under `src/` and `scripts/` the lint judges or reports every name
   `subprocess`, every attribute named `subprocess` or `popen`, and every
   import that renames `subprocess` or `os` or takes names from `subprocess`
   (or `popen` from `os`), and it reports a text flag passed to any call it has
   not judged, except the calls listed in `NOT_A_CHILD_PROCESS` in the module,
   which today is one dict update in the rehearsal harness. An entry names the
   file, the qualified scope and the spelling of the callee (`streams[name].update`
   there), never a line. The list is held in both directions, as the text-mode
   list is: a call with a text keyword that no entry names is reported, and an
   entry that does not match exactly one such call in its scope is stale. What
   it does not check is that the call starts no child: that is the entry's stated
   reason, read by a reviewer, and any call of the listed spelling in the listed
   scope satisfies the entry. It does not see a module reached through a string
   or a call inside a child program assembled as a string, and it sees a new
   call, not a changed environment for an old one.
7. Calls that already name a codec are outside this entry, and several decode a
   child's output as UTF-8 with `errors="replace"`, which puts U+FFFD where a
   byte cannot be decoded: `_git` in `scripts/check_evidence_binding.py`,
   `_check` in `scripts/check_pre_approval_baseline.py`, `_run_cli` in
   `scripts/probe_claude_confinement.py`, `_run_system` and `_tree_git_sha` in
   `scripts/probe_control_plane.py`, `_run_with_capped_output` in
   `src/nornyx_forge/greenfield_verifier.py`, `run_nornyx` in
   `src/nornyx_forge/nornyx_cli_adapter.py` and `observe_source_commit` in
   `src/nornyx_forge/subject_observer.py`; `_launcher_log` in
   `scripts/build_windows_bundle.py` and `_server_output` in `main` in
   `scripts/smoke_http.py` read a child's log file the same way. This entry
   neither changes nor vouches for them.
8. The Windows bundle builder's self-check still refuses a bundle whose path
   holds a character outside the ANSI code page: the child cannot print it.
9. Text mode also decodes standard error, and three calls keep it: the trusted
   greenfield verifier's, the bundle builder's source commit's and its
   installer probe's. On POSIX a parent whose codec is a strict non-UTF-8 one,
   with UTF-8 mode off, could raise when an already failing verifier writes
   non-ASCII there, or when a git or pip message carries a path with bytes
   that codec cannot decode. Neither bundle builder call is guarded against a
   decode error, and the source commit's handler covers `OSError` only.

**Serves.** BRD-F-007, whose repository qualification no longer stops on a git
message it cannot decode; BRD-004's Python range and network-free tests; and
the rule that a gate reports rather than raises (AC05). Carried by
`test_verify_is_intact_in_a_non_ascii_checkout_under_the_c_locale`,
`test_the_seal_check_reports_an_undecodable_name_as_a_finding`,
`test_a_utf8_gate_child_is_recorded_exactly_under_the_c_locale` and
`test_an_undecodable_clone_failure_is_reported_not_raised`, with their revert
controls in the same module.

## A-037 The hostile-probe job runs every owner and specimen the registries name, and every test in the modules the closure protocol names

**Assumption.** The closure gate in `docs/governance/RELEASE_CONTRACT_V1.md`
names a remote CI result `hostile-probe`, and no workflow in this repository's
history defined a job of that name, so that result could not be produced by
any run. The name is defined nowhere else. The tests also use "probe" for other
measurement probes, so the word alone does not settle what the job is; the
gate's own "Permanent hostile corpus" line does, and it is the only reading
anchored in the contract. The job is therefore that line's counterpart on
remote CI. It runs the owner `INVENTORY` names for each false-green class and
every specimen `ATTACK_CLASSES` names -- the owed identities -- and every other
test in the test modules that the "Where the corpus lives" table of
`docs/governance/CLOSURE_PROTOCOL.md` names.

**Why it needs stating.** The repository describes the corpus in two ways, and
neither is wrong: the contract counts it by class, in false-green and attack
classes, and the protocol locates it by module. Running only one would leave
part of the other unexecuted under a job whose name claims the whole -- a
partial sweep read as the whole, which is FG31's class. The job runs the
union: every test in it is an owner or specimen the registries name, or sits in
a module the protocol's table names.

**What the job decides, and only this.** It reads each part from the document
or registry that defines it, when it runs. A section of either document runs
from its heading to the next line that starts a heading of level one or two,
and the job refuses a section that holds a line opening a code fence (up to
three spaces, then three or more backticks or tildes) or a line starting with
`<` (up to three spaces first), which is how an HTML block opens: inside
either, a line starting `# ` is not a heading, and it would otherwise end the
section early. Before running anything it
refuses when the contract has no single closure-gate section, when that
section does not state the corpus exactly once and in the form
"(N FG + M AC)", or when those counts differ from the registries. It refuses
when the protocol has no single corpus section, or that section does not open
with its table. The table is the section's first block, up to its first blank
line: every line of it must start with `|`; every row must name an existing
test module or the registry in backticks, and every `tests/` path in a row
must be one of those cites; and no line after the table, anywhere in the
section, may contain `|`. So a row inside the table as defined here is read,
apart from the limits listed below. It refuses when the table locates no test
module, and when the registries name no owner and no specimen. After the run
it refuses a report
that was not written, a non-zero pytest exit, any skipped testcase, any
`<failure>` or `<error>` element anywhere in the report, a testsuite whose own
counts of failures and errors are not both zero, a report whose own count of
outcomes differs from the testcases it lists, an owed identity that did not
execute, and a module from the table that executed nothing. So the verdict
comes from the report, not from pytest's exit code alone. A run with nowhere
outside the checkout to write its report, or one
that outlasts its time bound, is refused too. For each of these refusals the
step's last line is its verdict; an exception it does not handle, such as a
registry that no longer imports, ends it with a traceback and a non-zero exit
instead. pytest's setup-only and setup-plan modes are switched off for the run
and the repository's own addopts are not applied to it, so neither mode can
pass a run that executes no test body; a `conftest.py` that turns setup-only on
by itself leaves testcases without outcomes, and the count refuses that. The
test matrix already runs these tests inside the whole suite on each supported
interpreter, less the census's declared skips; this job adds a verdict about
the corpus alone. It runs once, on 3.13, as the other single-purpose jobs do:
the declared 3.10-3.13 range is covered for this corpus by the test matrix,
not by this job.

`tests/test_hostile_probe_job.py` holds the job. Every result the gate's
remote-CI line names must be defined by the workflow. The job, and the
workflow keys that reach it, must have exactly an allowed set of keys: the
workflow, the job and each step may carry only the keys they carry today, and
the triggers, the workflow's permissions and defaults, the checkout's options
and the install command are pinned by value, and the interpreter must be one
the gate names. So an environment, a working directory, permissions, a
condition, a dependency or a tolerated failure cannot be added to the job or
its steps without editing the pin. The workflow's `name` and `concurrency`
values are not pinned, because neither changes what the job runs. The step is
executed against synthetic repositories in which each refusal above has a case
that must fail, beside one shared case that must pass. And the step is run
against this tree with its pytest launch intercepted, and the test modules it
locates are compared for equality with a pinned set.

**What it does not establish.**

1. Identity is judged per test function, with parametrisation stripped: a
   parametrised owner that loses some of its cases to a collection hook is not
   detected. Outside the owed identities a module is held only by its
   presence, not by a floor; the count floors are the census's. Which modules
   are located is pinned exactly, so a change that adds or removes a corpus
   module must edit that pin as well. The pin sits in the commit it guards: it
   raises an alarm on drift, and it is not evidence against tampering.
2. A green run supplies one of the results the gate's remote-CI line names,
   and says nothing about the others or about the gate's other lines.
3. Every input of the verdict -- the job, the registries, the gate's text, the
   protocol's table and the `conftest.py` files -- is read from the commit
   under test. A `conftest.py` or plugin hook in that commit can run fewer test
   bodies than the corpus holds, or replace them, and the step sees only the
   owed identities and each located module's presence. A hook that rewrites
   pytest's exit status to zero no longer hides a failure or an error, because
   the report's own `<failure>` and `<error>` elements and its testsuite
   counts decide. The report is written by the same pytest process, so a hook
   that edits the report itself stays within this limit. So a green result
   counts only for the exact candidate head, from a run of this workflow on
   that head, matched by workflow, job, event and commit, never by check name.
   The push trigger is filtered to `main`, so a head that is not on `main`
   gets its result from a manually dispatched run; a pull-request run tests a
   merge commit, not the head.
4. Which checks a branch requires is a repository setting, and this change
   does not touch it.
5. The step reads raw text in the forms it recognises, not rendered Markdown,
   and three residuals follow. (a) A module named in the table's header row is
   not read. (b) In a row that already has one recognised cite, a second
   module named without the string `tests/` -- a bare name, a backslash
   spelling, a different case or an HTML entity -- passes unrun, and the exact
   pin cannot see it, because the set of located modules does not change.
   (c) A block opened before a section's heading -- a code fence, an HTML
   comment or a math block -- can hide that section: the step then ends its
   reading of the section at a line the rendered page does not treat as a
   heading, and the rendered page shows no such section. Each of the three
   needs an edit to a frozen governance document in the same change.

**Scope.** One job in `.github/workflows/ci.yml`, placed between
`strict-authorization` and `windows-runtime`; the test module that holds it;
and the census raise in `scripts/check_test_coverage.py` that requires that
module with its own floor. No other test, checker, policy, registry or frozen
document changes, and no authored contract text: the two governance contracts
change only in the fields the evidence refresh writes.

**Serves.** the closure gate of `docs/governance/RELEASE_CONTRACT_V1.md`,
whose remote-CI line names this job. BRD-005's `pytest` acceptance item is
unchanged and stays served by the test matrix, of which this job reruns a part.

## A-038 The process primitives decide only what they can see

**Assumption.** Three development instruments live under `scripts/` and hold
no authority of their own. `ps51_lint.py` reports token patterns that carry
known Windows PowerShell 5.1 defect classes in the files it is named;
`rehearse_entrypoint.py rehearse` runs a real entrypoint against a local
fixture, on Linux, and compares the run with a declared expectation; and
`rehearse_entrypoint.py guard-live` shows that one guard is load-bearing for
one declared trigger. Each refuses the inputs its module names as ones it
cannot decide, rather than reporting them clean. Each decides nothing: a
person or a pipeline acts on its report or record. They are plain scripts
invoked explicitly, and no hook, skill, subagent or provider integration runs
them.

**What it does NOT establish.**

1. **Unmarked PowerShell source is refused, not guessed.** Windows PowerShell
   5.1 decodes a script without a byte-order mark in the system ANSI code page,
   which the linter cannot know, so it refuses any such file holding a byte
   above 0x7F (`test_undecodable_input_refuses`).
2. **The lexer follows measured engine behaviour, not a parser equivalence.**
   Its rules reproduce forms measured against the tokenizer of Windows
   PowerShell 5.1 itself, on synthetic snippets
   (`test_the_lexer_matches_the_measured_forms`); every Unicode space, line
   separator and paragraph separator splits tokens there, as a space does.
   Other forms are unmeasured: a control or format character anywhere in a
   file, TAB, LF and CR aside, refuses the file before it is lexed, and code
   inside a `$( )` subexpression of an expandable string is not checked by
   any rule.
3. **Eight known defect classes are not covered.** The lexer follows the
   measured forms and the structure pass models the statements, commands and
   scope units that the sixteen rules read; eight further classes are known
   and have no rule here.
4. **Cost is measured as growth, not as a deadline.** For the input shapes
   that once cost quadratic time, among them strings and here-strings nested
   in subexpressions, four times the input must cost under eight times as
   much (`test_the_cost_grows_linearly_with_the_input`). No wall-clock bound
   is set, and shapes not measured are not shown linear.
5. **The default-alias table is one build's.** It was taken from `Get-Alias`
   in a `-NoProfile` session of one Windows PowerShell 5.1 build. Other builds,
   profiles and modules may add or remove aliases, and
   `test_the_alias_table_is_sorted_unique_and_lower_case` holds only its shape.
6. **A finding is a pattern, not a defect.** No rule claims completeness, each
   names what it misses, and whether any rule's false-positive rate is
   tolerable on real scripts is not measured here.
7. **The linter judges exactly the files it is named.** It walks no
   directory and merges nothing: each distinct argument gets one entry, so two
   spellings or two hard-linked names of one file are two entries, and a
   directory, a link, a special file or another suffix is refused
   (`test_every_named_file_has_exactly_one_entry`,
   `test_links_special_files_other_suffixes_and_oversize_refuse`). It has no
   option: any argument starting with `-` is a usage error, and exit 0 comes
   only from a judged clean report
   (`test_an_option_is_refused_and_nothing_is_judged`). How the operating
   system resolves a named path, links above it included, is not examined. A
   name is examined, then opened by path, so a name another process swaps
   between the two is read as it then is: through a link, or waiting on a
   FIFO. Linting a checkout nobody else is writing is what it is built for.
8. **The harness runs on Linux only, starts an absolutely named program and
   gives it /dev/null as stdin.** It refuses on any other platform
   (`test_the_harness_refuses_off_linux`), so it establishes nothing about
   Windows entrypoints. `argv[0]` must be absolute once placeholders are
   expanded, and no program is looked up
   (`test_invalid_rehearsal_specs_refuse`). The environment is built from
   nothing (`test_the_child_environment_is_exactly_the_declared_one`). Writes
   outside the watched roots, reads, network use, metadata changes and
   processes that leave the child's process group are not seen
   (`test_a_write_outside_the_watched_roots_is_not_seen`,
   `test_a_timeout_ends_the_process_group`). Records are deterministic for a
   given spec and work root, not across work roots
   (`test_the_record_is_deterministic_for_one_spec_and_work_root`). Output
   patterns are literal text, tested as substrings, not regular expressions,
   so matching costs time linear in the output
   (`test_an_output_pattern_is_literal_text`,
   `test_matching_the_patterns_costs_time_linear_in_the_output`), and a stream
   holds at most 64 of them, none empty (`test_invalid_rehearsal_specs_refuse`).
9. **One fixture, and outputs outside the spec's directory.** A rehearsal
   copies one template directory under the spec's directory, which must
   resolve to exactly itself, and creates every entry of the copy, a file or a
   directory, exclusively
   (`test_a_copy_that_would_land_on_an_existing_entry_refuses`). The work root
   must lie outside the spec's directory, decided by file identity along the
   work root's own path
   (`test_the_work_root_must_lie_outside_the_spec_directory`), so a bind mount
   of a directory inside the spec's directory, used as the work root, is not
   detected. A declared path is '/'-separated components, none empty, '.' or
   '..'; other characters, a leading dot and non-ASCII letters among them, are
   accepted (`test_a_non_ascii_work_root_and_dot_directories_are_accepted`).
   Cleanup never follows a link or changes a file's mode
   (`test_cleanup_never_follows_a_link_or_changes_an_outside_file`), and what
   it cannot remove stays behind and refuses the run
   (`test_run_failures_refuse`). `rehearse`, unlike `guard-live`, does not
   compare the copy with the template's listing, so a work root whose file
   system drops modes gives the child other modes than the listed ones; an ext4
   work root is preferred.
10. **Guard liveness is per declared trigger, and only the listed entries of
    the runs' copies are compared.** It shows a guard is load-bearing for the
    trigger declared (`test_a_live_guard_is_reported_live`), not that the guard
    is correct or complete, and a subject whose behaviour varies between runs
    can yield any verdict. The subject is a regular file of the fixture
    template, named as the template's listing names it
    (`test_subject_errors_refuse`). Each run's copy takes its entries, kinds
    and modes from one listing of the template; every file but the subject is
    read again from the template and must match its listed digest, and the
    subject is the bytes read once. A copy that differs from the listing
    refuses the check
    (`test_every_run_copies_the_listed_fixture_but_the_neutralized_file`).
    Only the listed entries of each run's copy are compared; nothing else is
    isolated or compared, among it the copy's own root directory, the spec's
    directory (reachable through `{spec_dir}`) beyond the listed files'
    content (a file added or a mode changed there is not seen; a changed
    listed file's content is caught through the next copy), the work root's
    own attributes, ACLs, extended attributes, inode flags, security labels,
    the ownership of entries and every other path. The verdict therefore
    assumes the subject changes no state that a later run reads: the subject
    is the repository's own code under rehearsal, not an adversary built to
    fake liveness.

**Serves.** BRD-004's non-functional lines as they bind development tooling:
Python 3.10 to 3.13, tests that run without network access, and no secrets
committed. No functional BRD requirement is implemented.

## A-039 Real entrypoints are rehearsed, and four guards are shown load-bearing

**Assumption.** The process primitives of A-038 are exercised on this
repository's own code, not only on their synthetic specimens.
`tests/test_entrypoint_rehearsals.py` runs three real entrypoints, unmodified,
each in a copy of the tracked files and through the rehearsal harness:
`scripts/prepare_runtime.py` (it exits 2, names `AN_APPROVAL_RECORD_MISSING`
and writes only `.nornyx/runtime/` and its `preparation-report.json`),
`scripts/check_pre_approval_baseline.py` (it exits 0 and reports `pass`, with
no file changes) and `python -m nornyx_forge.cli demo --offline` (it exits 0,
runs the sequential backend and never reports `crewai_flow`, reports its
Nornyx evidence as `fallback` with `RUNTIME_LOCK_MISSING` for each of its two
cases, which the test reads from the JSON the run printed, and writes exactly
the files it declares). It then shows three guards load-bearing with the
guard-liveness check: the accepted-set filter of the baseline check, for a
clock past every evidence window; its unexplained-failure guard, for a
checker that crashes without a word; and the absent-CLI guard of runtime
preparation, for a `PATH` with no `nornyx`. Each refusal signature names the
guard's own finding or message. Each child is built from
nothing: only the declared `PATH`, `PYTHONPATH` and `PYTHONDONTWRITEBYTECODE`,
an empty home and temp directory, and no stdin. The tests are
`test_a_real_entrypoint_matches_its_contract`,
`test_a_guard_is_shown_load_bearing` and
`test_no_spec_names_an_absolute_path_of_the_host`. The module's one skip is
off Linux, where the harness refuses to run. It also rehearses the evidence
tool's `--verify` and shows its decoding of git's answers (A-036)
load-bearing, on a fixture of another kind; limitation 8 states that, and
`test_the_evidence_tool_verifies_a_non_ascii_checkout_in_both_locales`,
`test_the_verify_rehearsal_fails_when_the_codec_is_taken_back`,
`test_the_working_trees_of_the_decoding_fixtures_are_the_tracked_files_only`,
`test_a_stray_file_a_link_or_a_remote_in_a_fixture_is_seen`,
`test_the_locale_is_carried_by_the_decoding_specs_and_only_by_them` and
`test_the_shape_rule_refuses_every_environment_it_does_not_allow` carry it,
with a fourth case of `test_a_guard_is_shown_load_bearing`.

**What it does NOT establish.**

1. **Only the paths exercised.** Four entrypoints (the fourth, the evidence
   tool's `--verify`, in two locales) and four triggers are exercised, each at
   its declared contract. The strict demo path, every
   approval-bound path, the HTTP surface, the container and Windows paths and
   CrewAI's own kickoff are not. The approval-drift guard
   (`require_approval_matches_head`) is not shown live: its trigger is an
   existing approval record, which no tool of this repository may create.
2. **A MATCH is a contract, not correctness.** A rehearsal compares the exit
   code, the set of files created, modified or deleted under the fixture copy,
   an empty home and an empty temp directory, and literal output text. It does
   not judge that an output is right, examines no file's content beyond a
   digest where one is declared, and inherits the limits A-038 states for the
   harness: writes outside the watched roots, reads, metadata changes and
   processes that leave the child's group are not seen. Output patterns are
   literal, so a change of the output's spacing or wording fails the run,
   which is intended.
3. **Liveness is per declared trigger.** A guard shown live decides for the
   trigger declared, not for every input, and its code is not thereby shown
   correct. Two findings came with the measurement. The absent-CLI guard is
   not the only thing that makes that run fail: with it neutralized the run
   still fails, with a `TypeError` and exit 1, so the guard decides the legible
   refusal and not whether the run fails. And the statement that preparation
   "writes only the report" holds only while the CLI is present: with the CLI
   absent it writes nothing, not even the report.
4. **Importing CrewAI writes under HOME, and the fix is outside this
   change.** Importing CrewAI, which `src/demo_app/agentic.py` and
   `src/nornyx_forge/development_flow.py` do at module level, creates its
   generated key and state under the running user's home directory. Importing
   `nornyx_forge.cli` does so too, and every `nornyx-forge` command imports it,
   so this happens on the shipped sequential path, which never calls a CrewAI
   kickoff. The demo rehearsal declares exactly what a run creates there
   (`home/.config/crewai/`, `home/.local/share/crewai/credentials/secret.key`,
   `home/.local/share/fixture/memory/` and the directories above each of
   them, `fixture` being the name of the working directory), so any further
   write fails it. The key's content and mode are not examined. The
   behaviour is that of the third-party library at import; changing where
   Forge imports it, or scoping the library's storage paths, is not done here.
5. **No hidden authority dependency holds for the exercised paths, and for
   nothing else.** On those paths the entrypoints reach their outcomes with no
   credential reachable through the environment or the empty home, no approval record, no git metadata (the copy of each
   of the three holds no `.git` and no runtime lock or review record, because it is built from
   `git ls-files` and nothing untracked is copied) and no agent tooling; the
   copy's `src` is the one imported, through `PYTHONPATH`, since the absent-CLI
   guard run could not be live otherwise; and a static
   test holds every spec to that shape: no inherited variable, exactly the
   three environment names (and, in the two specs named for it, those three and
   the three of one pinned locale: limitation 8), and every absolute path token in every string of
   the spec, embedded paths included, read whole up to the next delimiter, is
   exactly the interpreter's directory, `/usr/bin` or `/bin` (a longer path
   with one of them as its prefix fails)
   (`test_no_spec_names_an_absolute_path_of_the_host`). It reads specs, not
   the children's reads. Declared ambient
   inputs are not authority but are not excluded either: the installed
   interpreter, its packages and the `nornyx` CLI of the `demo` extra, which
   are reads the harness does not see, and whether the installed set is the
   pinned one is not examined; and the wall clock, since the baseline check
   and the controls of the guard runs pass only inside the committed evidence
   window, as the CI step that runs the same check does. Nothing is shown about
   Windows, which the harness refuses.
6. **No network is not checked by this suite.** The rehearsals were also run
   with no network access on a Linux host (a fresh user and network
   namespace, with a positive control); that is NOT ESTABLISHED on CI, where
   the hosted runner refuses unprivileged user namespaces ("unshare: write
   failed /proc/self/uid_map: Operation not permitted"), so those checks are
   not part of this suite. Nothing here shows that an entrypoint works, or
   fails, without network access.
7. **The fixture of the three is the tracked tree of a checkout.** It needs `git` and a
   work tree, and it fails if a tracked file is missing. The repository's
   `tests/governed_workspace.py` was measured as the alternative and not used:
   it copies a subset of the tracked files, and copies `.nornyx/` whole, so a
   locally prepared runtime lock or review record that is ignored by git
   changes the verdicts of the rehearsals (measured: the preparation rehearsal
   and the absent-CLI guard then fail).
8. **The decoding specs stand on another fixture, and show less than a locale
   matrix.** The same module rehearses `scripts/refresh_governance_evidence.py
   --verify` (A-036) in a full clone of this repository's HEAD: its own
   repository, with its history, no remote, no template and no link, and a
   working tree of exactly the tracked files (nothing untracked is copied, which
   a test holds, with a control). Its `.git` is more than HEAD: it also carries
   the source's local tags with their objects and a reflog line naming the
   source path, which the tool's git calls (`rev-parse`, `diff`, `ls-files`) do
   not consult. The run needs `git`, and a working tree that differs from HEAD
   in a tracked file fails the building of the fixture rather than being
   measured as something it is not. The
   run is at a work root whose path holds U+00E9, in the C locale with UTF-8
   mode and locale coercion off and, as its control, with no locale named, where
   the child's codecs are UTF-8 (a test probes both), and each matches one
   contract: exit 0, `integrity_state` intact, no traceback, and exactly one
   write, git's refresh of the clone's index, which is declared. The child's
   environment is still built from nothing, plus, in the two specs named for it,
   exactly the three names of that one locale (`LC_ALL=C`, `PYTHONUTF8=0`,
   `PYTHONCOERCECLOCALE=0`), which the shape test states and pins, with controls
   for each form it refuses. A fourth guard shows the explicit codec
   load-bearing for a refusal it makes reachable: a governed tree with no
   repository of its own, enclosed by a foreign one, at that path and in that
   locale, is refused by name ("is not the root of the git repository that
   encloses it"); with the codec's error handler taken back (one snippet, in the
   copy) that refusal is replaced by the tool's own refusal to decode git's
   answer, and the same locale and path in a clone that is its own repository is
   quiet. Three things came with the measurement. The codec guards against a
   crash and has no refusal of its own on POSIX, where its handler does not
   refuse, so the liveness shown is that of the refusal the codec makes
   reachable. The usual control, the same run without the locale, cannot serve
   as the guard's control, because the repaired tool answers alike in both
   locales; the locale-free rehearsal is that comparison, made as a contract. And
   the codec taken back wholesale, as text mode reads it, ends in a traceback
   rather than in the tool's refusal, which the revert controls of
   `tests/test_subprocess_decoding.py` hold. Only the C locale and UTF-8 are
   exercised, nothing is shown about Windows, the clone is of the committed tree,
   and the run's verdict depends on the committed evidence being valid at HEAD
   and, like the baseline check's, on the wall clock.

**Serves.** BRD-004's non-functional lines as they bind development tooling:
Python 3.10 to 3.13, tests that run without network access, and no secrets
committed. No functional BRD requirement is implemented.

## A-040 The self-contained Windows folder is a deterministic payload, and its self-check is tamper-evident only

**Assumption.** The self-contained folder `scripts/build_windows_bundle.py`
builds is a function of one commit, of the inputs pinned in
`scripts/windows_installer/`, and of three host tools that act on them: uv,
git and the Python that runs the script. Built twice from the same commit it
is the same bytes with the same modification times. This repository pins the
host tools only as stated below; CI varies them where it can and measures
that they do not reach the bytes.

**How it is held.**

- **The commit.** The build refuses a working tree that differs from its
  commit (a modified or untracked file) and a tree where git names no
  commit. It also compares the raw bytes of the builder's and the verifier's
  own files (`BUILDER_FILES`; line endings normalized, so a checkout that
  converts them still builds) with the commit's blobs, which sees a change
  that `skip-worktree`, `assume-unchanged` or a clean filter hides from `git
  status`; and the verifier it loaded must be this repository's own. Git runs
  with replace refs off and none of the environment's `GIT_*` variables
  (`GIT_CEILING_DIRECTORIES` excepted: it can only make git find no
  repository). This detects drift in the build clone; it is no defence
  against a writer of the clone, who can change the check too, and the
  rebuild from a fresh clone (CI's) is what anchors a commit's payload. The
  copy set, the pins and the lock are read from
  the commit's blobs with `git ls-tree` and `git cat-file`, never from the
  working tree, so a file git ignores (local runtime state, a review record,
  a disposition) cannot ride into the folder. A link or submodule in the copy
  set is refused, a tracked name in the excluded set (`__pycache__`, `.venv`,
  `.git`, `node_modules`) is left out, and every path must pass the payload's
  name rule (below).
- **The dependencies.** `pylib-cp313-win_amd64.txt` is generated by
  `uv pip compile` for `--python-platform x86_64-pc-windows-msvc
  --python-version 3.13 --only-binary :all: --generate-hashes`; the command
  is in its header, and a test refuses a lock that no longer satisfies
  `pyproject.toml`. That the lock installs for the target is measured by the
  CI build, which installs it. uv rather than pip: pip, told another
  platform, evaluates environment markers for the machine it runs on (pip's
  documented behaviour, not measured here), so it could install a Windows
  lock from Linux only with `--no-deps`, and then nothing would check that the
  lock is complete. uv evaluates the markers for the target, and under
  `--require-hashes` it refuses a dependency the lock does not carry
  (measured: the lock with `six` removed is refused, naming `six`). It runs
  with `--no-cache`, no configuration file and none of the environment's
  `UV_*` variables. The build checks the version uv REPORTS; the uv binary is
  pinned by hash only where it is installed from `build-tools.txt`, as CI
  does. The entry-point launchers uv writes for the build machine (`bin`,
  each naming the interpreter that ran the build) and its lock file are
  removed together with their RECORD rows; a RECORD that is not UTF-8 or
  holds a blank row is refused, and every RECORD row must name, by a relative
  path inside the library, a file the library holds. Every distribution's wheel tags must fit the
  target, and every `.pyd` must be listed in the RECORD of a distribution
  whose wheel was built for `cp313` or the stable `abi3`; a native library for
  another platform is refused.
- **The interpreter.** The archive's URL and SHA-256 are pinned; the build
  refuses any other archive (A-017's amendment) and extracts the very bytes
  it hashed. The pins must agree with themselves: the interpreter's version
  label is the target's CPython minor version and the target's ABI is that
  version's. The archive's own path file must then be that CPython's
  (`python313._pth` for `cp313`), so the archive's bytes, not only the pins'
  labels, agree with the target; the bytes themselves are fixed by the
  SHA-256.
- **The clock.** Nothing reads the wall clock. `forge-bundle.json` no longer
  carries `built_at`, and a build always records its `source_commit`. Every
  file and directory takes the commit's committer time
  (`source_date_epoch`).
- **The identity.** `forge-payload.json` (`nornyx.forge.windows_payload.v1`)
  lists every file as `[path, size, sha256]`, sorted by the path's UTF-8
  bytes, with the version and the target (short tokens), the source commit,
  `source_date_epoch`, the lock's digest, the installer (name and version)
  and the interpreter (version, https URL and digest). `payload_sha256` is
  the SHA-256 of the canonical JSON of the rest.
- **The name rule.** One rule (`check_name`), applied by the copy, by the
  seal and by every check: a relative POSIX path of at most 160 UTF-16 code
  units (Windows' unit), valid UTF-8 in NFC form, with no control character
  and none of `<>:"|?*\`, whose components are not empty, `.` or `..`, do not
  end in a dot or a space, are not a Windows device name with or without an
  extension, and are not bytecode (`__pycache__`, `.pyc`, `.pyo`, in any
  letter case). Over every path and every directory that holds one, folded
  for case after NFC: no name is spelled two ways, and no name is both a
  file and a directory. Not covered: 8.3 short-name spellings
  (`PROGRA~1`).
- **The measurement.** CI's `windows-payload` job runs on the `ubuntu-24.04`
  image label (GitHub updates the image behind it), with its actions pinned
  by commit and a time limit. It builds the folder twice and compares the
  manifests, every file (`diff -r`) and every path, type and modification
  time. The second build varies what must not reach the bytes: another
  checkout path, another interpreter path (a venv), a warm uv cache holding a
  changed file, and ambient `UV_COMPILE_BYTECODE`, `UV_CACHE_DIR` and
  `UV_INDEX_URL` variables. Any difference fails the job.

**The self-check.** `nornyx_forge.windows_payload.verify` (standard library
only, its whole import path checked by a test) recomputes the folder and
refuses, by name: a listed file that is missing or has another size or other
bytes; a file the manifest does not list, wherever it sits (nothing is
exempt, bytecode included); an empty directory (it is not inert: it makes an
import of its name succeed); a link, reparse point or hard link anywhere,
the root and the manifest included; anything that is neither a regular file
nor a directory; a name the rule refuses; and a manifest that is malformed
or whose identity is not the digest of its own content. Given an expected
identity (`--expect`), it refuses a folder with any other identity, compared
exactly. Its walk is iterative and depth-bounded, the manifest is
size-bounded, each file (the manifest included) is opened with `O_NOFOLLOW`
and `O_NONBLOCK` where the platform has them (POSIX) and checked, everywhere,
by device and inode to be the file the walk saw, and every failure is a
refusal that names its path. The walk is not race-free against a process
that writes the folder while it runs. So a folder that verifies holds
exactly the listed files, byte for byte, and no empty directory. Not covered:
file modes, modification times and NTFS alternate data streams. It detects corruption and
naive modification; it is not a signature and not tamper-proofing. Without an
expected identity carried from outside, anyone who can write the folder can
change a file and recompute the manifest, and any process running as the
same user can change the files and the checker alike.

**A run unseals the folder.** The interpreter writes `__pycache__` beside
what it imports, and `verify` refuses it. Whatever launches from a payload
that must stay verifiable starts the interpreter with bytecode writing off
(`-B`); that is a requirement on the launch wiring, which does not exist yet.
`--smoke` runs the folder, so a smoked folder is operator evidence about the
payload, not the payload, and the builder says so.

**The developer bundle.** It is still installed for the interpreter running
the build, so it is not a deterministic payload and carries no manifest; like
the payload, it now needs a clean commit, is copied from the commit's blobs,
and its marker carries no `built_at`.

**Not established.**

- The two builds run on one runner image. That shows the build is a function
  of its pinned inputs on that image, with the host inputs CI varies; it does
  not show that a second machine agrees.
- No CI job runs the payload's interpreter, and none runs the verifier's
  tests on Windows: the `windows-runtime` job fails on any skip, and several
  of these tests need POSIX (a FIFO, a non-UTF-8 name, a case-sensitive file
  system). The reparse-point refusal is exercised through a constructed status
  that carries the Windows attribute, not through a junction; Windows'
  hard-link count and case-insensitivity are inferred, not measured.
- Nothing runs `verify` at launch yet, and no installer exists yet.
- What the runtime writes into the folder besides bytecode has not been
  enumerated.
- The uv binary is identified by the version it reports, except where it is
  installed from `build-tools.txt`.
- Every measurement is of a Linux build; no build on a Windows host has been
  measured. On Windows the walk's device-and-inode check compares two
  CPython code paths whose agreement is assumed (a disagreement refuses every
  file), and any reparse point is refused, so a file a cloud-sync or
  compression feature stores as one is refused too.
- `docs/ARCHITECTURE.md` and the runtime-input audit do not yet name the
  module and its two inputs (the manifest, and the folder's bytes).

**Serves.** A-020's EXE-first direction, whose installer needs a payload with
an identity; and A-023's open finding that nothing required the builder's
interpreter and the archive to agree. The lock closes the builder's side by
construction (the target's tags no longer come from the builder); the
archive's side is the pins' agreement rule.

## A-041 The architecture gate reads its contract and its modules one way

**Assumption.** `scripts/check_architecture.py` reads the architecture
contract into three indexes, modules by id, modules by name and layers by
id, finds each module's file from its name, and applies every dependency,
layer and process rule through them. Each shape below was measured passing
this gate while the gate read the contract or the tree one way and the file,
Python or `nornyx check` read it another. Each is now refused as a named
violation:

- **A key stated twice.** A module id, a module name or a layer id that a
  second declaration states again (`_declared_once`), and a key stated twice
  in one mapping anywhere in the contract. The loader that reads the
  contract is SafeLoader with one method observed (`_ContractLoader`): the
  library builds each mapping, its merges included, and only then are the
  keys it flattened and built read back from its own cache, so a key the
  flattened mapping holds twice is noted. That includes a key a YAML merge
  (`<<`) supplies and the mapping also states, and a key two merges both
  supply. Nothing is built, changed or reordered, so the document, and every
  error, is the one `yaml.safe_load` gives. A repeat is reported once, where
  it is written.
- **A module name that is not an importable spelling of one file.** A
  declared name must be dotted Python identifiers and the exact name
  discovery produced, and every rule reads the one file discovery found
  under that name (`_source_of`). A path built from the name took
  `demo_app/store`, `demo_app//store`, `demo_app./store` and, on Windows,
  `demo_app.Store` to `store.py`, and an inert `src/demo_app/.store.py` is
  discovered as `demo_app..store`. Discovery itself refuses two files whose
  dotted names are equal ignoring letter case, an `__init__` in any letter
  case being its package, such as `demo_app/store.py` beside
  `demo_app/store/__init__.py`, `demo_app/Store/__init__.py` or
  `demo_app/store/__Init__.py`; and it refuses a `.pyw`, `.pyc`, `.pyo`,
  `.pyd` or `.so` file, its suffix in any letter case (see the amendment
  below), which Python can import and this gate cannot
  read, except interpreter-tagged bytecode in a `__pycache__` directory,
  such as `store.cpython-313.pyc`, which only caches a source beside it (a
  `.py` or an untagged `.pyc` there is importable, as
  `demo_app.__pycache__.name`, and is judged like any other file); and any
  symbolic link or junction under `src`,
  which Python imports through and the discovery walk does not follow.
  None of these needs a contract edit except a second declaration.
- **A value outside nornyx's identifier syntax, a list that is not a list,
  or an undeclared layer.** Module ids, layer ids, each module's layer, and
  every entry of `depends_on` and `may_depend_on` must be strings of at most
  160 characters matching `[A-Za-z0-9][A-Za-z0-9._:@/-]*`; `depends_on` and
  `may_depend_on` must be lists where present; and every layer a module or a
  layer names must be declared.
- **A process in a layer the process rule did not name.** The rule now
  allows process capability in `layer.adapter` and `layer.infrastructure`
  only, and every other layer delegates, including one declared later. It
  named the three layers that delegate before.

A violation quotes a contract value within a fixed bound. The report lists
the checks as `unique_declarations` and `declared_identifiers_and_names`.
The tests, in `tests/test_architecture_security.py`, are
`test_the_planted_layer_violation_is_refused_on_its_own`,
`test_a_repeated_key_is_refused_by_name` (five repeats, each after and
before the statement it repeats),
`test_without_the_refusals_a_repeated_key_hides_the_violation`,
`test_every_mapping_is_checked_once_with_keys_compared_as_the_loader_builds_them`,
`test_a_merge_inside_ordered_pairs_is_refused_as_the_loader_refuses_it`,
`test_a_document_with_two_construction_errors_fails_as_the_loader_fails`,
`test_merges_the_loader_resolves_are_read_as_it_reads_them`,
`test_the_report_names_both_new_checks`,
`test_a_module_name_is_held_to_its_spelling_on_disk`,
`test_a_name_discovery_reaches_by_another_file_is_refused`,
`test_a_link_under_the_source_tree_is_refused`,
`test_a_source_file_in_a_cache_directory_is_read_like_any_other`,
`test_an_identifier_or_layer_nornyx_would_refuse_is_refused`,
`test_a_listed_reference_is_held_to_the_same_rule`,
`test_a_list_written_as_one_string_is_refused`,
`test_a_layer_not_named_as_executing_may_not_start_a_process`,
`test_a_violation_quotes_a_value_within_a_bound` and
`test_a_module_id_is_held_to_the_syntax_and_its_bound`.

**Measured before the change**, on copies of this tree at `c5fd23f`: the
gate on Windows, and `nornyx check` with the `nornyx` 1.11.0 of the `demo`
extra on Linux. An application module importing `demo_app.store`, which is
in the infrastructure layer, is refused by the gate (exit 2) and by
`nornyx check` (`ARCH_DEPENDENCY_DIRECTION_VIOLATION`). Each of the following
took the gate to `violations: []` at exit 0:

- a second declaration of `demo_app.store` under a new id, in
  `layer.application`, with the module's edge naming that id; and the store
  renamed `demo_app/store`, or `demo_app..store` beside an inert dotfile,
  next to such a declaration. For these `nornyx check` reported exactly what
  it reports for the unchanged copy;
- a package beside the store importing `subprocess`, with the contract
  unchanged: `src/demo_app/store/__init__.py`, the same as `__init__.pyw`,
  as a sourceless `__init__.pyc`, or, on Windows, as `__Init__.py`; and the
  store renamed `demo_app.Store` beside an empty `src/demo_app/Store/`
  package and a second declaration; and compiled bytecode as an untagged
  `src/demo_app/__pycache__/evil.pyc`, imported from the HTTP surface;
- a second `module.persistence` in that layer, and a second
  `layer.application` that may depend on `layer.infrastructure`
  (`ARCH_DUPLICATE_ID`);
- a second `layer` line in the store's own declaration, and that declaration
  taking `layer.infrastructure` from a merge while stating
  `layer.application` itself (`PARSE_ERROR`);
- a second application layer whose id has a Cyrillic letter or a trailing
  space, and a `may_depend_on` or `depends_on` written as one string, which
  the permission rules read as a set of its characters
  (`GOVERNANCE_BLOCK_SCHEMA_INVALID`);
- a module in the undeclared layer `layer.applicatoin`, and a module in
  layer `yes` beside a declared layer `on`, which YAML 1.1 reads as the same
  `True` (`ARCH_REFERENCE_UNKNOWN`);
- a declared `layer.application-2`, named "Application", holding a module
  that imports `subprocess`, for which `nornyx check` reported nothing.

A repeat placed before the statement it repeats was refused, but for the
module's violation and not for the repeat, so moving the line was enough to
pass. With both repeat refusals taken out of a copy of the checker, each of
the five repeats passes again
(`test_without_the_refusals_a_repeated_key_hides_the_violation`).

**What it does NOT establish.**

1. **The gate does not choose.** Two readings are refused, not reconciled,
   so the contract or the tree has to be corrected before the gate passes.
2. **Merges are the loader's.** A key a merge alone supplies is stated once
   and accepted, as `nornyx check` accepts it. A key two merges both supply
   is refused, and `nornyx check` refuses that shape too (`PARSE_ERROR`). No
   contract in this repository uses a merge key, an anchor or an alias.
3. **Keys compare as the loader builds them, which is not always as nornyx
   reads them.** `1` and `0x1` are one key, and `nornyx check` refuses that
   mapping too. `yes` and `on` are one key, `True` to YAML 1.1, so the gate
   refuses a mapping holding both, while `nornyx check` reads two keys and
   accepts it. `yes` and `'yes'` are two keys to the gate and one to
   `nornyx check`; no key the gate reads is spelled either way. A bare
   `yes`, `no`, `on`, `off`, `true` or `false` as an identifier is a boolean
   to YAML 1.1 and is refused; `nornyx check` reads the first four as
   strings. Quoting it is enough.
4. **Not every shape `nornyx check` refuses is a two-way reading.** A layer
   that lists itself in `may_depend_on`, a `depends_on` entry naming no
   declared module (it only removes permission), a repeated entry in a list,
   and a module with no `depends_on`, or a null one, still pass the gate,
   which reads them as no permission. A module id or name that is not a
   string ends the run with a traceback rather than a named violation, as
   before; it fails closed. The other way round, a module file whose name is
   not an identifier, such as `my-mod.py`, can no longer be declared, and a
   package's `__init__` is still not read as a declared module; Python
   imports the first only through `importlib`, and this repository has
   neither. A Windows junction is refused through the reparse-point
   attribute, which `test_a_link_under_the_source_tree_is_refused`
   exercises only on a host that cannot make a symbolic link; elsewhere it
   builds a symbolic link instead. Any other Windows reparse point under
   `src`, such as a cloud placeholder, is refused as a link too.
5. **The process rule is decided by layer.** Process capability is allowed
   in two layers by id. Which layer a module belongs in is the contract's
   statement; the gate does not judge it.
6. **One contract, as this gate reads it.** Only
   `.nornyx/contracts/architecture_governance.nyx` is covered, and only as
   this gate reads it. The tests that read the contract themselves, such as
   `test_no_declared_dependency_crosses_a_layer_its_own_layer_forbids`, still
   build their own indexes and rely on the gate refusing first. What
   `nornyx check` does was measured for the shapes named above, at 1.11.0,
   and for nothing else.

**Amendment (letter case).** Discovery compared suffixes exactly, so the
statement above that it refuses those suffixes, and the reading of every
`.py` file, held only for lower-case suffixes. CPython on Windows matches a
file's suffix and a package's `__init__` in any letter case and a module
name exactly. Measured with CPython 3.13.15 on Windows 11, `PYTHONCASEOK`
unset: `evil.PY` and `evil.Py` import as `evil`, `win.PYW` as `win`, a
sourceless `byte.PYC` as `byte`; `__INIT__.PY` and `__Init__.py` each make
their directory a regular package; `evil.py` does not import as `Evil`; and
the interpreter wrote `m.cpython-313.pyc` into an existing `__PYCACHE__`
directory. On Linux, with the same version, none of those suffix spellings
imports, and both `__init__` spellings leave a namespace package. So a Linux
CI run passed `src/demo_app/evil.PY` beside an import of `demo_app.evil`
that runs on Windows only, at exit 0. The rule now is the one
`_is_package_init` in `scripts/check_architecture.py` states: every comparison
of a suffix, of `__init__`, or of the `__pycache__` a cache file sits in folds
letter case, and no comparison of a dotted name does. The capability table
reads the files discovery found rather than walking the tree again with a
case-sensitive glob, and a package's `__init__` in any letter case anchors
the relative imports inside it. Two files one letter case apart, such as
`store.py` beside `store.PY` or `Store.py`, are refused as one name, as
before for the second pair. Under the checker before this change, of the
sixteen trees of
`test_letter_case_never_changes_what_discovery_decides`, ten other spellings
passed at exit 0 where the lower-case spelling is refused, two were refused
where it passes (an inert `__Init__.py`, and a tagged cache in
`__PYCACHE__`), three were refused with fewer violations, and one agreed.
The other tests are
`test_two_files_one_letter_case_apart_are_one_name_and_refused` and
`test_a_declared_module_is_read_whatever_the_case_of_its_suffix`.

What the amendment does NOT establish:

1. **`PYTHONCASEOK` is not modelled.** With it set, CPython on Windows also
   matches a module name in any letter case: measured, `evil.py` imports as
   `Evil`, and `import SUBPROCESS` loads the standard library's
   `subprocess.py` and its `run`, which no dependency or process rule of
   this gate recognises; `-I` ignores the variable. It is read from the
   interpreter's environment, not from the source tree, and whoever sets it
   can set `PYTHONPATH` too, so the gate's claim is about the tree under
   CPython's default import rules.
2. **macOS and case-sensitive Windows directories were not measured.** From
   CPython's source, macOS matches the suffix exactly unless `PYTHONCASEOK`
   is set, and a Windows directory made case-sensitive matches as Linux
   does. Folding there reads or refuses a file Python would not import,
   which is the fail-closed direction.
3. **Two of the ten mutants are killed by the violations alone.** Taking the
   fold out of the relative-import anchor, or out of the first-party package
   set, changes the violations of a tree and not its exit code, because each
   tree that separates them is refused for an undeclared module anyway. The
   other eight change an exit code.

**Serves.** BRD-004's "Architecture separates API, application services,
agentic flow, governance, persistence, and UI.", which the gate's
dependency, layer and process rules check, by keeping its reading of the
contract and of the source tree a single reading. No functional BRD
requirement is implemented.

## A-042 The installer compiler is built from pinned source, and its source pin is a trust-on-first-use ceiling

**Changed by A-070.** As first written, the toolchain jobs read no cache,
and the table below says so. A-070 gives the `nsis-toolchain` job one: the
build packages of earlier runs of the same lock, each taken only when its
size and SHA-256 are the locked ones, so the lock binds a cached package as
it binds a downloaded one. The row is kept as first written.

**Assumption.** The installer compiler is NSIS 3.13, built by
`scripts/windows_installer/build_nsis_toolchain.py` from the upstream source
archive, inside the Ubuntu 24.04 image pinned by digest, with no network, over
build-tool packages pinned by size and SHA-256 from a dated archive snapshot.
It is not a distribution package. Upstream fixed two local privilege
escalations in the plug-in directory handling of installers that run as SYSTEM
(NSIS bugs #1315 in 3.11 and #1326 in 3.12; the archive's own release notes
describe both), and both fixes live in the stub and plug-ins an installer
carries, so the stubs and plug-ins must be built from fixed source and not only
the compiler. Every Ubuntu series that publishes NSIS carries 3.10 or older
(Launchpad, queried at 2026-10-03T10:01Z), so no package can supply them. This
entry says what the pins establish and what they do not; nothing here is about
an installer, which a later change builds with this compiler.

**The provenance class of the source is a trust-on-first-use ceiling, not
authenticated upstream provenance.**

- No upstream cryptographic release signature is available to Forge. The
  release lists six files (SourceForge, queried at 2026-10-03T10:01Z), none a
  signature or a checksum file; and the upstream Git tag and commit are
  unsigned (the tag object and the commit report `verified: false` with the
  reason `unsigned`).
- The SHA-256 pinned in `nsis-toolchain.json` establishes exact byte identity
  for subsequent builds, not publisher identity: it is the digest of the
  archive as first fetched, and nothing authenticates who made it.
- The size and MD5 that SourceForge publishes for the archive, and the
  agreement of the extracted source with the upstream Git tree, are
  corroboration and consistency checks. They are not cryptographic
  provenance. The MD5 is published beside the file by the same project.
- The Git mirror is not an independent authenticated provenance channel. It is
  a second copy of the same project's material, reachable through a second
  host, and it is not signed either.
- Any mismatch, and any later change to the pinned source, its published
  metadata or the Git tree, fails closed and requires a new governed admission
  of the pins; nothing in the build edits a pin to make it pass. Every build
  checks the archive's size, SHA-256 and MD5, so a different archive fails
  closed there. The published metadata and the Git tree are compared with the
  pins only when `against-tag` is run, which the `nsis-source-corroboration`
  job does when the workflow is dispatched by hand and nothing does otherwise:
  a change nobody runs that comparison to see is not noticed.

What is pinned for the source: the exact release location and version, the
byte size (1,819,771), the SHA-256, the MD5 SourceForge publishes, the upstream
release tag object, the commit it names and that commit's tree. Measured
2026-10-03: the archive's SHA-256, size and MD5 were identical from four
SourceForge download hosts (`downloads.sourceforge.net`, `master`, `cfhcable`
and `pilotfiber`), the MD5 and size equal the values in SourceForge's own
listing for the release, and of the 836 files in the archive 629 are
byte-identical to the tagged tree, 205 differ only by CRLF line ends, one
(`Docs/src/bin/halibut/version.c`, in documentation that is not built) differs
by a version-control keyword, and one (`ChangeLog`) is in the archive only. The
archive holds no executable or library member. `build_nsis_toolchain.py
against-tag` repeats that comparison against the live tag and listing; it is not
a per-commit gate, since a commit's CI should not depend on those two services,
and it runs when the pin is made or renewed and when someone dispatches the
workflow.

**How the build is held to its pins.**

- **The archive.** It is fetched from the pinned location, or from a fallback
  that is only another location for the same bytes, and kept only when its
  size, SHA-256 and MD5 are the pinned ones (one byte beyond the pinned size is
  read at most, within a time budget). A location that cannot be read, or that
  answers with something else, is passed over for the next; if none gives the
  pinned bytes the fetch is refused. It is unpacked by this script, after every
  member has been checked: a link, a device, a pipe, an absolute or `..` or
  backslash or non-canonical name, a name outside the one pinned root folder, a
  repeated name, a folder spelled two ways that differ only in letter case, a
  member below a file, and an archive of too many members or too many bytes
  refuse the whole archive before anything is written. Only regular files and
  folders are created, with fixed modes and the pinned time.
- **The packages.** `nsis-build-debs.json` lists every package the build
  installs over the image (66 over 92), each with the snapshot URL, size and
  SHA-256 the signed index states, and the image's own package list. Each is
  fetched and refused on any difference, into an empty folder, so a package the
  lock does not name is never installed. Inside the container, which has no
  network, `build-inside.sh` installs only those files with dpkg, by absolute
  path, in rounds (dpkg refuses a package whose Pre-Depends is unpacked but not
  yet configured until a later round; apt cannot install this set of local
  files), and then the installed set must equal the lock's exactly or the build
  stops. The package lists are never refreshed and no cache is read.
- **The image and the container.** The image is named by the digest of its
  linux/amd64 manifest. The build container has no network, no socket, one
  writable mount (the output folder), every capability dropped but the seven
  dpkg needs, and is killed if it outlives its time limit. The scripts in the
  source archive do not run as root: the install is root's, and the compile, and
  every program it built that the script runs, run as an ordinary user with
  the capability sets emptied and no way to gain privilege, so they cannot
  change the installed tools or the checks that follow.
- **The compiler's data folder.** makensis takes its data folder (stubs,
  plug-ins, includes) and its `nsisconf.nsh` to be the PARENT of the folder it
  runs from, and reads them from there. The build therefore installs the
  compiler one folder down (`PREFIX_BIN=/out/nsis/Bin`, so the compiler is
  `Bin/makensis` and the data folder is the tree itself); installed beside
  its data, makensis would read both from outside the pinned digest, and
  `nsisconf.nsh` can run commands. Every consumer in this change runs it with
  `NSISDIR` set to the tree, `-NOCONFIG` and a throwaway `HOME`; a later consumer
  must do the same.
- **The output.** Nothing the container wrote is trusted to be only files. The
  host reads the output folder by lstat: it must hold exactly the tree, and the
  tree, the root included, may hold no link, pipe, device, socket or
  set-user-id or set-group-id file. What is uploaded is a copy made by a host
  process, with plain modes, beside a `files.json` created exclusively, never the
  folder the container wrote and never through a path it could have pointed
  elsewhere.
- **The result.** The compiler must report `v3.13`; no Windows binary the build
  produced may import libwinpthread (the win32 thread model only), and a
  scan that cannot read a file stops the build; imports of the GCC runtime are
  printed, not refused, since the resource-only UI files under `Contrib/UIs`
  import libgcc_s and are never run. Two builds, on separate runners from the
  same pins, must agree on every file's bytes and on the executable bits their
  jobs recorded, and equal the digests pinned under `outputs`; the digests
  compared are those of the downloaded bytes, never those a leg wrote about
  itself. The `verify` command fails on any difference and while `outputs` is
  null, and prints what it measured. The pinned outputs are those of CI run
  37122873329 on commit 0ee88c2 (two legs on separate hosted runners, 312 files,
  byte-identical), which also equal a build of the same pinned inputs under
  Docker on a developer machine. The tree digest (`tree_digest`: every regular file's path and
  SHA-256, in byte order) is one definition for every consumer of the tree.
- **An unpinned tree.** `check-tree` refuses a tree that is not the pinned one,
  and would refuse ANY tree if `outputs` were null, unless `--allow-unpinned`
  were given. The outputs are pinned and no workflow step passes the flag; a test
  requires the flag exactly when the outputs are null, so resetting them cannot
  quietly switch the check off.
- **A smoke installer.** `nsis-smoke.nsi` is compiled with the new compiler
  and run on a Windows host. The compile runs inside the pinned image with no
  network and no capability, the tree and the script mounted read-only and
  only an output folder writable, with warnings treated as errors (NSIS 3.13
  prints them as `warning: ...`, `warning <code>: ...` and `N warning(s):`).
  The installer selects `Target x86-unicode`, asks for no privilege, reads its
  process token through the System plug-in, runs a child through nsExec and
  reports the child's exit code and output and the compiler version it was
  built by, and when run elevated exits with the refusal code. The job fails on
  any other result. The Windows run executes the freshly built stub and plug-ins
  as the runner's administrator: an ephemeral host with a read-only token, and
  that is the stated limit of what binds it.
- **The lock's author.** `resolve_nsis_debs.py` wrote the lock. It is not
  `apt`; it fetched each suite's `InRelease`, checked its OpenPGP signature
  with `gpgv` against the Ubuntu archive keyring (the 2012 and 2018 archive
  signing keys), checked each `Packages.xz` against the signed listing, and
  resolved the closure itself. It refuses a signed Release file that is for
  another suite or codename, or dated after the snapshot, and the lock records
  the digest of each `InRelease` and the size and hash of each index, so the
  chain can be checked again from the repository. As a second opinion,
  `apt-get -s install`, given only the locked files as its package source and
  the image's package list as its installed state, chose exactly the same 66
  packages and removed nothing (2026-10-03T09:50Z). The tool is kept so the lock
  can be renewed on purpose.

**Where input an attacker controls enters, and what binds it.**

| Location | Used when | Bound by |
|---|---|---|
| the SourceForge response, or a fallback host's | the fetch | the pinned size, SHA-256 and MD5; refused before anything is written |
| the archive's members | the unpack | the refusals above, all checked before the first write; this script, not `tarfile`, creates the files |
| the build scripts inside the archive (`SConstruct` and the Python it runs) | the build | their bytes are fixed by the source pin; the container has no network, no secret and no socket, the source is mounted read-only, only the output folder is writable, and they run as an ordinary user with no capability |
| what the container wrote into the output folder | after the build | read by lstat; the folder must hold exactly the tree, with no link, pipe, device or set-id file; a host-made copy is uploaded, and `files.json` is created exclusively |
| the built compiler and its data folder | the smoke compile | the compiler runs inside the pinned image with no network and no capability, the tree read-only, `NSISDIR` and the configuration fixed (the data folder is otherwise the parent of the compiler's own folder) |
| the built stub and plug-ins, in the smoke installer | the Windows run | not bound: stated limit, an ephemeral runner administrator with a read-only token |
| the package files | the fetch and the install | the lock's URL, size and SHA-256 for each; an empty folder, so only the lock's files exist; the installed set compared with the lock |
| the container image | the pull | the manifest digest |
| the snapshot service and the registry | the lock, the pull | hashes from the signed index; the digest |
| the runner's own Python and Docker engine | the fetch, the hashing, starting the container | not bound: stated limit, they compile nothing |
| the artifacts passed between jobs | the comparison, the smoke build | each consumer checks what it received: `files.json` against the bytes (the compiler's and the tree's digests included), and the tree against the pinned outputs before the compiler in it is started |
| a cache | never | none is read or written |
| a pull request from a fork | the workflow | a read-only token, no secret, no privileged trigger; a pin changes only through a reviewed diff |
| files the job's own account can write between its steps | each step | not bound: stated limit, the runner is trusted for the length of the job |

**Boundary touch: the canonical text rule.** This change edits one path outside
the toolchain's own files, `src/nornyx_forge/governed_subject.py`, which decides
how governed files are hashed. `CANONICAL_TEXT_SUFFIXES` gains `.nsi`, `.nsh`
and `.ps1` (five lines added, one removed), so the toolchain's sources are
hashed as LF text like the `.sh` beside them (`.gitattributes` keeps them LF on
every checkout) instead of raw. The first CI run needed it: the governed-text
test refused `nsis-smoke.nsi` as governed text outside the rule. It is named
here, in the architecture contract's declared change
`architecture.canonical_text_rule` (architecture impact none, security impact
minor, proposed, with the same approval and separation of duties as the other
entries, which the change record derives from), and in the change record. The
alternative, renaming the file with a `.txt` suffix, was not taken.
**No existing digest changes.** Measured on 2026-10-03 on main at `0a274a7`, the
base of this change:

```
git ls-tree -r --name-only 0a274a7 | grep -c -i -E '\.(nsi|nsh|ps1)$'
0
```

none of the 342 tracked paths has one of the three suffixes, in any letter case,
so no file that was hashed before is hashed differently now. At the head the
same command lists exactly `scripts/windows_installer/nsis-smoke.nsi`. What the
touch does change: a governed file with one of the suffixes that carries CR
bytes is now refused by the subject observer instead of hashed raw. Not
established: the effect on a checkout that rewrites line endings outside what
`.gitattributes` governs.

**The release closure gate.** The closure gate in
`docs/governance/RELEASE_CONTRACT_V1.md` lists the remote CI results v1 closes
on. Its remote-CI line now also names `nsis-toolchain`, `nsis-toolchain-verify`,
`nsis-smoke-build` and `nsis-smoke-windows`, so a failed or cancelled NSIS build
cannot stand beside a passing gate. `nsis-toolchain` is named as well as the
jobs that need it, because a job whose needed job fails is skipped, not failed.
`nsis-source-corroboration` is not named: it runs only when the workflow is
dispatched, so on a push or pull request it is skipped. This edits the authored
text of a governance document that lies outside the architecture boundary
(`src/`, `scripts/check_architecture.py` and `docs/ARCHITECTURE.md`), so there
is no declared change for it. The check is two-way. `tests/test_hostile_probe_job.py`
already required every name the line carries to be a job, or a matrix of
interpreters, in the workflow. It now also requires every job of the workflow to
be named by the line or listed, with a reason, as outside it, and refuses a
named job that carries an `if`, continues on error, or needs a job the line does
not name. Listed as outside the gate: `nsis-source-corroboration` (dispatch
only), and `windows-runtime` and `windows-payload`, which the line did not name
before this change; whether it should is a separate decision and is not made
here.

**Not established.**

- Who published the source. The ceiling above is the whole claim.
- That another distribution, another image, another compiler version or
  another set of packages gives the same bytes. Two builds on two runners from
  one image and one package set show only that the output is a function of its
  pinned inputs.
- That the outputs are the same for any other input. They were measured in CI
  run 37122873329 on commit 0ee88c2: two legs on separate hosted runners,
  byte-identical, with the stubs and plug-ins built by GCC 13 and binutils 2.42
  and the smoke installer running on `windows-latest`; and they equal a build of
  the same pinned inputs under Docker Desktop on one machine on 2026-10-03
  (about three minutes, `makensis -VERSION` printing `v3.13`, no libwinpthread
  import). The same image digest and `.deb` set were used throughout; nothing
  here shows another distribution, image or package set agrees, and a renewal of
  any pin needs new outputs.
- The `.deb` files carry no signature this build checks. Their trust rests on
  the signed index's hash for each, and on the snapshot service serving the
  bytes it signed.
- The keyring `gpgv` trusted when the lock was made is the one installed with
  the maintainer's Ubuntu release (`ubuntu-keyring` 2023.11.28.1); that its
  fingerprints are Ubuntu's was read from that keyring, not confirmed against a
  second source.
- The GitHub runner's own Python and Docker engine are not pinned. They fetch,
  verify and hash, and start the container; they compile nothing.
- Docker Hub's anonymous pull limits can fail the pull step; a failure is a
  refusal, not a fallback.
- The built tree's executable bits are recorded in `files.json` and compared
  between the two builds, but a workflow artifact does not preserve them, so a
  consumer that downloads the tree sets the compiler executable after checking
  the digests, which do not cover modes. The tree digest covers file paths and
  bytes only: an empty folder is not in it.
- The host-side copy of the build output opens each file without following a
  link, creates its copies and `files.json` exclusively, and hashes each file
  as it copies it. Those three guards matter only against something that
  changes the folder while it is being read, and no test exercises that.

**Serves.** A-020's EXE-first direction: an installer is compiled by a
compiler whose bytes Forge can name. An installer's own refusal to run
elevated cannot make up for a fault in the compiler's stub or plug-ins, since
the plug-in extraction the fixes concern happens before any refusal can run. No
functional BRD requirement is implemented.

## A-043 ForgeSetup.exe is an unsigned per-user installer compiled with the NSIS built from pinned source, every CI build of it is test evidence only, and what it protects is bounded

**Assumption.** The Windows delivery is `ForgeSetup.exe`, built by
`scripts/build_windows_installer.py` from the deterministic payload of A-040
with the NSIS script `scripts/windows_installer/forge-setup.nsi`. It is
unsigned. It is not an MSI, it registers no service, it updates nothing by
itself, and it has no uninstaller. Windows may show a SmartScreen warning for
a downloaded copy, and Smart App Control, where it is enforced, may block it.
Nothing here claims otherwise.

**The compiler.** The installer is compiled with the NSIS 3.13 tree of A-042,
built from the pinned upstream source archive; A-042 states what that source
pin is (a trust-on-first-use ceiling) and what it is not, and this entry claims
nothing more for it. NSIS 3.11 and 3.12 fixed local privilege-escalation
defects in the stub and plug-ins an installer carries (A-042 names them), so
3.13 carries both fixes. Refusing to run elevated is a mitigation for that class
and does not eliminate it: the installer decides to refuse only after NSIS has
started, extracted its plug-ins into `$PLUGINSDIR` under `%TEMP%`, and loaded
the System plug-in from there, so the code that refuses runs after that load.
That is why the compiler is the fixed release and not an older one with the
refusal as the only defence. The script selects its target itself
(`Target x86-unicode`) instead of taking the compiler's default.

**Every `ForgeSetup.exe` this repository's CI builds is test evidence only: it
is not a distributable and not a release candidate.** It is unsigned, no
release process exists that would make one a candidate, and CI artifacts,
including those of runs of pull requests from forks, are unsigned test
artifacts kept for a few days; the CI jobs are not a release channel.

**What it does.**

- **It refuses to run elevated.** It reads its own token (`TokenElevation`)
  and asks `IsUserAnAdmin`; an elevated process, an administrator whose
  token is never filtered, and a process whose token cannot be read are all
  refused, the last because an installer that cannot tell fails closed. It
  requests `asInvoker` (the build refuses an executable carrying
  `requireAdministrator`, `highestAvailable` or `uiAccess="true"`), so a
  standard user is never prompted. It refuses because it runs the payload's
  own interpreter to verify what it extracted (below): an elevated installer
  would run files a same-user process can write.
- **It installs per user, in one place.** The location is
  `%LOCALAPPDATA%\Programs\Nornyx Forge`, whatever `/D=` says. A UNC or
  `\\?\` spelling, a location outside the profile directory, a reparse point
  (junction or symbolic link) on the way below the profile directory, a
  location where the longest payload file path would reach 260 characters
  and one where the longest payload folder path would reach 248 (what
  `CreateDirectory` takes) are each refused by name. It writes nothing under
  `Program Files`, `ProgramData` or `HKLM`, writes no registry value,
  changes no `PATH`, and registers no uninstaller.
- **It applies one rule to what is already there. It deletes nothing and
  replaces no existing folder, file or shortcut** (a race between a check and
  the write is the limit, below); the one file it appends to is the log a
  caller names with `/LOG=`. In order: an unfinished earlier install
  (`<version>+<commit12>.partial`) is refused and left in place, with or
  without a receipt; a folder that exists but cannot be listed is refused; an
  absent or empty folder is a fresh install; a non-empty folder with no
  `install-receipt.json` is not its own and is left alone; the same version
  directory is verified, with its own interpreter, against the identity baked
  into the executable (the same payload exits 0, anything else under that
  name fails the verification and is refused); another version is refused:
  upgrade and repair wait for an installer state model; a Start-menu shortcut
  of the installer's name that is already there, of any kind, is refused. A
  failed install leaves its folder for a person to inspect.
- **It extracts, verifies, then renames.** The payload is extracted into
  `<version>+<commit12>.partial` (one `File` per manifest entry, in
  manifest order, with `SetOverwrite off`), verified there by `python -B -I -m
  nornyx_forge.windows_payload verify <folder> --expect <identity>` using the
  folder's own interpreter, and only then renamed to `<version>+<commit12>`.
  A folder that has the final name has therefore verified. The check is
  tamper-evident, not tamper-proof: it detects corruption and naive
  modification and is not a signature (A-040).
- **It writes a shortcut and then a receipt.** One Start-menu shortcut
  (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Nornyx Forge.lnk`)
  starts the embedded `pythonw.exe` with bytecode writing off (`-B`), so
  running Forge leaves the installed folder verifiable, with the install root
  as its working folder, so CrewAI's working-folder-named storage does not
  change from one version to the next. `install-receipt.json` is written last
  and lists exactly what the installer created, by relative path. By schema it
  may not name the person's project, Forge's runtime and seal directories,
  the trust stores, CrewAI's storage or a provider's configuration home (the
  checker refuses each), so a later uninstall or repair that acts on the
  receipt cannot reach them. Nothing reads the receipt yet.
- **Exit codes** are defined once, in the script's `!define EXIT_*` lines. The
  tests and the CI driver read the table from there; the build does not. A
  code a refusal sets is the exit code; the install-failed callback sets the
  generic one only when none was set.
- **Git for Windows is a prerequisite, with a warning.** The installer looks
  for `git.exe` and, if it finds none, says so and records `git: not found`
  in the receipt. The look is advisory (it searches the installer's own and
  the current folder before `PATH`); the authority is the runtime, which
  refuses to start without git, by name.

**What binds a build to its source.** The build refuses anything but a clean
commit; a builder, script, contract, toolchain module or toolchain pin file
that differs from the commit's blob; a payload that does not verify against its
own manifest; a payload whose source commit, lock digest, installer,
interpreter, target and time are not what the commit pins; and a payload with a
file or folder that does not carry the commit's time. For the real installer it
also compares every copy-set file of the payload (the repository's own files)
and the version with the commit's, and refuses a file that differs, a file the
commit does not hold, and a committed file that is missing. Outside the copy set
the payload builder writes two files, the launcher `Forge.cmd` and the bundle
marker `forge-bundle.json` (`GENERATED_FILES`); the build renders both again with
the commit's own writers and refuses a payload whose copy differs, for every
payload. It does NOT compare `pylib/` or `python/` (`UNCOMPARED_ROOTS`) with
anything the commit holds; the payload's identity, the lock digest and the
interpreter archive digest the manifest records are what hold them. Any other
top-level name in a payload is refused: nothing would compare it. The four
small installers CI builds for the refusal checks are built through
`--test-only-synthetic`, which skips the copy-set comparison, and their build
records say `synthetic-test-payload` and list every top-level name that was not
compared, derived from the payload itself, as the real installer's record lists
`pylib` and `python`. The builder's check that its own files are the commit's
runs after it and its modules were imported: it detects a working tree that
drifted from the commit, not code that was already running. After compiling, the build checks that what the container wrote is
one regular file and nothing else, a PE with an `asInvoker` manifest and no
privilege request, with the version, commit and payload identity in its
version-information resource. `ForgeSetup.build.json` binds the executable's
digest to the payload identity, the commit, the script, the compiler tree's
pinned digests and the image; it carries no clock and no path, and it is
operator evidence about one artifact, not governance evidence and not a
signature.

**How the compiler is held to its pins here.** The builder reads the toolchain
pins from the commit and refuses them unless they are complete, agree with
their package lock, and pin the outputs (an installer is never compiled with an
unpinned compiler tree). It refuses a compiler tree whose compiler SHA-256 or
tree digest is not the pinned output, using the toolchain's own `check_tree`
and `tree_digest` (one definition for every consumer of the tree), which also
refuse a link, pipe, device or set-id file anywhere in it. The compiler must
then report exactly `v3.13`. It runs in a container of the pinned image, not as
a process of the build machine's own userland (a container shares the runner's
kernel: this is isolation, not a separate machine), through the toolchain's one
definition of that container (`compiler_argv`, which the smoke compile uses
too): the image pulled by digest beforehand and never pulled by the run itself
(`--pull never`), no network, every capability dropped, no way to gain one, the
invoking user, a read-only root with only `/tmp` as scratch, `NSISDIR` set to the
tree, `-NOCONFIG`, a throwaway `HOME`, the tree, the staged script and the
payload mounted read-only at fixed places, and one writable folder for the
executable. Warnings are counted once each: when the compiler prints its
closing `N warning(s):` summary, N is the count and the warnings it printed
where they occurred may not number more; with no summary, those lines are the
count; two summaries, or more warning lines than the summary says, are refused
as output the build does not read. The count is printed and recorded in the
build record; warnings are not refused, because no compile of this script with
this compiler had been observed when this was written. In CI
the `windows-installer` job needs `nsis-toolchain-verify`, so it starts only
after the two toolchain builds were compared with each other and with the
pinned outputs, and it checks the downloaded tree against the pins again before
it makes the compiler executable; a workflow artifact does not keep the
executable bit, and the digests do not cover modes (A-042).

**What CI establishes, and what it does not.** The `windows-installer` job
builds the payload and the installer twice from two checkouts (another
checkout path, another interpreter path) and compares the bytes of the
executable, its digest and its record. The `windows-install` job downloads
the first build's artifact on `windows-latest`, checks it against its record,
and runs `scripts/windows_installer/standard_user_checks.py`: as the
runner's administrator (the installer must refuse and leave nothing), then as
a local account created in the Users group alone. As that account it
provokes the refusals (paths of 297 characters, which does not run the
259/247 boundaries; a moved `Local AppData` shell folder, outside the profile
and as a UNC path; a junction at the install folder; a folder holding files
that are not Forge's; an unfinished earlier install with and without a
receipt; a shortcut-named file and a shortcut-named folder; a Start-menu
folder it cannot write to, which fails the install after the folder is in
place and writes no receipt); installs the real installer into an existing
empty folder and into an absent one; checks the receipt, the shortcut's
target, arguments and working folder, the ACL of the version folder and of a
file in it (and of the root where the installer made it) -- no principal beyond
SYSTEM, Administrators and the user, and the same access as a control made by a
plain mkdir or copy by the same user in the same parent; the explicit-versus-
inherited mark is not judged, because an earlier CI run showed every object the
installer made carrying explicit ACEs and only that control can say whose doing
that is, and the check is shown able to fail on a folder with an extra ACE
planted on it -- the registry places
an installer registers itself in (`Uninstall` and `App Paths` as subkeys,
`Run`, `RunOnce` and the user's `Environment` as values) and the machine
`PATH`, and the folders an installer could leave state in; runs the same
payload again; tries another version and other bytes under the same version;
starts the runtime from the shortcut's own command line, joins it, stops it,
starts it again and verifies the folder is still the payload; and installs
with no git and no Python on `PATH`. The refusals are exercised with
installers built from tiny sealed payloads, because each happens before
anything is extracted. Each refusal is judged by its exit code AND by the
installer's own log line, so a run that did nothing cannot pass as one.

**The release closure gate.** Its remote-CI line in
`docs/governance/RELEASE_CONTRACT_V1.md` now also names `windows-installer` and
`windows-install`, so a failed or cancelled installer build or install run
cannot stand beside a passing gate. `windows-installer` needs
`nsis-toolchain-verify`, which the line already names, and `windows-install`
needs `windows-installer`; both are named because a job whose needed job fails
is skipped, not failed. This edits the authored text of a governance document
outside the architecture boundary, as A-042 did; the two-way check of A-042
(`tests/test_hostile_probe_job.py`) holds it, and refuses each of the two names
dropped from the line.

**The threat model, by location.** "Same user" means a process running as the
person who runs Setup, which can already write the folders below.

| Adversary-controlled location | Used when | Bound by | Limit |
|---|---|---|---|
| The downloaded `ForgeSetup.exe` | before it runs | the build record and `.sha256`, which CI compares with the artifact | unsigned: whoever replaces the file replaces the identity it carries; the installed copy's check protects against corruption, not against a different installer |
| The folder that holds `ForgeSetup.exe` (typically Downloads) | at start, and by `SearchPath` for git | none | any same-user process can write there, and a DLL placed beside the installer is a classic planting location; the loader searches that folder for libraries; the git look also searches it |
| `$PLUGINSDIR` under `%TEMP%` | before `.onInit`, and for the life of the run | the stub and plug-ins of NSIS 3.13, which carry the 3.11 and 3.12 fixes for this folder (A-042) | the per-user temporary folder is writable by any same-user process; what those fixes cover is upstream's statement, not measured here; the elevation refusal runs after the System plug-in is loaded |
| The command line (`/D=`, `/S`, `/LOG=`, `/NCRC`) | at start | `/D=` is overwritten in `.onInit`; `/NCRC` skips only NSIS's own checksum, and the payload's identity check follows regardless; `/LOG=` is an opt-in path the caller chose, opened for append | the log is written wherever the caller points it |
| `%LOCALAPPDATA%` (from the user's `User Shell Folders` registry value, which a standard user can write) and the profile directory (from the token's profile path) | at start | must be a plain drive path inside the profile directory; checked by prefix | a same-user process can move the shell folder, but only to somewhere the prefix check then refuses or somewhere inside the profile; a `..` spelling inside the profile passes the prefix check (same user only) |
| Folders on the way to the root, below the profile | at start, and after the root is created | each existing folder is refused if it is a reparse point | no held handle: a link created between the check and the write is followed (same user) |
| The root's existing contents | at start | the rule above; a receipt only marks a folder as Setup's | the receipt is not authenticated; a same-user writer can forge one, or replace an installed folder and its interpreter together |
| `<version>+<commit12>.partial` during extraction | extraction to verification | must not exist beforehand; `SetOverwrite off`; verified before it gets its final name | the verifier is not race-free; a same-user process writing during the window is detected only if it leaves a difference |
| The extracted `python.exe` and verifier | the verification step | the verification runs from the folder just extracted | it executes code from the folder it is checking, as the same user; that is why Setup refuses to run elevated |
| `PATH`, the installer's folder and the current folder | the git look | none | advisory; the runtime's own refusal is the authority |
| The per-user Start-menu `Programs` folder (`$SMPROGRAMS`) | the shortcut check at start, the shortcut write at the end | an existing entry of that name, of any kind, is refused; a write that fails fails the install and writes no receipt | a same-user process can create the entry between the check and the write, which replaces it; and it can edit the shortcut afterwards |
| The receipt | install end | relative paths only; the checker refuses every state-class name | unauthenticated; written last, so a crash leaves no receipt and the folder is then refused as not Setup's |
| The process token | at start | `TokenElevation`, `IsUserAnAdmin`, fail closed | an administrator with UAC off is refused too; a non-elevated process of any other kind is accepted |
| The compiler tree downloaded from the toolchain job | before the compile | the pinned compiler SHA-256 and tree digest (`check_tree`), checked by the builder and by a step before it, after `nsis-toolchain-verify` compared two builds with the same pins; the exact version it reports | a same-user process on the runner could change the tree between the check and the mount (the runner is trusted for the length of the job, as in A-042); the bytes are only as good as the source pin's trust-on-first-use ceiling |
| The payload folder on the build runner | from the build's checks to the compile, and after | it verifies against its own manifest and is compared with the commit as above, then mounted read-only into the compiler's container | a same-user process on the runner could change it between the checks and the mount; only the second build's byte comparison would see a change made to one build and not the other. On Windows the install-time verification uses the payload's own interpreter and verifier, code from the folder it checks |
| The compiler while it runs | the compile | the pinned image, no network, no capability, read-only root, tree, script and payload; one writable folder | what it writes into that folder is read as untrusted: exactly one regular file, then the PE checks; a compiler that wrote a different installer is caught only by those checks and by the second build's comparison, which uses the same compiler |
| The runner image, its Python and its Docker engine | the build | not bound: stated limit, as in A-042 | they hash, check and start the container; they do not compile |
| CI artifacts | after the build | a three-day retention; digests checked against the build record by the next job | unsigned test artifacts, produced for pull requests from forks too; not a release channel |

**Determinism, exactly.** The executable is a function of the payload's bytes
and times (its identity), the script, the generated includes, the pinned
compiler tree and the pinned image; the build reads no clock, mounts every input
at a fixed place inside the container and gives the compiler a fixed
environment, so the host paths of the checkout, the payload and the output do
not reach it. That the compiler produces the same bytes for the same inputs is
expected of it (it stores each file's time, which the payload fixes) and is
measured by CI's two builds per commit on one image, which for this compiler
has not happened yet (below). Not established: any other compiler tree, any
other image, or that a second machine agrees.

**A blocking unknown: the installer has not been compiled with NSIS 3.13.**
No compile of `forge-setup.nsi` with this compiler had been observed when this
was written: not on a development host (the container engine there was not
running and was not started) and not in CI. Whether it compiles with
`Target x86-unicode`, how many warnings it prints, its size, whether two builds
are byte-identical, and every observation of the `windows-install` job with an
installer made by this compiler are therefore unknown. Acceptance of this
installer, and the merge of the change that adds it, are WITHHELD until the
`windows-installer` and `windows-install` jobs pass on the exact commit to be
merged. Those two jobs are not among the branch's required status checks
(queried 2026-10-03T17:26:30Z: the required checks are `demo-contract`,
`strict-authorization` and the four `test` interpreters), so no repository
setting holds a merge back; this statement and the closure gate are what do.

**Not established, beyond the blocking unknown above.** These are limits of
what the installer claims; no CI run of this change closes them, and nothing
here declares the installer accepted. Every artifact described is test evidence
only.

- Behaviour on Windows beyond what the `windows-install` job observes on one
  hosted image, per commit. Only the script's text, its generated includes, the
  builder over a stand-in compiler and a stand-in container, and the job
  structure are held by `tests/test_windows_installer.py` on every Linux run.
- A run on a clean accepted machine by a person: whether a default UAC
  configuration shows no prompt for a standard account; SmartScreen and Smart
  App Control behaviour on a downloaded unsigned copy and on unsigned wheel
  libraries; the shortcut being double-clicked; the browser opening;
  that Setup makes no network connection; behaviour with a roaming or
  redirected profile (a location outside the profile directory is refused);
  Windows on Arm; a language other than English; 8.3 short-name spellings of
  the install folder.
- Whether moving the shell folder in the driver moves what the installer sees
  (the driver expects it to; a run that installs instead of refusing fails the
  observation). The file-path and folder-path limits are run at 297 characters
  only, not at 259, 260, 247 or 248. The refusal for an unreadable token is
  held by the script's text only.
- The installer's size with this compiler and the install time are not
  measured. CrewAI's import tree is what makes the payload large (A-040).
- A compile that outlives its time limit stops the builder, but the container
  is not named and killed as the toolchain build's is; it ends with the runner.
- An install that fails after the rename (the shortcut or the receipt) leaves
  a folder without a receipt, which a later run refuses as not Setup's; a
  person removes it by hand. No uninstaller, repair or upgrade exists.
- The installed Forge is started by the shortcut with `-B`; `Forge.cmd`, which
  stays in the payload for the smoke and for manual use, starts the
  interpreter without it and so unseals the folder. Nothing verifies the
  folder at launch yet.

**Serves.** A-020's EXE-first direction. It relies on A-040 for the payload and
its self-check, on A-042 for the compiler, and on A-017's amendment for CI being
the operator who fetches the pinned interpreter archive. No functional BRD
requirement is implemented.

## A-044 No uninstall or repair path of the Windows install silently destroys the person's state: none exists, and the paths that do exist are bounded and announced

**Measured on Windows once, on an earlier head; not on this one.** The scenario
ran on Windows once, on the head before this one (the `windows-install` job on
`ffa393b`). All 21 comparisons of the specimen held: nothing planted was
removed, added or changed by the 13 replayed refusals, a fresh install, the same
payload again, a failed install, the removal of Setup's own artifacts that the messages direct, or Setup again.
The only failed observations were one driver expectation, in both of its passes:
the words of the refusal for a Local AppData folder moved to a network path. The
installer refused and left the specimen alone; the driver expected the
network-spelling refusal and the installer printed the drive-path one, which the
driver now expects. The head to be merged needs its own run; until the
`windows-install` job passes on it, that half of this claim is a measurement of
an earlier head, not of this one (below).

**The claim.** No uninstall path and no repair path of the Windows install
silently destroys governed user state or provider state. It is a claim about
paths that exist, and it holds in two different ways. For the installer it holds
because there is no uninstaller and no repair: the script registers none, writes
no registry value (so no Add/Remove Programs entry exists), refuses another
version and offers no upgrade, and removes nothing (the script contains no
deletion). For the product's own reset and restoration paths it holds because
each is bounded to the store it resets, is started by a person or is recorded
as a failure, and reports that it ran. This claim does not make an uninstaller safe: any future
uninstaller, repair or upgrade is a new path, and it must be added to the census
and to the scenario below before it can borrow this statement.

**What the claim covers about removal.** It covers what Setup does and the removal of its own artifacts:
the install folder it made, the unfinished-install folder and the folder of a
failed install, which the messages tell a person to remove. No message names the
shortcut Setup wrote, and in the one path where Setup fails after creating it
and before the receipt is written, the message names only the install folder
and the shortcut is left behind (the known limit in the table below).
Where Setup refuses because a path is not its own (a non-empty install folder
with no receipt; a shortcut or other entry of its name that it did not write),
the message names the path and tells the person to move, rename or remove it
themselves. What the person then does with a path that was never Setup's is the
person's own choice and outside this claim.

**What the state is, defined from the code and not from a list.**

- *Governed user state* is what Forge keeps for the person and for its own
  governance, in places the code names. The project folder the launchers pass
  (`--project-dir "%USERPROFILE%\ForgeProject"`, in the shortcut and in
  `Forge.cmd`) holds the capsule store (`capsule\`: `capsule.json`,
  `experience.json`, the produced-application manifest `pam.json` once an
  accepted build has one (A-051), the store marker and the store's own git
  repository), what a
  provider built beside it, and, under a governed subject's root (the project
  folder, for a build over the person's project), the build evidence in
  `.nornyx\runs`, the Nornyx runtime lock in `.nornyx\runtime` and the approval
  ledger (`DEFAULT_APPROVAL_LEDGER`). The seals (`DEFAULT_SEAL_DIR`) hold what
  Forge last wrote to each capsule. The trust stores (`DEFAULT_TRUST_STORE`,
  `DEFAULT_REVIEWER_STORE`) hold who may approve and who may inspect, and sit
  outside the working tree on purpose. The runtime directory
  (`DEFAULT_RUNTIME_DIR`) holds each project's record, lock and log and the
  launch-failure trail. The capsule store holds its own git repository (`.git`),
  its marker (`.forge-capsule`) and its seal marker (`.forge-seal`); the
  ledger keeps a high-water mark beside it (`.highwater`).
- *Provider state* is what a provider or CrewAI keeps in the person's profile
  and Forge does not own: a provider's configuration home (`~\.claude`,
  `~\.codex`), `~\.config`, CrewAI's home folder (`~\.crewai`) and CrewAI's
  storage (`%LOCALAPPDATA%\CrewAI`, named for the working folder, which is why
  the shortcut starts in the install root).
  No code of Forge's own names these (a search of `src/` finds none); a provider's
  command-line tool manages its own home, and CrewAI, running inside the runtime,
  manages its own storage. The registry is outside both: the product
  contains no registry code (a search of `src/` for `winreg`, `HKEY_` and
  `reg.exe` finds none), the installer writes none, and the driver compares the
  places an installer registers itself in before and after.
- The receipt's schema refuses to name any of these (`FORBIDDEN_RECEIPT_NAMES`),
  the driver watches the same classes (`STATE_NAMES`), and the *state specimen*
  (`installer_contract.state_specimen`) plants a labelled stand-in at each of
  them. A test holds the specimen two ways round against the locations above, so
  a move or an addition of one of those locations is a red test. Another test DERIVES the
  names the code classifies as protected state (those two lists and the roots
  the driver observes, and a search of the scripts and the product for any other
  list of provider homes) and requires each to be planted, and its removal alone
  to be reported by the driver, and each planted name to be classified
  (`test_every_name_the_code_classifies_as_protected_state_is_planted_and_its_deletion_is_seen`,
  `test_every_name_the_specimen_plants_is_classified_as_protected_state`,
  `test_every_list_that_names_provider_homes_is_a_source_of_the_derivation`). The
  specimen's files are stand-ins with labelled bytes, not the files the product
  keeps.

**The paths, each with what it can remove and whether it says so.**

| Path | Can it remove the person's state? | Silent? |
|---|---|---|
| Setup, a fresh install | No. It creates the install folder, an unfinished-install folder beside the versions, one shortcut and the receipt, and appends to the file a caller names with `/LOG=`. The script contains no deletion, one `Rename` (its own verified folder), and no `System::Call` that reaches a delete. | Not applicable |
| Setup run again with the same payload | No. It verifies the installed folder with its own interpreter and exits 0 with "Nothing was changed." | Not applicable |
| Setup with another version, other bytes under the same version, a folder that is not its own, an unfinished earlier install, or a shortcut that exists | No. Each is a refusal with its own exit code and message, and the refusals that leave a folder behind say that Setup deletes nothing. There is no upgrade and no repair. That is the script's text, held by the census; which of these the scenario replays with the specimen planted is stated under "How it is held" and "Not established". | Not applicable |
| An install that fails after the folder is in place | No. It leaves the folder, writes no receipt and tells the person to remove the install folder, which was empty or absent when Setup began and holds only what Setup wrote. | Not applicable |
| The removal the messages tell a person to make of what Setup made: the receipt-backed install folder; the unfinished-install folder (named for the version, so presumably an earlier Setup's; the script cannot tell who made a folder of that name); the folder of a failed install (empty or absent when Setup began). No message names the shortcut Setup wrote | Only the installer's own files. The install folder holds exactly what the receipt lists (the version folder and the receipt), and the receipt names the shortcut as its one entry outside the folder; the folder of a failed install holds only what Setup wrote. Nothing in the project, the seals, the trust stores, the runtime directory or a provider's home is under it. A person removes it; Setup does not. **Known limit, one path: where the receipt cannot be written (not run on Windows), Setup has already created its shortcut and the message names only the install folder, so a person who follows it leaves a stale shortcut (a leftover; nothing is destroyed). The next Setup run refuses because that shortcut exists and says to remove or rename it. It is recorded as a limit and a candidate improvement; the installer is unchanged here.** | The person did it |
| The move, rename or removal the messages tell a person to make of a path that was there before Setup and that Setup refused to touch: a non-empty install folder with no receipt ("Move or remove that folder"), a Start-menu shortcut or other entry of Setup's name ("Remove or rename it") | Outside this claim. Setup does not own it, does not touch it and removes nothing; the message names the path and tells the person to move or rename it, and what the person then does with it is the person's own choice. | The person did it |
| Add/Remove Programs | There is no entry and no uninstaller to run. | Not applicable |
| Forge stopped (the runtime's exit) | No. It rewrites its own runtime record to `stopped`, releases its lock without removing the lock file, appends to its log, and removes a session file only if that same run created it (only with an explicit `--session-file`, which the shipped launchers never pass). It removes no record, lock, log, seal or project file. | Not applicable |
| Restoring the sealed authority (`/api/journey/restore`, and the same restoration after a build in which a provider moved the store) | It can remove what the seal does not know inside the capsule store (`git reset --hard` to the sealed revision, `git clean`, and a rebuild around the sealed bytes when the repository is gone). It puts back what Forge last wrote, and rewrites its own seal and nothing else beside the capsule (the seal is one file in the seal directory, replaced in place). | No. The route is a human act (a declared non-human is refused), or the build is recorded as a failure that says the authority was restored from the seal; the record names the revision and byte differences and the page shows the restoration. It does not list each file it removed. |
| `nornyx-forge provision-ledger --reset-replay-history` | It discards the approval ledger's replay history and its mark on purpose: every outstanding grant is refused afterwards and a new human approval is required. | No. It runs only with its own flag, a plain `provision-ledger` leaves an existing ledger, its mark and every other file under the root byte for byte as they are, and the command reports `"action": "reset"`. It is an operator command in the payload and is not reachable from the Start-menu shortcut. |
| The demonstration run's reset of its own run stream | It removes and rewrites `evidence/runtime/events.jsonl`, its mark and the report under the root it was given. | Not applicable: it is regenerated each run, it is not the person's state, and the shortcut does not reach it. |
| The payload builder's pruning | It removes files from the builder's own output tree. | Not applicable: it is build tooling run on the builder's machine (A-040), not by the installed product. |

**How it is held, and by what.**

- *The script, by a default-deny tripwire.* The census reads the installer
  script's instructions and allows each in exactly one of two ways: its verb is
  one of 14 inert ones (`INERT_VERBS`: compile-time metadata, declarations
  and one pause, none of which writes a variable, names a path
  used at run time, branches at run time or acts on the machine), or its verb and its exact
  arguments are an entry of a reviewed table (`ALLOWED_INSTRUCTIONS`: 332
  instructions in 203 forms), as many times as listed. There is no third
  category: no verb is benign whatever its arguments (`StrCpy`, `Push`, `Pop`,
  `IntOp`, `Call`, the `${If}` family and every directive are in the table, not
  exempt from it), the plug-in calls are in the table with their exact arguments,
  and a verb that is in neither place is refused
  (`test_the_script_changes_only_what_the_census_names_and_nothing_else`,
  `test_the_inert_verbs_are_inert_and_the_table_holds_no_inert_verb`,
  `test_every_plug_in_call_is_one_exact_form_the_exact_number_of_times`). The
  Win32 functions `System::Call` may reach are also checked by name
  (`test_the_only_win32_functions_the_script_can_reach_read_a_token_or_an_attribute`),
  and the script has one install section, no uninstall section and one page
  (`test_the_script_has_one_install_section_no_uninstall_section_and_one_page`).
  41 planted instructions and 13 changes to instructions the script has are each
  refused by the same check that passes the real script: a deletion, a move, a
  registry write, an uninstaller, a second verifier run, a destructive verifier
  command, other execution and download plug-ins, a Win32 delete, a setting
  changed, the shortcut's command line changed, a verb or a destination hidden in
  a define, and a destination variable pointed at state
  (`StrCpy $Partial "$PROFILE\.codex"`, `StrCpy $INSTDIR "$PROFILE"`, a `Push`, an
  `IntOp`, a `ReadEnvStr`, an `ExpandEnvStrings`)
  (`test_the_census_refuses_each_planted_instruction_the_real_script_does_not_have`,
  `test_the_census_refuses_each_change_to_an_instruction_the_real_script_has`).
  **What it is not.** It is a tripwire over the script's text, not a proof about
  the script or the product. It compares the multiset of instructions, so it does
  not see ORDER or the NESTING of functions and branches (a `${EndIf}` moved, an
  allowed `Push` placed before a different `Call`), it does not follow DATA FLOW (what a variable holds when an
  allowed instruction reads it), and it does not model NSIS itself, the plug-ins'
  internals, or what the shell constants (`$PROFILE`, `$LOCALAPPDATA`,
  `$SMPROGRAMS`) expand to on a given machine. A line that is absent is not an
  effect. The one nesting it does check is conditional compilation, which is
  never inert: a conditional decides which instructions are compiled, so
  `!ifndef`, `!error` and `!endif` are in the table, and `_depth_problems` allows
  only build guards (an `!ifndef` with an `!error` inside, and nothing else inside). An instruction wrapped in a conditional, a new `!ifdef`
  block, an `!else`, or a guard's `!endif` moved down over instructions (which
  keeps every form and count) is refused
  (`test_the_census_refuses_a_conditional_that_changes_what_is_compiled`). The
  control that remains is a person reading the diff of the table, which every
  change to an instruction forces.
- *The refusals, by a list compared with the script both ways.* Every refusal in the script is listed once,
  with its exit code and the words of its message, and each says whether the
  scenario replays it with the specimen planted, whether it is run only in the
  elevated mode, or that it is not run and why. 13 of the script's 24 refusals
  are replayed with the specimen planted; the other 11 are not, and ten of those
  are not provoked at all. Being listed is not being run: the list is what keeps
  the count honest
  (`test_every_refusal_the_script_has_is_listed_once_and_says_whether_it_is_replayed`).
  A refusal added, removed or reworded is a red test until it is listed. The ways
  out of the script are counted as well: `Abort` in one macro, one `Quit`, and the
  three places an exit code is set
  (`test_every_other_way_the_script_leaves_is_the_two_it_is_known_to_have`).
- *The specimen, derived from the product and held two ways round against it.*
  `test_every_governed_location_the_product_names_is_in_the_specimen_and_the_other_way_round`
  holds the locations the product's constants name. Beside it, the product is RUN
  in a scratch folder and what it leaves on disk is listed: every top-level entry
  of a real capsule store (its git repository, its marker, its seal marker, its
  authority files), every kind of file in its seal directory and every file beside
  a provisioned approval ledger (the ledger and its high-water mark) must have a
  representative in the specimen
  (`test_everything_the_product_itself_leaves_on_disk_is_in_the_specimen`). The
  names the code classifies as protected state are derived from its own lists, as
  described above.
- *The scenario, on Windows.* `standard_user_checks.state_survival` plants the
  specimen in the standard user's profile and compares all of it (the bytes and
  time of every file and the presence of every folder) after every run it makes. First it
  replays ten of the refusals Setup makes before it extracts anything
  (`refusal_runs`, with the specimen planted: a path too long, a location outside
  the profile, a Local AppData folder moved to a network path (the shell resolves
  it to nothing and the drive-path check refuses it), a file where the install
  folder goes, a folder
  that holds files and no receipt, a folder where the receipt goes, a file where
  the version folder goes, a junction at the install folder, an unfinished earlier
  install with and without a receipt, and a shortcut name that is taken by a file
  and by a folder). Then: a fresh install, the same payload again, another version
  refused, other bytes under the same version refused, the removal the messages
  direct, Setup again, an unfinished install refused, a failed install, and the
  advised removal followed by a new install. The first install and the run again
  use the real installer; the reinstall, the failed install and its recovery, and
  the replayed refusals use the tiny sealed payloads the refusal checks use (the
  script is the same, and extracting the whole payload again adds time, not
  coverage). Each run says WHICH refusal it is, by words of the script's own
  message, because several refusals share an exit code. The first pass of the same
  refusals, in a clean profile, still judges what a refusal leaves of the
  installer's own folders. The scenario's own logic is run on every Linux run
  against a stand-in for the installer that follows the script's order of
  decisions and says the script's own messages
  (`test_the_scenario_passes_an_installer_that_leaves_the_specimen_alone`), and
  against the same stand-in made to delete one provider file in one run at a time,
  for every run the scenario makes, which the comparison made right after that run
  must report
  (`test_the_scenario_fails_when_an_installer_destroys_a_provider_file_in_any_one_run`);
  the refusals the scenario asks a run to be are read from that run and must be
  exactly the ones the list marks as replayed with the specimen planted
  (`test_the_scenario_replays_exactly_the_refusals_the_list_says_it_does`), the
  stand-in prints for every run the refusal the real installer printed on Windows
  (`test_the_stand_in_prints_the_refusal_windows_printed_for_every_run`), a run
  forced to print another refusal of the same exit code is reported as failed
  (`test_a_refusal_that_shares_the_exit_code_of_the_expected_one_is_not_accepted`), every
  run it makes is in the table those tests use
  (`test_every_run_of_the_scenario_is_in_the_table_of_steps`), and its structure is
  read as well
  (`test_the_scenario_compares_the_whole_specimen_after_every_run_it_makes`). That
  shows each comparison is live and each refusal listed as replayed is run, not
  that the real installer leaves the specimen alone: that effect is the
  `windows-install` job's.
  After the shortcut's launch, stop and relaunch, the driver also checks that the
  install folder holds only the version folder and the receipt. The removals the
  scenario makes in its steps called the advised removal are of Setup's own
  artifacts only: the install folder after the driver has checked that it holds
  exactly what the receipt lists, and the folder of the failed install; it also
  removes the shortcut Setup wrote, which no message names, as a person removing
  everything Setup made would. Between refusal cases the driver also removes the fixtures it
  planted to provoke a refusal (a foreign folder, a file or folder named like the
  shortcut, an unfinished-install folder); those are its own test fixtures, cleaned
  up so the next case can run, not a removal a message advised and not the
  specimen.
- *The product's own paths.* The restoration rewrites its own seal and nothing else beside the capsule,
  on both routes. Its own seal is checked explicitly (the same place, the same
  fields, the same store, the sealed authority bytes, the revision the store
  stands at); everything else under the scratch root is compared in bytes, size,
  time, mode and folders (the capsule's own files by their bytes), a second
  project's seal and the seal directory's listing included; and the project is itself a git repository whose index, refs,
  HEAD, objects and folders are compared separately
  (`test_restoring_the_capsule_rewrites_its_own_seal_and_nothing_else_beside_it`,
  `test_the_restoration_check_sees_a_change_beside_the_capsule_and_beside_the_seal`,
  `test_the_own_seal_check_refuses_a_seal_that_is_not_the_permitted_rewrite`,
  `test_the_restoration_check_sees_a_change_to_the_enclosing_repository`), and
  keeps history when
  it can (`test_restoration_keeps_history_when_the_worker_left_an_extra_file`);
  the ledger reset runs only with its flag, rewrites only the ledger and its mark,
  and reports it, and a plain run changes or adds no file under the root
  (`test_the_ledger_is_reset_only_when_asked_and_the_command_says_it_did`,
  `test_provisioning_is_idempotent_and_never_clears_what_was_spent`); the runtime
  leaves a session file it did not create
  (`test_a_pre_existing_session_file_is_left_as_found_and_the_person_is_told`,
  `test_placing_a_session_file_refuses_one_already_there_and_leaves_it_as_found`).

**Not established, and what stands in for it.**

- That the installer, on Windows, leaves the specimen alone on the head to be
  merged. The scenario ran on Windows once, on the head before this one (21
  comparisons of the specimen, all unchanged; one driver expectation corrected,
  see the top of this record); the `windows-install` job on the exact commit to
  be merged is what measures this head, on one hosted image, as one freshly
  created account. Until it passes, the claim for the installer rests on that
  earlier run, on the script's text, which the census holds, and on A-043's
  earlier measurements that the installer added only its folder and its
  shortcut.
- Refusals that the scenario does not run against the specimen: 13 of the
  script's 24 refusals are replayed with the specimen planted, and these 11 are
  not. The list is compared with the script both ways, so these are all of them; for each, the claim rests on the script's
  text, which the census holds (the script contains no deletion, so a refusal removes
  nothing and leaves whatever was on disk, what Setup itself had written
  included), and is not a claim about those paths beyond that.
  - `installs for the signed-in user only` is run by the driver in its elevated
    mode, as the runner's administrator, which is another account and does not
    plant the specimen. It is the first check of start-up, and the script reads no
    folder of the profile before it refuses.
  - `could not read this process's token` and `could not read this process's
    elevation`: a process whose token or elevation cannot be read cannot be
    produced on the runner (the driver declares this).
  - `is a network or extended-length path`: moving the account's Local AppData
    folder to a network path makes the shell resolve it to nothing, so the
    location becomes a bare `\Programs\Nornyx Forge` and the drive-path check
    refuses first (measured on Windows); no folder the driver can set gives the
    network or extended-length spelling.
  - `would create folder paths of up to`: the one over-long payload the build
    makes is refused by the file-path check, which runs first.
  - `exists but cannot be listed`: it needs an install folder the account may see
    but not list, and the driver sets no such permission on it.
  - `Setup could not create`: it needs the folder above the install folder to
    refuse a new folder after every check has passed, and the driver denies no
    write there.
  - `already exists. Setup does not delete anything`: reached only if the
    unfinished-install folder appears between the start-up check and the section,
    a race the driver cannot time.
  - `do not verify against the payload it carries`: reached only if the extraction
    produces files that do not verify, and the build verifies the payload it embeds.
  - `could not move the verified folder`: it needs the rename of the verified
    folder to fail five times in a row, which the driver cannot cause.
  - `could not write install-receipt.json`: it needs the receipt to fail to write
    after the shortcut was written, which the driver cannot cause. In that path
    the shortcut already exists and the message names only the install folder,
    so a person who follows it leaves a stale shortcut (the known limit in the
    table above).
  - The callback that gives a failed extraction (a file that could not be written)
    the generic exit code is not a refusal and is not run.
- What the census cannot see: order, the nesting of branches and data flow of the
  script's instructions, NSIS itself, the plug-ins' internals, and what the shell
  constants expand to on a given machine (see "What it is not" above). It is a
  tripwire; the evidence about the installer's effect is the `windows-install`
  scenario, which has run on Windows once, on an earlier head.
- State the product can leave and the specimen does not plant:
  `action_approvals.sqlite3-journal` (SQLite's rollback journal exists only
  inside a write transaction; the ledger's journal mode is `delete`),
  `objects, refs and hooks of the capsule store's real git repository` (only a
  representative repository is planted: its HEAD, config, one ref and one object,
  so removing only a part the specimen does not hold would be unseen), and
  `a runtime session file` (written only when `--session-file` is passed, which
  the shipped launchers never do). Anything else under the project folder is what
  a provider built there and is covered as the project folder.
- Known limit, one path: where the receipt cannot be written (not run on Windows), Setup has already created its shortcut and the message names only the install folder, so a person who follows it leaves a stale shortcut (a leftover; nothing is destroyed). The next Setup run refuses because that shortcut exists and says to remove or rename it. It is recorded as a limit and a candidate improvement; the installer is unchanged here. The scenario starts from a successful, receipt-backed install
  and removes the shortcut itself, so it does not measure this path.
- That the shipped runtime, started against the specimen, deletes none of it. The
  launch checks run the runtime in a scratch profile, not in the profile that
  holds the specimen; its exit is held by the code and the tests above.
- The registry. The driver compares the places an installer registers itself in;
  it plants no registry value of the person's, and a value outside those places
  is not watched. The claim for the registry rests on the absence of registry
  code in the installer and in the product.
- `--project-dir` and `--runtime-dir` take any absolute path. The shipped
  launchers pass fixed profile paths, so nothing the person's work produces is
  kept under the install folder. A runtime started by hand with its project
  folder inside the install folder would keep state there, and the removal the
  messages direct would remove it; the runtime's fence refuses a runtime
  directory inside the project or the seals, not a project inside the bundle.
- The `/LOG=` file. A caller may name any path, an existing file included, and
  Setup appends one line per event to it (A-043).
- A person who removes more than the install folder, or who removes it while
  Forge is running. Neither is measured. Nor is what a person does with a path
  Setup refused because it was not Setup's (a non-empty install folder with no
  receipt, a shortcut of Setup's name that it did not write): that move, rename
  or removal is the person's own and outside this claim.
- A roaming or redirected profile, Windows on Arm, a language other than English,
  and a profile whose project folder is a link.
- Provider-owned state. Forge starts a provider's command-line tool, which
  manages its own home; what a provider does there is not an install or removal
  path and is the subject of the confinement measurements, not of this claim. On
  the restoration's route that keeps history, a commit the capsule repository
  made after the sealed revision becomes unreachable, not erased.
- The downloaded installer is unsigned (A-043); nothing here changes that.

**Review history and the complexity alarm.** This claim took three review rounds
in one structural class: the census, or the specimen, was not complete (a plug-in
call exempt because of its name; a provider home classified as state but not
planted; the capsule store's git repository unplanted and `StrCpy` exempt
whatever its arguments). The repository's complexity alarm fired at that point,
and the response was to simplify rather than to add a fourth special case: the
census became one default-deny table with a short inert list, and the specimen
requirement is derived by running the product and from the code's own lists
instead of being picked.

**Serves.** A-043, which this extends; A-029 for the restoration and the seal;
A-040 for the folder the receipt describes. No functional BRD requirement is
implemented.

## A-045 One requirement-identity rule decides which BRD headings are requirements, for the derivation, the parser and the verifier

**The defect.** Three readers of one BRD held three rules. The derivation
(`brd_from_capsule`) renders a capsule's confirmed requirements under a
section heading, `## BRD-002 Functional requirements`, with each requirement
as a `### BRD-F-NNN` heading beneath it. The parser the flow builds from
(`parse_brd`) skipped a heading with an empty body, so it never read
`BRD-002` as a requirement. The trusted greenfield verifier counted every
`BRD-*` heading of levels 2 to 6 as a requirement and required a test to name
each one. So every build from confirmed structured requirements was refused
with "tests do not reference BRD-002", whatever was built, and only an
intent-only capsule could reach GOVERN. The rules disagreed on other shapes
too: an identifier heading at level 4 to 6 (folded into its parent's statement
by the parser, demanded by the verifier), an untitled one or one whose
identifier runs into punctuation (ignored by the parser, demanded by the
verifier), a duplicated identifier (two requirements in the parser, one in the
verifier), and a line separator that `str.splitlines` honours and a multi-line
regular expression does not.

**The rule.** `nornyx_forge.requirements.brd_requirement_identity` is the one
definition. An identifier heading is a level 2 to 6 heading whose text begins
with `BRD-` followed by upper-case letters, digits or hyphens; its body runs to
the next identifier heading at any level or the next heading at its own level
or above; its statement is the body's non-blank lines. It is a REQUIREMENT if
its identifier is well formed (`BRD-` and hyphen-separated groups of upper-case
letters and digits), is followed by whitespace and a title, is carried by no
other heading, and its statement is non-empty. It is a SECTION if it is well
formed with an empty statement and at least one requirement beneath it. Anything
else is MALFORMED, with a reason. `parse_brd` returns exactly the requirements,
in document order, and reports each malformed heading as an assumption. The
derivation reads its own rendering back through the rule and refuses one whose
requirements are not exactly `BRD-001` and one `BRD-F-NNN` per confirmed row,
whose only section is not `BRD-002` (when there are rows), or that holds a
malformed heading. The verifier requires a test to name every requirement and
refuses every malformed heading by name ("BRD.md heading BRD-002 is neither a
requirement nor a section: ...").

**Why the verifier carries a copy.** The verifier executes from a
digest-verified snapshot under isolated Python and imports no first-party code
(A-019), so it cannot import the parser's module. It carries the function
verbatim, and `test_the_verifier_carries_the_rule_verbatim` compares the two
sources character for character; `test_every_reader_takes_the_same_identities`
runs both over a corpus of the shapes above. The architecture contract records
the derivation's new dependency on the BRD parsing component.

**What is not weakened, and how that is shown.** Every requirement with a
statement still needs a test that names it: the verifier refuses a derived BRD
whose tests omit one confirmed requirement, or the purpose requirement, by name
(`test_a_confirmed_requirement_no_test_names_is_still_refused`), and the
requirements-bearing journey refuses a build whose provider left the last
confirmed requirement untested, naming that requirement and no section
(`test_a_confirmed_requirement_the_provider_left_untested_is_refused`). Every
identifier heading the old verifier demanded a reference for is still either
demanded or refused, with one exception, which is the repair: a well-formed
SECTION with requirements beneath it states nothing, so no test can trace to
it, and it is no longer demanded. Shapes the old verifier accepted once a test
merely named the identifier -- an empty identifier heading with nothing beneath
it, an untitled or punctuated one, a malformed identifier, a duplicate -- are
now refused, whatever the tests say. The profile's gate set and its other six
checks are unchanged. Over Forge's own `BRD.md`, the only BRD-bearing document
in the repository, the old and new parsers read the same requirements with the
same statements and no assumption.

**What it does NOT establish.**

1. **That a test which names a requirement tests it.** Traceability is a
   reference check, as before; the test-execution gate runs the tests, and
   neither reads what a test means.
2. **Markdown semantics.** The rule reads ATX headings by line. A heading
   inside a fenced code block is a heading to it, as it was to both earlier
   readers, and Setext headings are not headings to it.
3. **That a statement is the confirmed text.** The derivation's new check is on
   identities. That each statement reads back as the confirmed text is held, as
   before, by `tests/test_brd_authoring.py`'s round trip against the parser.
4. **A safe generated application.** A build that reaches GOVERN has passed the
   greenfield profile and nothing more (A-035, A-032). The runtime action
   boundary still classifies an action by the risk level its caller declares,
   not by the operation it performs, so a destructive operation or an external
   communication declared `low` is allowed. That is an unresolved safety
   limitation; no generated-application safety boundary is claimed until an
   operation-based classification exists and is independently tested.
   *Amended by A-047:* the demonstration's action boundary now classifies by
   the registered operation, so that downgrade is closed there. The boundary
   is not an independently validated runtime boundary for a generated
   application, and none is claimed.

**Serves.** BRD-F-005 and CLAUDE.md's "Preserve traceability from BRD IDs to
code, tests, and evidence"; A-035, whose journey now also runs with confirmed
requirements; A-019, whose self-contained verifier this keeps self-contained.

## A-046 The development flow creates no CrewAI memory store, and a failure to initialise it is reported by name

**The defect.** A CrewAI Flow that declares no memory has a long-term
`Memory` created during its initialisation, and that store imports the native
`lancedb` vector store. On a Windows host with Smart App Control in
enforcement, the policy refused that unsigned library ("DLL load failed while
importing _lancedb: An Application Control policy has blocked this file").
`DevelopmentFlow.__init__` wrapped CrewAI's initialisation in
`except Exception: pass`, so the failure was dropped, the flow's methods were
never registered, the kickoff failed with `KeyError: 'requirements'`, and the
build reported the bare error "'requirements'". On that host six of the seven
G1 journey tests failed while they passed on Linux, and no Windows CI job ran
the journey.

**What changed.**

1. **No memory store.** Nothing in Forge reads or writes CrewAI memory: the
   development flow neither recalls nor remembers. `DevelopmentFlow` sets
   `_skip_auto_memory`, CrewAI's own switch, which its internal flows use, so
   no `Memory` is created and the native store is never imported.
2. **No swallowed failure.** A failure of CrewAI's initialisation now raises
   `FlowInitializationError`, chained to the original exception and naming
   it: "CrewAI could not initialise the development flow (ImportError: ...).
   Nothing was built. ... Forge does not bypass or change such a policy." The
   build fails before any worker runs, the person reads that message rather
   than "'requirements'", and nothing is retried on another backend.
3. **Windows CI runs the journey.** `tests/test_simulated_journey.py` joins
   the `windows-runtime` job, which fails on any skip.

**How it is shown.** The blocked library is reproduced inside the test
process: an import-system entry refuses every import of `lancedb` with the
host's words and records the attempt
(`test_the_blocker_refuses_the_native_memory_store_it_stands_in_for` shows it
live). With it in place, the flow is built with no attempt to import the store
(`test_the_development_flow_creates_no_memory_store`) and the journey runs the
CrewAI kickoff to GOVERN on the configured backend
(`test_the_journey_reaches_govern_where_the_native_memory_store_cannot_load`);
before the change the same test failed with "'requirements'". A CrewAI
initialisation failure injected at CrewAI's own initialisation stops the build
with the named error, constructs no flow, calls no worker and records a failed
BUILD (`test_a_crewai_initialisation_failure_is_named_and_the_build_stops`);
before the change the flow was built and the build failed as "'requirements'".
The main journey test now holds that no memory store is created. The real
provider tripwire and the network guard stay in force in every one of them,
and READY stayed refused (it is the human's to mark since A-049); no
authority boundary moves.

**What it does NOT establish.**

1. **That the host policy was measured.** GitHub's Windows runners have no
   Smart App Control, so the CI job measures the journey on Windows and the
   blocked library through the specimen, not through the policy itself. The
   policy's decision for a file is not stable either: on the host where the
   block was observed, the same unsigned file, unchanged, loaded later the
   same day with the policy still in enforcement. Nothing here depends on that
   decision, and no security setting was changed to obtain any result.
2. **That `lancedb` leaves the Windows payload.** `crewai==1.15.4` declares
   `lancedb` a required dependency, and the payload lock is compiled from the
   `demo` extra, so the library still ships. Removing it would mean shipping
   CrewAI with an unsatisfied declared dependency or changing the CrewAI pin;
   that is a packaging decision this change does not make. The development
   flow no longer imports it.
3. **That every CrewAI flow in Forge is free of it.** The demonstration
   application's `CustomerCaseFlow` still lets CrewAI create its memory store
   and still drops a failure of CrewAI's initialisation; this change is
   bounded to the development flow that the G1 journey runs.
4. **That nothing else CrewAI loads can be refused.** Only the memory store's
   library is shown absent from the flow's path; any other native library
   CrewAI imports on initialisation or kickoff is outside this measurement,
   and a refusal of one now surfaces as the named error above.
5. **A safe generated application**, exactly as A-045 states. *Amended by
   A-047:* the demonstration's action boundary now classifies by the
   registered operation rather than the caller's label; it is not an
   independently validated runtime boundary for a generated application.

**Serves.** A-035, whose journey this makes reproducible on the Windows-first
target; CLAUDE.md's "configured execution path runs successfully, with the
observed backend matching the selected backend"; and the repository's rule
that a run never silently downgrades under an unchanged label.

## A-047 The demonstration's action boundary classifies an act by its registered operation; a caller's risk label may raise the requirement and never lower it

**The defect.** `NornyxActionBoundary.evaluate_and_execute` took an act's
risk level from the label its caller declared, and the demonstration's HTTP surface takes
that level from the request body (`CaseInput.risk`). So a case asking to
"delete all service requests", or to send an external email, labelled `low`
was released as "Declared low-risk demonstration capability", while the same
case labelled `high` or `critical` was refused for want of a human approval.
The verdict followed a word the caller chose. The executed callable is the
demonstration's local no-op, so nothing was deleted or sent, but the
authorization decision and its evidence said ALLOW.

**The repair.**

1. **A trusted operation registry.** `nornyx_runtime.OPERATION_REGISTRY` is a
   closed, read-only table of the operations this demonstration knows. Each
   entry names its consequence, the risk level that consequence carries and
   the capability it exercises; an entry whose capability and risk disagree
   cannot be constructed. One operation is low impact: `send guidance`, the
   demonstration's local guidance note. The others -- `issue refund`,
   `refund`, `wire transfer`, `close account`, `delete all service requests`
   (critical) and `send external email` -- are consequential, and so is
   `execute_high_risk_action`, the description the boundary gives an act whose
   caller described nothing.
2. **Classification from the operation.** `classify_operation(operation,
   declared_risk)` returns the operation's classification. The effective level
   is the higher of the registered level and the declared label: the label is
   an untrusted claim that is recorded and may raise the level (stricter
   handling), and never lowers it. An operation that is not exactly a
   registered one -- free text, a different spelling, padded, a non-string --
   raises `UnknownOperation`. There is no alias, case folding, trimming or
   prefix match.
3. **The boundary authorizes the operation's level.** `evaluate_and_execute`
   classifies the operation the act is described by -- the descriptor that the
   canonical request and any approval bind to -- immediately after the
   existing refusal of an unrecognised label, and before either authorization
   path. An unregistered operation is refused with `OPERATION_UNREGISTERED`
   once the governance-unavailable and integrity gates have passed (the
   refusal order below), with no callback run and no approval authenticated
   or spent. Otherwise the effective level
   replaces the label for everything after it: the capability exercised, the
   canonical request, the approval requirement, the integrity-refusal record
   and the fallback's verdict. `canonical_action_request` derives the
   capability the same way, so the request a caller pre-computes is the one the
   boundary compares, whatever label it declares; a supplied request that claims
   the low-risk capability for a consequential operation does not describe the
   execution and is refused as `REQUEST_CONTEXT_MISMATCH` before any grant is
   read or spent.
4. **The demonstration flow uses the same function.** `CustomerCaseFlow`'s risk
   stage, the capability it records and the action request it reports all come
   from `classify_operation`, and the case carries the classification beside
   the caller's label (`operation_classification`). An unregistered operation
   is `unclassified` in the stage record and refused by the boundary.

**Classification is not authorization.** A classification decides what an act
is, which capability it exercises and therefore which approval it needs. It
releases nothing. A registered consequential act still needs an
action-specific human approval bound to its exact request, that approval is
still consumed at most once, and the demonstration's fallback still denies
every consequential act. `test_classification_is_not_permission` holds a
correctly classified bulk deletion withheld without an approval and with an
approval bound to a different resource.

**What is unchanged.** Action-specific human approvals; the descriptor and
request digest binding; the request-context comparison; approval
authentication and its trust domain; at-most-once consumption and replay
refusal; the integrity refusal and its record; the evidence ledger and its
validation; the refusal of an unrecognised label (`RISK_LEVEL_UNKNOWN`); the
two-tier authorization model (`medium` stays with `low`). The existing suites
that hold them pass, with these edits, each asserting the same property as
before: low-risk calls that described no operation now pass the registered
`send guidance` descriptor (`tests/test_governance_failure.py`, two tests;
`tests/test_approval_authentication.py`, one); cases whose operation was the
unregistered `"a"` now request `send guidance`
(`tests/test_untrusted_text.py`, two tests;
`tests/test_governance_integrity_authority.py`, two); the self-issued-grant
exploit is spelled with the registered `wire transfer`, so it still reaches the
authentication refusal it pins; and the two rows of
`tests/test_capability_binding.py` that pinned the downgrade itself -- a refund
labelled `medium` or `low`, executed -- now expect it withheld and recorded as
`execute_high_risk_effect`.

**How it is shown.** `tests/test_operation_classification.py`: a bulk deletion
and an external send declared `low` or `medium` are not released; the four
synthetic cases the defect was first measured with are none of them released;
for every consequential operation, relabelling from critical to low leaves the
required capability `execute_high_risk_effect` and the refusal unchanged; at
the boundary a refund labelled `low` without an approval is withheld, and a
grant bound to its canonical request is honoured once and refused on replay;
unregistered, misspelled, padded and non-string operations are refused; an
act described by nothing is consequential; an inconsistent operation and
capability is refused without spending the grant; the registered low-impact
action still runs at `low` and `medium`, a label of `high` raises it, and the
demonstration scenarios still pass; the registry is read-only and
self-consistent; denials run no callable, spend no approval and record no
`action_executed` event.

**Review of the first head.** The independent review of the first head found
two defects, each repaired with a test that failed before the repair. The risk
stage refused a non-string operation that renders as a registered name, and the
execution stage then `str()`-ed it into the descriptor, so the boundary saw
`send guidance` and released it: the descriptor now carries the value the stage
classified, unchanged, and only an exact `str` can name a registered operation
(a subclass can redefine equality and hashing). And the authorizing path
replaced the declared label with the effective level and recorded neither, so
an attempted downgrade left no trace in its report: the report now carries the
classification, declared label included
(`test_the_official_path_records_the_declared_label_beside_the_classification`).

**Review of the second head: the claim on every path.** The review of the
second head found the same omission on another path: an integrity refusal
recorded only the effective level, because the label was replaced before the
refusal was built. Every decision path of `evaluate_and_execute` and the
flow's action records were then checked in turn, and each now records the caller's claim beside what was authorized, one test per path:
the integrity refusal on the fallback and the authorizing path and with no
observation at all (`operation_classification` in the decision and in the
written refusal record); the unregistered-operation and unknown-label refusals,
which state `operation_classification: null` because none exists; the
context-mismatch refusal and every other withheld or released decision of the
authorizing path, through its report; the fallback's verdict; and the
demonstration flow's `action_executed` and `action_prevented` records, which
carry `declared_risk` and the classification beside the capability.

**Review of the fourth head: evidence takes the boundary's classification
only.** The flow's stream records took the classification from the case
dictionary, which the risk stage filled only on success: a case reused from an
earlier run, or one whose caller put an `operation_classification` key in it,
recorded that classification beside the refusal of an unregistered operation.
The records now take the classification -- and the capability -- from the
boundary's decision for this request, which carries it on every path and
carries `null` for an unregistered operation or an unknown label; the case's
field is overwritten from the same place. The class was checked across the
verdict fields, those that carry the boundary's or the risk stage's verdict
about this request (`FLOW_COMPUTED_FIELDS`: the classification, the risk
stage's verdict, the action request, the decision, the boundary's evidence,
the governance mode, the execution result and the evidence report): all are
discarded on construction, and the action and orchestration statuses are reset
to their not-yet-run values. Not covered, deliberately: `timeline` and
`limitations` accumulate across runs of one case (the recovery path reads the
timeline), so a reused case still carries its earlier runs' stage records
there; `status`, `proposal`, `framework` and `observed_execution_backend` are
overwritten by every run. No code reads an effective level from the case, and a
test holds that a caller's `effective_risk` changes nothing.

**The refusal order, and what A-047 must not skip.** The review of the fifth
head found that the unregistered-operation refusal returned before the
integrity gate, so an unregistered act against a compromised or unobserved
governance state got only `OPERATION_UNREGISTERED` and no
`refused_action_attempt` record -- while before A-047 that gate ran for every
act, whatever it described. The order of `evaluate_and_execute`'s refusals is
now, and each was checked against the order before A-047:

1. A label outside the vocabulary: `RISK_LEVEL_UNKNOWN`. First, as before
   A-047; it writes no record, as before.
2. Governance unavailable -- no authorizer and the fallback disabled: the
   boundary raises `NornyxRuntimeUnavailable`, for every act, as before.
3. The integrity gate: `GOVERNANCE_INTEGRITY_COMPROMISED`, with its
   `refused_action_attempt` record, for every act, as before. The record now
   carries the declared label, the classification (null for an unregistered
   operation) and `operation_registered`.
4. An unregistered operation: `OPERATION_UNREGISTERED` (new in A-047). It
   writes no record and no Nornyx event stream, as the label refusal in step 1
   does not: no capability is evaluated for it.
5. Each path's own gates, unchanged and in their old order. On the
   authorizing path: the capability and the zone crossing; then, for a
   consequential act, the subject (`SUBJECT_UNVERIFIED`), the request context
   (`REQUEST_CONTEXT_MISMATCH`), and the approval's authentication, binding
   and single-use consumption. On the fallback: the consequential-act denial
   (`HUMAN_APPROVAL_REQUIRED`).

For a registered operation, steps 2 and 3 run where they always did, inside
each path. For an unregistered one, they run ahead of its refusal. No refused
path runs a callback or spends an approval. Steps 1 to 4 authenticate no
approval: the integrity record notes only whether one was presented. An
approval is first read for its authority in step 5, on the authorizing path,
where the approval gate is itself a refusal that reads it. The one deliberate
difference from before A-047: an act whose label is low and whose operation is
consequential now meets step 5's consequential gates, which it used to skip --
the repair itself.

**What it does NOT establish.**

1. **A runtime boundary for a generated application.** This closes the label
   downgrade for the demonstration's action boundary. The boundary is not an
   independently validated runtime boundary for a generated application, a
   generated application does not inherit the registry, and no completed
   generated-application safety boundary is claimed.
2. **That a registered name describes the act.** The registry classifies an
   operation by its name; the callable that runs is supplied separately and is
   the demonstration's local no-op. Binding a name to the code that performs it
   is outside this change.
3. **Coverage beyond the demonstration.** Operations outside the registry are
   refused, not classified; widening the registry is a reviewed change to this
   file, and nothing here is a general policy framework.
4. **That the HTTP surface offers structured operations.** The page still takes
   free text; an unregistered text is refused with the registered names in the
   reason.

**Serves.** BRD-F-004 ("High-risk external actions must be refused in
autonomous-demo mode") for acts whose caller labels them otherwise; A-045 and
A-046's statement of this limitation, which this narrows to what remains.

## A-048 A basic user enters requirement rows on the onboarding page, and an entry the BRD derivation or the capsule would refuse is refused when it is proposed, in plain language

**The defect.** The onboarding page had one textarea, for the intent. A need
written over several lines -- the natural way to list what an application
must do -- was accepted as a proposal and confirmed into the capsule's
authority, and only then did `POST /api/brd` refuse it, in the parser's
terms: "the confirmed intent collides with the BRD's heading grammar and
cannot be rendered without changing what a parser would read back". The
capsule's `requirements` field, which the derivation renders one row per
requirement (A-045), was reachable through the API only. Measured at `3e47ad9`
through the app: the multi-line proposal answered 200, its confirmation 200,
and `POST /api/brd` 409; a requirement row holding a line break, a row
starting with `#` and a row repeating another were each accepted as a
proposal; an empty row was refused with the capsule's reason alone.

**The repair.**

1. **The rule, asked early.** `brd_authoring.proposal_entry_refusal(field,
   value)` answers, for the `intent` and `requirements` fields, whether the
   value would be refused, and why, or None. It asks the capsule's field
   schema (`AUTHORITATIVE_FIELDS`) and the derivation itself
   (`brd_from_capsule`, over a probe capsule whose other parts are fixed
   neutral stand-ins, so the proposed value alone is judged), row by row and
   then for the rows together. It refuses two things neither of those
   refuses, and names them: a row whose words repeat an earlier row's,
   ignoring letter case and spacing; and a line boundary `str.splitlines`
   honours that the derivation does not spell (U+2028, U+2029, U+0085), which
   a reader of the rendered document would read as a second line. Every
   other field returns None and keeps the capsule's rules unchanged.
2. **Two doors.** `POST /api/proposals` asks the rule after the capsule's
   actor check and before anything is stored. `POST /api/proposals/{id}/confirm`
   asks it for an OPEN intent or requirements proposal before confirming it,
   for a proposal stored before this change or by a path other than that
   route; the capsule's own refusals (an invalid or non-human actor, a missing
   or resolved proposal) keep their place ahead of it. A refusal is 422 and
   stores nothing. Its body keeps `refused`, the technical reason: the
   capsule's own words where its schema refuses the value, and the
   derivation's own words, quoted verbatim after "once confirmed, the BRD
   derivation would refuse this: ", where it would refuse the value once
   confirmed. They are not returned bare because they speak of "the
   confirmed intent", and at a proposal nothing is confirmed. The body adds
   `explanation` (plain language: what is wrong and what to change), `field`,
   and `row` (the requirement at fault, or null).
3. **Requirement rows on the page.** A row editor on the existing onboarding
   page, built with the DOM APIs and `textContent` the page already uses (F15).
   A person adds a row, types in it, removes it, and proposes the set; the
   page sends `{field: "requirements", value: [{id, text}, ...]}` to
   `/api/proposals`, the same route, field and human confirmation an API
   caller uses, so there is no new path to authority. A row keeps its `RQ-<n>`
   id while it is edited or its neighbours are removed, and a new row takes the
   next unused number. Until the person edits a row, the editor shows the
   confirmed requirements, so a confirmed set can be edited and proposed
   again; editing a row changes nothing the capsule holds.
4. **Accessibility basics.** Each row's input has a `<label for>`; the remove
   button is named for its row; the editor's controls are native inputs and
   buttons.
   The notice is a live region (`role="alert"`). A refusal shows the
   explanation first and "Technical reason: ..." beneath it; the row it names
   gets `aria-invalid`, the explanation in an error element its input is
   described by (`aria-describedby`), and focus.

**What changes for an intent-only caller, deliberately.** An intent proposal
the derivation would refuse -- more than one line, or starting with `#` --
and one holding a line boundary named in item 1, is refused at the proposal
with 422 where it was accepted with 200 and refused later at `POST /api/brd`.
The 422 body of a refused intent or requirements proposal gains the three keys
above; `refused` keeps its meaning. A single-line intent is proposed,
confirmed and derived exactly as before, with the same answers.

**Not changed.** The capsule's schema, `propose` and `confirm`; the authority
line and its declared-human gate (A-030 still applies: the human actor is
declared, not authenticated); the digest chain and the seal; the BRD
derivation and the requirement-identity rule (A-045); every build gate and
the acceptance verifier; the page's CSP, its local-only serving, the session
gate and the token's handling. No dependency, framework or build step is
added.

**Tests.** `tests/test_requirements_entry.py` holds the rule (the defect's
own input refused with the derivation's reason quoted verbatim; each refusal kind
explained without the parser terms the module lists); the doors (nothing stored on a
refused proposal; a proposal stored before this run refused at
confirmation); that a confirmed set is unchanged by a second proposal and
named TAMPERED when edited on disk; that the intent-only path answers as
before; and the page, pinned on its served source with the standard library's
HTML parser -- the rows, the composition, labels, native controls, the live
region, the plain-then-technical order, the CSP byte for byte.
`tests/test_simulated_journey.py` adds eight rows composed
as the page composes them, which reach GOVERN through the shipped composition
with the real flow and the real verifier, and the same rows with the last left
untested, which the verifier refuses at the build ("tests do not reference
BRD-F-008"). That module is in the `windows-runtime` job, whose floor moves
290 -> 292.

Red first on `3e47ad9`, with only these 45 cases added: 40 fail. The 5 that
pass are controls: the confirmed set unchanged by a second proposal, the
on-disk edit named TAMPERED, the intent-only path, the CSP and page
technology unchanged, and the eight rows with one untested refused at the
build. The eight-row journey to GOVERN fails on the base only because the
rule it asks first does not exist there; through the API alone, the base
already carried confirmed requirements to GOVERN (A-045).

**Review of the first head.** The Codex review of `2bf8a20` found one defect:
removing the last row disabled "Propose requirements", the only control that
proposes the set, so a person could not clear confirmed requirements from the
page -- only through the API -- though an empty set is valid and the section
is optional. The button is now disabled only when there is nothing to propose
(no row and no confirmed requirement); with no row left over a confirmed set
it reads "Propose removing all requirements" and proposes `[]` through the
same route, confirmed the same way. The confirmed count is refreshed whether
or not the person has edited the rows. Red first on `70473ae`, the parent of
the repair: the page test fails, and its control -- the empty set clearing a
confirmed one through the API, which the server already allowed -- passes.

**Review of the fourth head.** The Codex review of `89bf16a` found one defect:
the page numbered a new row one past the largest number in use, so a confirmed
set holding `RQ-999999` -- valid, and reachable through the API -- made "Add a
requirement" generate `RQ-1000000`, which the capsule's schema refuses (one to
six digits), and every proposal of the edited set failed with no way to change
the number on the page. A new row now takes the smallest number from 1 to
`capsule.REQUIREMENT_NUMBER_LIMIT` (999999, the schema's bound) that no row
holds, compared by number, so a number held under another spelling (`RQ-01`)
is taken. The bound is written into the page from that constant when it is
served, so the page and the schema cannot disagree on it. With every number
taken, the page says so in plain words and adds no row; it never generates an
id the schema refuses. `brd_authoring.smallest_unused_requirement_id` states
the same rule in the domain, where the tests execute it (including an
exhausted range), and the refusal of an out-of-range id now names the number
to use. Red first on `89bf16a` with only the test module edited: the twelve new
cases and the edited composition pin fail.

The builder's check for other values the page generates that the schema or the
server refuses found none: a row's text, the need, the name and the project
fields are typed by the person, not generated, and the provider options come
from the server. Typed values the server refuses are, for the record: a row
over 2000 characters or a need over 4000, and control characters, each refused
when proposed with a plain explanation; a name outside the actor rule, which
refuses every proposal with the capsule's own reason and no explanation, and a
project id or name outside theirs -- the last two belong to the page's existing
fields, not to this change. The server sets no limit on the number of rows.

**Review of the fifth head.** The Codex review of `e19eaa1` found one defect:
`smallest_unused_requirement_id` converted any decimal suffix with `int()`, so
an id with more digits than Python's integer-string conversion limit -- which
the schema refuses, and whose refusal then called the chooser to name a free
number -- raised `ValueError`, and `POST /api/proposals` answered 500 instead of
422. Only a suffix of the schema's own width, one to six ASCII digits, now holds
a number, and nothing else is converted; the page reads a row's id with the same
pattern, so the page and the server agree. A suffix in non-ASCII decimal digits
(`RQ-` and U+0663, which the schema's `\d` admits) holds no number on either
side: neither counts it, and either may give `RQ-3` beside it, and both ids are
accepted. A 5000-digit id is now refused with 422 and the plain explanation,
which shows only its first characters and its length. The builder's check with
it found a second exposure of the same reach: the refusal located its row by
validating every prefix of the set, n(n+1)/2 rows for n rows, and a request sets
n; it bisects now, about n log n, with the schema's own words for the row at
fault. The same loop also ran for every valid set -- the page's ordinary
proposal -- so a proposal of 4000 valid rows took 9.7 s at `e19eaa1` on the
builder's host, against 0.07 s now that a valid set is validated once; a second
test holds that path.

**Review of the seventh head.** The Codex review of `6bd8c1d` found one defect:
the line rule counted the lines `str.splitlines()` makes, and one boundary at
the end of a text leaves one line, so an intent or a row ending in U+0085,
U+2028 or U+2029 was accepted, and the document then read the statement back
without it. The builder's check of the class found the reader changes more than
line boundaries: it strips each line and drops a leading "- " or "* " list mark,
so a padded or list-marked text was accepted and read back as other words; and
the derivation's own read-back compared only identifiers, so it passed all of
them. Repaired:

1. `brd_authoring.LINE_BOUNDARIES` is the set of characters `splitlines()` ends
   a line at, tested directly at any position; a test enumerates every code
   point and holds the set equal to the reader's. It is the one definition: the
   page judges no text, so it holds no copy.
2. `brd_from_capsule` compares each statement it reads back with the confirmed
   text it rendered and refuses any difference, so a confirmed value that would
   build from other words -- one confirmed before this rule, or by another path
   -- is refused at the derivation.
3. The proposal-time rule says which: a line break (the six C0 boundaries were
   already refused as control characters, and are now explained as the line
   breaks they are), a leading or trailing blank, or a leading list mark.

Every text the rule accepts reads back unchanged; tests hold it for fifteen
candidate texts and through the routes. Red first on `6bd8c1d` with only the
test module edited: 54 of the 80 new cases fail.

The builder's audit of checks in the touched files that infer a property from a
count or a split: the line count above and the identifier-only read-back were
repaired. Left as is: the repeated-row comparison (whitespace-collapsed, by
design), the emptiness test (`strip()`, by design), the bisection (it infers
the faulty row from which prefixes the schema refuses, which holds because the
schema stops at the first fault in order, and a test holds the reason), and the
capsule's single-line rule for the project name, which tests `\n` only -- a name
with another boundary splits the document's title; the project name is not
requirement text and its field predates this change.

**Review of the eighth head.** The Codex review of `97b09f4` found one defect in
the page: when the confirmed set held a row this rule refuses, proposing the
untouched rows left the editor marked as not edited, so the refresh that follows
every call rebuilt the rows from the capsule, discarding the row the refusal had
marked, its message, `aria-invalid`, the focus, and the refused draft itself.
Proposing now makes the rows the person's draft, which no refresh replaces, and
the refusal is applied before the refresh and kept by it. The builder's audit of
the page's other `call()` and `refresh()` paths found one more: a refusal of
another call -- confirming an open proposal that names its own `RQ-2` -- marked
and focused the editor's `RQ-2`, which may hold other text; only the editor's
own proposal now marks its rows. Left as is: an intent refusal is shown in the
notice and leaves the need box untouched, which no refresh rewrites; the notice
is replaced only by the next call's own result, and each call clears the row
marks it no longer answers for; while a build runs, the page refreshes every two
seconds and an editor nobody has edited is rebuilt each time, which moves focus
out of it and carries no refusal state.

**A project whose confirmed rows this rule now refuses** -- confirmed before it,
or through another path -- gets out of that state from the page as follows.
Deriving the BRD is refused, naming the row. Proposing the rows unchanged is
refused with 422, naming the row, and the page keeps the rows with that row
marked. The person edits the named row and proposes the set again, which is
accepted, and confirms it. A test drives that path through the routes to a
derived BRD that reads back as confirmed. Red first on `97b09f4` with only the
test module edited: the three page tests fail; the three server cases, which
the server already handled, pass. Red first on `e19eaa1` with only the test module edited: the two
oversized and non-ASCII suffixes, the 500, the quadratic count and the page's
pattern fail; the ten other suffixes, which the old rule already ignored, pass.

The builder then checked each `int(`, numeric parse and length-sensitive
operation that request input reaches in `capsule.py`, `brd_authoring.py` and
`onboarding_app.py`. `capsule.py` converts nothing to a number; its length
checks follow its type checks and bound the texts before any later use.
`brd_authoring.py`'s one `int()` is now on one to six ASCII digits; its other
operations on request text (line splitting, the duplicate comparison, the
derivation) run only after the schema has bounded that text, and the chooser's
loop ends at the first free number. `onboarding_app.py` converts nothing on the
server; the page's `Number()` takes one to six ASCII digits. Request bodies that
cannot be parsed -- an integer of 5000 digits, nesting 100000 deep -- are
refused by the framework with 400 before any route runs, as before this change;
an oversized intent, row text, actor ident or field name is refused with 422,
and an oversized proposal id with 409.

**What it does NOT establish.**

1. **A browser's behaviour.** No JavaScript executes in this change's
   tests; the page is pinned on its source text, and the journey drives the
   routes the page calls with the value the page composes. That a browser
   renders, focuses and announces as written is not observed here, and no
   assistive technology was run.
2. **Every entry the build could later refuse.** The rule covers the intent
   and the requirement rows as the derivation and the capsule judge them. A
   project name starting with `#` is still refused only at `POST /api/brd`,
   and nothing here judges whether a requirement is clear, testable or what
   the person meant; two rows that say the same thing in different words are
   not caught.
3. **Completed basic-user acceptance.** This is a requirements-entry
   affordance on the existing page. It is not a completed basic-user
   acceptance of the onboarding journey, which ended at GOVERN (A-032)
   until A-049 and now reaches READY over a simulated provider's fixture,
   and the human actor is still declared rather than authenticated.
4. **A generated application's safety.** No generated-application safety
   boundary is claimed (A-047's limit stands).

**Serves.** A-035's basic-user journey, which this lets carry confirmed
requirements from the page; A-045, whose identity rule the rows feed and
which is unchanged.

## A-049 The greenfield profile runs the real `nornyx check` on the contract each build generated, bound to its digest, and only that check's pass is a governance validation

**Assumption.** A greenfield build has asked the governance question when the
installed Nornyx CLI has checked the contract that build generated --
`.nornyx/generated/brd_contract.nyx`, written from the BRD by
`DevelopmentFlow.requirements()` -- and has passed those exact bytes. A pass
over other bytes, a cached or recorded pass, or a pass the build reports
about itself is not that answer.

**The defect.** READY requires a `gate_results` and a `governance_validation`
reference (`experience.STAGE_EVIDENCE`), and `experience_build.flow_evidence`
produces a governance validation only from a gate that ran the Nornyx CLI.
The greenfield acceptance profile ran the trusted verifier and no Nornyx
gate, so every greenfield build reached GOVERN with no governance validation
and READY was refused with "requires evidence of kind
'governance_validation'": the dead end A-032 records. The basic-user journey
(A-035), with or without confirmed requirements (A-045, A-048), ended there.

**The repair.**

- `DevelopmentFlow.requirements()` records the SHA-256 of the contract's bytes
  as generation wrote them, before any worker runs: in the result as
  `generated_brd_contract_digest` and in the `requirements_normalized` ledger
  event as `generated_contract_digest`. The digest is computed from the
  renderer's text (`contract_generator.render_brd_contract`, the text the
  generator writes as UTF-8 with no newline translation), not read back from
  the path.
- The greenfield profile declares a governance check
  (`GREENFIELD_PROFILE_DEFINITION["governance"]`, version 3 -> 4, in the
  parent and in the verifier's echoed copy), and the flow's greenfield
  acceptance runs it after the verifier on every acceptance pass:
  `gates.trusted_contract_check`, recorded as the gate
  `greenfield:nornyx-contract-check`.
- The check examines the contract (`lstat`, `resolve`), refuses anything that
  is not a regular file at that path inside the project (a link, a
  directory, a path that resolves elsewhere) or is larger than 16 MiB, and
  then reads it through ONE descriptor: opened without following a link and
  without blocking where the platform offers those flags, and judged as a
  descriptor -- a regular file, the device and inode that were examined,
  within the bound -- before anything is read from it. It compares the
  digest of what it read with the recorded one. Bytes changed or removed
  after generation are not this build's contract: no check runs and the gate
  fails.
- The bound bytes are copied to a private read-only snapshot in a temporary
  directory outside the project (read back after the check through the same
  descriptor rule), and the CLI's own entry point
  (`nornyx.cli:main`) checks the snapshot, run by the trusted interpreter
  with `-I` from that directory, in the constructed environment the verifier
  uses (no PATH, PYTHONPATH or PYTHONHOME), under a 120-second timeout. No
  PATH lookup decides which `nornyx` runs.
- The verdict is read from what Nornyx writes, not from the exit status
  alone: a pass is exit 0, no error-level diagnostic and Nornyx's
  "Nornyx check passed" line; a refusal is exit 1 or 2 with at least one
  error-level diagnostic; anything else -- stderr, output that is not
  Nornyx's, an exit 0 without the pass line, a timeout, a failure to start --
  is an error. Only the pass passes.
- `experience_build` recognises that exact command as a Nornyx gate: a record
  named `greenfield:nornyx-contract-check`, whose executable is the running
  interpreter's absolute path, then `-I`, `-c`, the bootstrap and `check`,
  and whose subject is an absolute `brd_contract.nyx` in a
  `nornyx-forge-governance-` directory. It keeps copies of those constants
  because the layering forbids it importing `gates`; a test holds them
  equal. The rule for a non-greenfield gate is unchanged: a recorded
  command whose first word is `nornyx`, as `default_gates` runs it through
  PATH.

**Fail closed, as measured.** A contract Nornyx refuses, one edited after
generation into bytes Nornyx would pass, one deleted, and a check that
cannot run each fail the gate, so the build is not accepted, the lifecycle
records a failed BUILD, no governance validation is recorded, and READY is
refused with "failed at BUILD; retry it". Where the CLI ran and refused, the
translator's governance validation reports `passed: false`; where no check
ran, there is none at all. A greenfield build therefore either records a
passing governance validation at GOVERN or fails at BUILD, where `retry`
applies.

**Tests.** `tests/test_governance_contract_check.py` (38) holds the check
against the installed CLI: the pass and its translation, two refusals
(`MISSING_PROJECT_NAME`, `PARSE_ERROR`), every not-run case above, six
malformed recorded digests, an interpreter inside the project, five ways
the check errors without passing, and the first review's fifteen cases
below. `tests/test_simulated_journey.py` now
carries the intent-only journey, the four-requirement journey and the eight
page rows to READY, marked by the human through `POST /api/journey/ready`,
asserting the gate's command, its provenance and the GOVERN and READY
evidence read back from the store; and
`test_eight_rows_without_a_passing_contract_check_are_refused_at_build`
carries the four negatives through the shipped surfaces. Red first on
`39067e7`, with only these test files changed: 31 of 42 fail -- every new
check case (the check does not exist), the three READY journeys and the
memory-store journey (no governance gate ran, READY refused), and the four
negatives (the base accepts each build, a deleted or edited contract
included). The 11 that pass are controls whose outcome this change must not
move: determinism, the untested-requirement refusals, the verifier's own
refusals, the real-provider tripwire, the memory-store specimen and the
CrewAI initialisation failure.

**Review of the first head.** The Codex review of `8ae32b3` found two
defects.

- **P1 (inline comment 4353133109).** The contract was examined by path and
  then opened by path, so a file put in its place in between -- by a process
  a provider left running -- was read unexamined: a FIFO blocked the read
  before the timeout applied, and a link was followed. Repaired as above,
  for the class and not only the line: every read by path of a file
  something else could replace, in the files this change touches, now goes
  through one judged descriptor -- the contract; the contract's snapshot,
  read back after the check; the verifier's own snapshot, digested by the
  parent after the verifier ran, where a pipe blocked acceptance with no
  timeout left; and the verifier's reader of subject files, `_safe_bytes`,
  which now opens without blocking and refuses a descriptor that is not a
  regular file. The flow's digest, which was read back from the path right
  after generation, is now computed from the rendered text. What holds per
  platform: on POSIX, a link is refused at the open (`O_NOFOLLOW`) and a
  pipe opens without blocking (`O_NONBLOCK`) and is refused at `fstat`; on
  Windows neither flag exists, and the open follows a link, so what refuses
  a replaced or linked file there is the descriptor's identity compared with
  the `lstat`, with the size bound applied to the descriptor. No pipe
  protection is claimed on Windows, where a pipe is not a file in the
  project tree. Red first on `8ae32b3`, with only the two test files
  changed, 16 of 57 fail: the pipe blocked the check; the link, the renamed
  file and the replaced snapshot were read and passed; a pipe blocked the
  verifier snapshot's digest and the verifier's reader; the rendered-digest
  test cannot import the renderer; the translator's constants test and the
  seven negatives below fail; and the journey's refused-contract case fails
  at its seam, which replaces the renderer that does not exist there. The
  grown file is refused there too, because the old reader bounded what it
  read, and is kept as a control.
- **P2 (inline comment 4353133125).** The translator's test was the trailing
  five arguments, so `/bin/false`, a provider's executable or an empty
  string in front of them made a passing record a passing governance
  validation. Repaired as above, with seven negatives: another executable,
  an empty one, a relative one, a relative snapshot, another snapshot name,
  another snapshot directory and another gate name. Each was translated into
  a passing governance validation on `8ae32b3`.

**What changes for an intent-only build.** It reaches READY too: its
generated contract carries one goal, BRD-001, and Nornyx passes it.

**Not changed.** The verifier's seven checks and their verdicts, the
`gate_results` rule (every gate passed), the Experience Contract's evidence
table, the requirement-identity rule (A-045), the action boundary (A-047),
provider eligibility, and the default (non-greenfield) gates.

**What it does NOT establish.**

1. **A runnable application.** READY in the simulated journey is a lifecycle
   record over a simulated provider's fixture (A-035): no live provider
   built anything, and nothing produced can be run as a product.
2. **That the contract governs the build.** Nornyx checks that the generated
   contract is well-formed against its own rules and governance packs. The
   contract's content is a deterministic rendering of the BRD; nothing here
   checks that the application does what the contract says, and no
   generated-application safety boundary is claimed (A-047's limit stands).
3. **Which Nornyx ran, beyond the interpreter.** The record names the
   distribution version the trusted interpreter's installed metadata reports
   and the entry point it imports; the CLI's own files are not digested.
4. **A bounded check of hostile bytes.** The checked bytes are the ones Forge
   generated, so the CLI is not run on provider-authored input; it runs under
   a timeout, not under the verifier's OS resource limits. The CLI opens the
   snapshot by its own path; the snapshot sits in a private directory and is
   compared before and after.
5. **The provider's other writes.** The binding covers the contract file. It
   says nothing about any other file the provider changed.
6. **The non-greenfield rule.** A gate whose recorded command begins with
   `nornyx` is still a Nornyx gate, as before: `default_gates` runs the CLI
   through PATH and records it that way. Which `nornyx` that was is not
   established, and this change does not touch that path.
7. **Pipe protection on Windows.** None is claimed: Windows has no
   `O_NONBLOCK` or `O_NOFOLLOW`. What holds there is the descriptor's
   identity and size, compared with what was examined.

**Serves.** A-032's third stuck position, which this closes for greenfield
builds; A-035's journey, which now reaches READY; and the
request that a requirements-bearing journey be able to reach READY on a real
governance check rather than a synthetic one.

## A-051 An accepted build's produced application is named by a Forge-written, sealed manifest, and the handoff is a separate gate that is never offered in simulation

Numbering: A-049 and A-050 were taken by two pull requests open when this
entry was written; this entry takes the next free number so that the three can
merge in any order. A-049 has since merged and precedes this entry.

**Assumption.** What a governed build produced can be named, after it is
accepted, by one manifest that Forge -- not the provider and not the
development flow -- renders from its own records, and that the capsule store
seals outside the project; and handing the result to a person can be a gate of
its own, separate from READY, that re-verifies the manifest and the files
before it offers anything.

**What it is.**

1. **The Produced Application Manifest (PAM),** `produced_app_manifest`.
   `render_pam` is pure, so the manifest's digest -- `pam/<sha256>` -- is
   computed from the text Forge rendered. It records the trusted verifier's
   subject digest and every inspected file's SHA-256; the entry point
   `app/__main__.py`; the dependency declaration, the Python standard library
   only in version 1; the digest of the contract Forge renders from the
   accepted BRD; the BRD's file digest and scope binding and the capsule's
   chain tip; the provider and the Provider Contract's own eligibility row
   for it; the verifier's identity and gate profile; and Forge's version and
   revision. Its source is the trusted verifier record the flow returns in
   memory, never `.nornyx/runs/build-summary.json`. `validate_pam` checks the
   exact key set at every level, the canonical encoding, each digest's form,
   the subject digest recomputed from the listed files, the application file
   list derived from them, the BRD digest and the scope tip; it cannot check a
   claim against the world, and the issuer and the gate do that.
2. **Forge-only writing, bound to the seal.** `pam.json` is the store's third
   authority file. The build thread issues it inside the post-build critical
   section -- under the store lock, after the store has matched the seal taken
   at BUILD -- and only for an accepted build the contract licenses to GOVERN,
   and `CapsuleStore.save_produced_application` writes it in the same commit as
   the GOVERN transition. After sealing, the sealed `pam.json` and
   `experience.json` are compared with the bytes Forge rendered; a difference
   is a tamper finding that removes the commit with the seal it followed, and
   the build is recorded as a failure. The seal schema is version 2: it seals
   the three files and records the manifest's `pam/<sha256>` beside its bytes,
   and a seal whose two records of the manifest disagree is refused as not one
   Forge wrote. A version-1 seal with exactly its two files is still read, as
   sealing no manifest, so no store protected before this change becomes
   TAMPERED; the next commit Forge makes rewrites it as version 2.
   **Every read of an authority file or of the seal fails closed.** The seal
   check, the snapshot a seal is taken from, the seal record, both loads and
   the handoff gate read through one bounded descriptor and treat bytes that
   are not UTF-8 (UTF-16 included), a directory or link where the file
   belongs, a file over the bound, and a file that vanishes or is replaced
   between the look and the read as a finding -- a seal problem with a
   snapshot to restore from, an unreadable seal, or the store's own refusal --
   never as an exception; JSON with a repeated key is refused rather than
   resolved. A byte-order mark, a NUL, a truncation or an empty file differ
   from the sealed text, or are not one JSON document, and are refused the
   same way. Before this, an undecodable or non-regular `capsule.json` or
   `experience.json` raised out of the seal check exactly as `pam.json` did;
   the rule covers all three (Codex P1 4362912628). The comparison keeps its
   meaning: the sealed text is compared with the file's text, strictly
   decoded, with the universal newlines `read_text` gave it. JSON that parses
   is still held value by value where Forge alone writes it. The seal record
   must be exactly a seal this adapter writes: the revision a full commit,
   the store a non-empty string, each sealed text absent or one JSON document
   with unique keys, the manifest reference the digest of the sealed
   manifest, and no `NaN`, `Infinity` or string that cannot be encoded as
   UTF-8 anywhere in it -- an escaped lone surrogate parsed into the manifest
   text used to raise out of the seal check, and one in the revision or a
   sealed text used to raise out of a restoration (Codex P2 4363826001). The
   manifest's own validation refuses the same values, and turns any type or
   encoding error into its refusal. The capsule's and the lifecycle's values
   are not held to the encoding rule: they arrive from requests, Forge writes
   them escaped, and refusing one there would make a store Forge wrote
   unreadable instead of refusing a damaged seal.
3. **Issuance checks provenance, statically.** A manifest is issued only when
   Forge's own read of the project reproduces the subject digest and file count
   the verifier accepted, the verifier record names the trusted verifier and
   profile, the BRD the verifier accepted is the BRD the scope confirmation
   bound, and the static check finds nothing: `app/__main__.py` present and
   parsing, every import outside `tests/` the standard library or the
   application's own module (and in `tests/`, also `pytest`), no import of
   `nornyx_forge` anywhere, no produced file shadowing it, and no reference
   at all to a dynamic import or execution primitive, called or not. The rule
   follows no binding; it refuses the spellings wherever they occur: the names
   `__import__`, `eval`, `exec`, `compile`, `__builtins__`, `importlib` and
   `builtins` in any position; any import of `importlib` or `builtins`
   (submodules and aliases included) and any imported name or alias spelling
   a primitive; the attributes `.__import__` and `.import_module` on
   anything; a function, class or parameter name, a `global` or `nonlocal`,
   or an exception or pattern capture spelling one; and a `getattr` whose
   member is a string literal spelling one. It is conservative: a local that
   merely shares one of those names is refused too. The same check runs at
   issue and again at the handoff gate. A build it issues nothing for is
   recorded exactly as before, and `GET /api/build` says why.
4. **The handoff gate,** `produced_app_handoff.assess_readiness`. It loads the
   manifest only from a store that passes `assert_sealed()` and carries a seal
   -- a store with no seal is refused, never read as legacy -- takes it from
   the seal, validates it, re-reads and re-hashes every produced file (a file
   changed, removed or added is named), re-runs the static check, and offers
   "Open application" only when the Provider Contract's unchanged
   `governed_build_eligibility` makes the build's provider eligible, both in
   the row the manifest recorded when it was issued and asked again now. The
   row at issue is the contract's, not the verdict the build route was handed,
   so a build made under an injected verdict records an ineligible row and is
   never offered. `open_application_readiness` is the only production entry
   and passes the contract's own decision. No route or page offers the action
   in this change.
5. **No produced code is executed.** The static check is `ast` over bytes;
   nothing is imported, compiled to code or run, and no process is started on
   a produced file -- a test records every child the issuer and the gate start
   and finds only the store's `git`. Every produced file is read through one
   descriptor, judged by that descriptor -- a regular file, the same file
   `lstat` saw, within the verifier's bound, unchanged while it was read -- and
   never by reopening its path.
6. **The reference application exists only in tests.** A test-only simulated
   provider writes Forge's own support-case specimen from templates under
   `tests/specimens/produced_app/*.py.txt`, which pytest does not collect and
   which neither the wheel, the bundle nor the container image contains; a
   test holds that no shipped file names them. Shipped Forge never generates
   it.

**The claim, and its bound.** The PAM is written by Forge after the post-build
seal check; its exact bytes are sealed outside the project, and the handoff
gate re-verifies them and the produced files against it. This detects
accidental change and change by a writer confined to the workspace. It does
NOT resist a same-user process, which can rewrite the store and seal together
or race the write; that needs provider confinement or an external anchor.
Currency stays `not_independently_anchored`.

**What it does NOT establish.**

1. **A file digest is only as good as Forge's read.** A same-user process can
   swap a file around that read -- the shape of P1 4356060742 -- and the held
   descriptor narrows that window without closing it.
2. **A runnable application.** The mechanism is exercised on a Forge-authored
   reference app; it is not a provider build, not a runnable Forge-generated
   application, and no produced code is executed. Whether `python -m app`
   starts is not checked: the entry point is checked present and parsing only.
3. **Any handoff today.** No provider is eligible on any platform, so the gate
   offers nothing in the shipped product; its positive path is exercised only
   at the unit level with a row and a verdict the test supplies.
4. **A change to READY.** READY requires what it required before; the manifest
   is not READY evidence, and a simulated READY is still not a runnable
   application.
5. **The `build_acceptance` ledger as an anchor.** It is provider-writable and
   its chain is recomputable, so the manifest is not bound to it.
6. **That the generated contract is the one the flow wrote.** The manifest's
   contract digest is of the contract Forge renders from the accepted BRD; the
   bytes at `.nornyx/generated/brd_contract.nyx` are not read.
7. **That produced code cannot reach Forge.** The import scan is a static
   check over the spellings listed above, and no more. What code computes at
   run time -- a name assembled and looked up some other way (a computed
   `getattr`, `globals()`, `sys.modules`), a code object, an encoded string --
   is beyond any static scan, and this change does not try to chase it. The
   check is not a statement about runtime isolation. That the application
   runs without Forge is established only
   at execution time, by running it from a copy in which Forge is not
   importable, and this change executes nothing.
8. **That the standard-library list is every interpreter's.** The static check
   uses the module names of the interpreter Forge runs on.
9. **Windows coverage of the new tests.** The two new test modules run in the
   Linux test jobs; the Windows runtime job runs a fixed module list that does
   not yet name them.

**Serves.** A-022 and A-029, whose seal and bound it extends to a third file
without moving either; A-035, whose simulated journey it extends to an
application with an entry point; and A-019, since the produced project is the
verifier's subject and never its verifier.

## A-052 A worker may start its provider through the hash-pinned run-act gate, opt-in; the default start is unchanged, and the gate path is refused before any process when anything about it is wrong

**Changed by A-068.** The vector, the console rule and the pin below are A-052's as
first written. A-068 replaces them: the arguments are one array in a
command, the gate is given Forge's standard input only when it is a pipe, and
the pin is the gate that takes both. The two transport refusals below no longer
exist, because neither shape is altered now.

**What changed.** `claude_worker.ClaudeCodeWorker` and
`codex_worker.CodexWorker` take an optional `launch` (default `None`). With
`None` nothing in either worker changes: the same vector, `_provider_env()`,
working directory, timeout and capture, and every test that pins today's
argument vector and environment passes unmodified. With a
`provider_gate.GateLaunch(gate_script, provider_exe, role, execution_policy)`
the worker builds the vector it always builds, after the same executable and
workspace checks, and hands it to `provider_gate.launch_through_gate`, which
starts Windows PowerShell 5.1 on the gate script with exactly:

    <system directory>\WindowsPowerShell\v1.0\powershell.exe -NoProfile
      -ExecutionPolicy <policy> -File <gate script> -Action Run
      -AuthorizedSha256 <PINNED_RUN_ACT_SHA256> -Role <role>
      -ProviderExe <provider executable>
      -ProviderArgs <subprocess.list2cmdline(the worker's arguments)>

`PINNED_RUN_ACT_SHA256` is
`8830b243ff911a5c1aaaa026cb30a259d8bfc070ae6e6753a2096f8b1c7441e1`, the SHA-256
of the one gate script this path will start; it is a constant, not a setting.

**What is refused, each before any process exists.** A launch that is not a
`GateLaunch`; a host with no Windows system directory; an execution policy
outside PowerShell's names; a role that is not a short identifier; a gate
script that is not absolute, or a provider executable that is not an absolute
Windows path, or either holding a NUL or a quote; a worker whose executable is
not the gate's provider executable; a NUL anywhere in the vector; a command
line over 32767 UTF-16 code units; a `-ProviderArgs` value PowerShell would read as a
parameter name, or one that ends in whitespace; no console; and a gate script
whose bytes are not the pinned
bytes, or that is not one regular file. Each is a `WorkerResult` in the
`error` class with returncode 2, the workers' own value for an invocation that
could not be formed, and never an exception.

**The two transport classes, measured.** Through a real `powershell.exe
-File` on a stub with the gate's parameter names, on a Windows 11 host:

1. **A parameter name.** list2cmdline leaves a value with no space or tab
   unquoted, and an unquoted `-ProviderArgs` value beginning with `-`,
   U+2013, U+2014 or U+2015 is bound as a parameter name -- `-NoCredential`
   included -- rather than as the value.
2. **Trailing whitespace.** A quoted `-ProviderArgs` value -- one holding a
   space -- that ends in LF, CR, VT, FF, U+0085, U+00A0, U+2028, U+2029,
   U+2003 or U+3000 arrived without that last character. The windows-runtime
   job found this first, on the first head of this change, through a
   transport case whose prompt ended in a newline; the host measurement
   above was taken after it. The same characters inside the value, at its
   start, and before an inner closing quote arrived intact.

Quoted values beginning with a dash, quotes, backslashes, CR, LF, tab,
non-ASCII text and an 8000-character prompt arrived unchanged. No worker
builds either refused shape today: every worker vector carries a prompt with
spaces, and the value ends in whitespace only when the worker's last argument
does and holds no space. Both are refused rather than assumed absent or
carried altered. The windows-runtime job repeats the round trip and both
alterations (test_the_vector_reaches_a_powershell_file_parameter_block_unchanged and
test_powershell_alters_each_refused_class, both since replaced under A-068).

**What the gate process gets.** Only `-Action Run`; nothing in the module
spells another action or a switch. No credential: Forge holds none for this
path. The environment is constructed -- `SystemRoot`, `windir`, `ComSpec` and
`PATH` from the system directory the operating system reports
(`GetSystemDirectoryW`), and a fixed list of ordinary names copied when
present -- so no `FORGE_*` variable, provider key or provider home variable
can pass. PowerShell is named by that system directory, never through PATH or
`SystemRoot`. The console's streams are inherited and nothing is captured,
because the gate prompts on the console; and there is no timeout, because
killing the gate mid-cycle would leave its cycle open. The gate script is read
and hashed through one handle that, on Windows, refuses writers, renames and
deletion until the gate has exited.

**Every gate exit is a failed worker run.** The gate gives the provider its
own run directory and releases what it produced only after later actions this
change never takes, so no provider output reaches the worker's workspace on
this path. `success` is False for every exit code. The gate's own status is
named in the output -- "The gate exited N", with the meaning of 0, 10 or 20,
or that it is none of them -- and the result's returncode is always 3
(`GATE_RAN_RETURNCODE`), whatever the gate exited. A gate status of 124 or 127
passed through would have read as a timeout or an absent executable, neither
of which is true here; with the constant, the Provider Contract's
`classify_result`, unchanged, maps every gate exit to `error`. The first head
of this change passed the gate's status through, which allowed the collision.

**A start failure is not an absent executable.** If Windows PowerShell cannot
be started, the result is `unavailable` (127) only when the operating system
reports the file not found (`FileNotFoundError` with Windows error 2 or 3).
Any other start failure -- Windows error 206, which CPython also raises as
`FileNotFoundError`, among them -- is the refusal before start (returncode
2) with the operating system's words. The length preflight counts the command
line `list2cmdline` builds in UTF-16 code units, as `CreateProcessW` counts
its 32767 bound, so a character outside the Basic Multilingual Plane counts
twice; it counted characters at first, and a vector of emoji passed it and
failed at the start, reported as `unavailable`.

**The launch mode is named for the gate it pins.** `LaunchVia` is `direct`
or `d3g_gate`; the first head called the second `d2_gate`, after the design
rather than the gate.

**What it does NOT establish.**

1. **Anything about the gate's logon, separation or eligibility.** No claim
   is made of how the gate logs the provider on, that the provider is
   separated from Forge, or that any provider is eligible. Eligibility is
   still decided by the Provider Contract's own table, which this change
   neither reads nor changes; `test_eligibility_is_the_contracts_table_in_both_modes`
   holds the verdicts equal in both modes.
2. **A Forge build through the gate.** The gate path cannot produce a Forge
   build until handing the workspace in and the output back exist, which is a
   separate decision.
3. **That the gate ran.** No gate script, provider or credential was run or
   used. The Windows tests start a stub with the gate's parameter names only,
   and measure transport: that the vector reaches a PowerShell 5.1 parameter
   block as sent.
4. **That a directory on the script's path cannot be replaced** between the
   hash and PowerShell opening the file by path. The held handle covers the
   file; the gate also checks its own SHA-256 against the pin it is given.
5. **Wiring.** Nothing in Forge passes a `launch` today: no route, flow,
   registry or runtime configuration selects the gate path.

**Serves.** The Provider Contract's rule that failure is a `WorkerResult`,
never an exception; A-027's rule that the provider environment carries no
Forge secret, extended here to a constructed environment; and this
repository's rule that a run is reported as what it is.

## A-053 A build renders a closed runtime operation contract from declared operations, and network capability is refused statically and measured refused while a subject's tests run

**Claim limit, stated first.** This is a mechanism on Forge-authored
specimens; not a provider build; not a runnable Forge-generated application;
the audit-hook guard is a test mechanism, not confinement. No produced
application is built, launched or handed off by anything here, and no code
runs that the test executor did not already run: the specimen's tests run
through the existing trusted verifier and its existing executor, exactly as
the simulated journey's application's tests do.

**What changed.**

1. **The runtime operation contract.**
   `contract_generator.render_runtime_contract(model, declarations)` renders a
   closed operation table as canonical JSON (sorted keys, two-space indent,
   ASCII, LF, one final newline), and `generate_runtime_contract` writes those
   exact bytes to `.nornyx/generated/runtime-contract.json`. Each entry holds
   an operation, its consequence, its risk, the capability it exercises, the
   BRD requirement it serves and its disposition. The contract also binds the
   BRD (`source`, `source_digest`), the registry it was classified against
   (`nornyx_runtime.OPERATION_REGISTRY` and a digest of its entries), the two
   consequences that are always refused, and `unlisted_operation: refused`.
2. **Declared, never inferred.** An operation enters the table only because a
   caller declared it, by its exact registered spelling, for a requirement of
   this BRD. Every other field comes from the registry (A-047). The renderer
   never reads a requirement's title or statement, so a row whose words say
   "delete" or "send" declares nothing, and a row whose words describe a note
   but which declares an external send is recorded as `external_transmission`.
   A declared operation the registry does not define -- another spelling,
   padding, case, a string subclass, a non-string -- is refused with
   `OPERATION_UNREGISTERED`; so is a requirement the BRD does not have, a
   section, and declarations that are not a mapping.
3. **Disposition.** `permitted` only for an operation whose registered
   capability needs no approval and whose consequence is not
   `destructive_bulk_deletion` or `external_transmission`; every other
   operation is `refused_no_approval_mechanism`, because no approval mechanism
   exists for a produced application. The two named consequences are refused
   before the capability is read, so a registry that carried them as low risk
   would still not release them. Today only `send guidance` is permitted.
4. **The validator.** `validate_runtime_contract(text, model)` accepts a
   contract only if it is byte for byte what Forge renders from the model and
   the declarations read back from the contract's own entries. No field is
   accepted unchecked: every consequence, risk, capability and disposition is
   re-derived from the registry, the BRD binding from the model, the registry
   binding from the registry, and an extra, missing, repeated, reordered or
   reformatted field, a non-JSON constant or a non-text value changes the
   text. A contract with an entry removed is still a rendering -- for fewer
   declarations -- and is only stricter, since the removed operation becomes
   unlisted and refused; what tells it from the build's own table is the
   digest bound at generation, never this validator.
5. **The build's binding.** The development flow renders the contract beside
   `brd_contract.nyx` and records `generated_runtime_contract` and
   `generated_runtime_contract_digest` -- the SHA-256 of the renderer's text,
   not of bytes read back from the path -- in its data and in the
   `requirements_normalized` ledger event. **The shipped build declares no
   operation**: no confirmed field carries a declaration yet, so its contract
   is the empty table and every operation is refused. Nothing yet re-reads
   the recorded digest.
6. **The executor's network guard.** The greenfield test executor's audit
   hook refuses each `socket.connect` (also `connect_ex`), `socket.bind`,
   `socket.sendto`, `socket.sendmsg`, `socket.getaddrinfo`,
   `socket.gethostbyname` (also `gethostbyname_ex`), `socket.gethostbyaddr`
   and `socket.getnameinfo` event while the subject's tests run, with
   `PermissionError`, and COUNTS each refusal. The count is written by the
   executor into its trusted completion record as `network_refused`, so an
   attempted send is measured refused rather than asserted by the code that
   attempted it, and a subject that catches the refusal is still counted.
   There is no loopback exemption. The result protocol moves to
   `nornyx.greenfield.pytest_result.v2`; the runner, the verifier and the
   trusted parent each require the new key as a non-negative integer that is
   not a boolean; the verifier records `network_guard:
   executor-audit-hook-refusal-test-mechanism-not-os-confinement` in every
   test-execution record and the parent requires it; and a passing test gate
   whose subject attempted the network says how many attempts were refused.
   The executor's source changes, so `GREENFIELD_TEST_EXECUTOR_DIGEST` (and
   the runner's digest, which embeds it) change. The profile's version moves
   3 -> 4 in the gate and its echo in the verifier. A-049 also moved it
   3 -> 4, for its governance entry, on a branch of its own; merged, the
   profile is neither of those two, so it is version 5, and no version
   number names two different profiles.
7. **The static refusal.** The verifier refuses network capability in any
   module outside the explicit side-effect directories (`adapters/`,
   `services/`, `tools/`, `workers/`) or suffixes, as it already refuses
   process capability, under the `architecture-boundary` gate: importing
   `socket`, `_socket`, `ssl`, `smtplib`, `ftplib`, `poplib`, `imaplib`,
   `nntplib`, `telnetlib`, `http.client`, `http.server`, `urllib.request`,
   `xmlrpc.client` or `xmlrpc.server`, `socketserver`,
   `wsgiref.simple_server`, `asyncore`, `asynchat`, `smtpd`, `requests`,
   `httpx`, `urllib3` or `aiohttp`, or `asyncio`'s stream helpers; by alias,
   by `from` import, by a star import, by an attribute chain from an imported
   name (`import urllib` then `urllib.request`), by plain assignment of one, by
   `getattr` with a constant member, and by `sys.modules` with a constant
   name. Only names an import bound are resolved, so a list called
   `requests` or a parameter called `socket` is not network capability. Tests
   are subject code: a test may call an adapter, never hold the capability.
   The modules `logging.handlers`, `logging.config`, `urllib.robotparser`,
   `webbrowser` and `_overlapped` are in the table too.
7a. **The fail-closed reference rule** (the first review round). Following
   every alias of a reflective accessor is a race against spellings -- the
   review's own case was `fetch = getattr; fetch(asyncio, "open_connection")`
   -- so outside the same side-effect modules the verifier refuses the
   REFERENCE, never the use, and resolves no alias to do it. Refused, under
   `architecture-boundary`, as "network or reflective capability reference":
   - an attribute, on any object, named like one of asyncio's network helpers
     (`open_connection`, `open_unix_connection`, `start_server`,
     `start_unix_server`, `create_connection`, `create_server`,
     `create_unix_connection`, `create_unix_server`,
     `create_datagram_endpoint`, `connect_accepted_socket`, `getaddrinfo`,
     `getnameinfo`, `sendfile`) or starting `sock_`; the same name imported
     from any module or matched by keyword in a class pattern; and a literal
     `getattr` naming one;
   - an attribute, on any object, named like an unambiguous network module or
     a network module's parent (`socket`, `_socket`, `ssl`, `_ssl`,
     `smtplib`, `ftplib`, `poplib`, `imaplib`, `nntplib`, `telnetlib`,
     `socketserver`, `asyncore`, `asynchat`, `smtpd`, `httpx`, `urllib3`,
     `aiohttp`, `webbrowser`, `_overlapped`, `http`, `urllib`, `xmlrpc`),
     because a module that imported one exposes it as an attribute
     (`email.utils.socket`);
   - any reference to, or binding of, `getattr`, `__import__`, `eval`,
     `exec`, `compile`, `vars`, `globals`, `locals`, `breakpoint`, `help`,
     `attrgetter`, `methodcaller`, `get_type_hints`, `Formatter`,
     `get_field`, `__loader__`, `__spec__`, `__getattr__`, `builtins` or
     `importlib` -- as a name or an attribute, and bound by any form
     (assignment, annotated, augmented, walrus, tuple, `for` target,
     parameter or default, `lambda`, comprehension, `global`/`nonlocal`,
     definition, import alias, `except` name, pattern capture) -- other than
     the one direct call `getattr(obj, "literal")`: two or three positional
     arguments, a string constant second, no keywords and no unpacking. So no
     alias of an accessor can be bound. Conservatively, this also refuses a
     class that defines `__getattr__` outside an adapter;
   - any import of the import and code-loading machinery: `importlib`,
     `builtins`, `pkgutil`, `runpy`, `zipimport`, `imp`, `code`, `codeop`,
     `pickle`, `_pickle`, `marshal`, `shelve`, `copyreg`, `doctest`,
     `timeit`, `pdb`, `bdb`, `profile`, `cProfile`, `trace`.

   Inside an adapter, all of it is allowed. `asyncio` used for non-network
   work and a direct literal `getattr` stay accepted everywhere.
   `tests/network_class_challenge.py` holds the whole-class challenge -- every
   binding form, imported aliases and star imports, attribute access on any
   object, `getattr`, `vars()`, `globals()`, `__dict__` and `sys.modules`
   lookups with literals, `__builtins__`, class and instance attributes
   holding the accessor, a decorator returning it, `attrgetter`,
   `methodcaller`, format fields, `__getattribute__`, `__loader__`, the
   import machinery, `eval`/`exec`/`compile`, and a walk of `__subclasses__`
   -- 83 variants with the two below, each refused by the network marker,
   this rule or the interpreter-control refusal that already existed, and
   seven controls that stay accepted.

   **One name check at every position** (the second review round). The
   exact-head review found two positions checked against a narrower set than
   the rest: the literal member of a direct `getattr` was checked against the
   network helpers only, so `getattr(operator, 'attrgetter')` passed, and a
   class pattern's keyword attribute was checked against the network names
   only, so `case object(attrgetter=grab)` passed. The forbidden set itself
   is unchanged; it is now applied UNIFORMLY. `_forbidden_name` is the one
   combined set -- the reflective names, the network attribute names, the
   network helpers with `sock_*`, and the code-loading modules -- and every
   position the rule reads a name from calls it and nothing else: a plain
   name in any context; an attribute; each dotted part of an imported
   module, each imported name and each alias; the literal member of
   `getattr`, `hasattr`, `setattr` or `delattr`; a class pattern's keyword
   attribute; a keyword argument's name; a capture, star capture or mapping
   rest; a parameter; a function or class name; an `except` name; and a
   `global` or `nonlocal` name. The direct literal `getattr` keeps its one
   exemption -- for the function name only; its literal is checked like any
   other name. Each of the 23 positions is tested with a name from each part
   of the set and with an ordinary name. As a consequence, outside an adapter
   these are now refused as names too: `urllib` and `http` (so
   `import urllib.parse` and `from http import HTTPStatus`), and the
   code-loading module names `code`, `trace`, `profile`, `help`, `compile`
   and the rest, as an attribute or a variable. Forge's own specimen renamed
   its refusal's `code` attribute to `reason_code` for this reason; the rule
   was not narrowed for it.
8. **Forge's own reference specimen.** `tests/runtime_boundary_specimen.py`
   writes a small notebook application whose every state-changing request
   goes through an embedded boundary that reads the Forge-rendered contract,
   accepts only its exact shape, refuses an operation the table does not list
   (`OPERATION_UNREGISTERED`), refuses every operation the table does not
   permit, and refuses `destructive_bulk_deletion` and
   `external_transmission` whatever the table says. Its one socket lives in
   `app/adapters/outbound.py`. Its BRD carries two Forge-authored refusal
   rows -- removing every note at once, and forwarding a note to an outside
   address -- each declaring its operation by the registry's spelling. Run
   through the real verifier, its six tests pass, the refused deletion leaves
   every note and the refused forward sends nothing, and the executor's count
   shows exactly one network attempt refused: the test that skips the
   boundary and calls the adapter directly. Weaken the boundary and the
   specimen's own tests fail the build; move the socket out of the adapter
   and the static refusal fails it. The specimen is never shipped and nothing
   under `src/` reads it.

**Behaviour that changed for a subject.** A subject's tests can no longer
open, bind or resolve any socket in the executor, loopback included. On
Windows, `socket.socketpair` is built from a loopback bind and connect, so an
`asyncio` event loop cannot start in a subject test there. A subject module
outside an adapter that imports a network module is now refused before its
tests run.

**What it does NOT establish.**

1. **Confinement.** A Python audit hook is a test mechanism, not OS
   confinement: ctypes, a native extension or another process can reach the
   network outside it. (The verifier refuses `ctypes` imports and the hook
   refuses process starts, but a native extension the subject ships is
   outside both.) It never stands in for confining a provider or a produced
   application, and the count is evidence about the tests that ran, not
   about the application. Independent network evidence must come from an
   execution context's own observer and the host's adapter state, not from
   this hook.
2. **Static completeness.** The static refusal is of the listed spellings,
   and computation while the code runs is beyond it. Outside it, by name:
   a module or a third-party package the tables do not name, or one that
   reaches the network inside its own code (a parser fetching an external
   entity); a network module exposed under an ambiguous attribute name
   (`.client`, `.request`, `.server`, `.requests`); a native extension the
   subject ships; and a primitive an adapter hands back to its caller, since
   each module is judged alone and calling an adapter is the intended path.
   Whether a produced application stays off the network, and runs apart
   from Forge, is shown only at execution time, by an execution context's
   own observer -- never by this static rule, and never by the audit hook,
   which is a test mechanism, not confinement.
3. **That any produced application honours the table.** Only Forge's own
   specimen is shown doing so. No provider builds an application here, none is
   run outside the executor, and the empty table the shipped build renders
   binds nothing an application reads yet.
4. **An approval mechanism.** None exists for a produced application; that is
   why every consequential operation is refused. Nothing here approves,
   authorizes or releases an act.
5. **A generated application's safety.** A-047's limit stands: no
   generated-application safety boundary is claimed.

**Serves.** A-047, whose registry now classifies a produced application's
declared operations as it classifies the demonstration's; A-035, whose
simulated journey's application is run by the same executor, now guarded.

## A-055 A run through the run-act gate reads a Forge-written input stage, its released output is imported only complete and with no credential-pattern hit, and its verification is static only

Numbering: A-054 is taken by a pull request open when this entry was written;
this entry takes the next free number so that the two can merge in any order.

**Claim limit, stated first.** Data handling on Forge's side of the run-act
gate's boundary (FD-021's adopted first-runnable path): no gate is run, no
provider is started, no account, right, access-control list, logon, process
or virtual machine is created or changed, and the gate's bytes and Forge's
pin of them (`provider_gate.PINNED_RUN_ACT_SHA256`, A-052) are unchanged. The
directories Forge is given -- a role's input zone, a gate release, a
verification root -- are provisioned by acts outside Forge, and their access
rules are those acts'. Every release in the tests is built by the test. Not a
provider build, not an executed application, not an eligibility change.

**What changed.**

1. **The input stage** (`gate_handoff.stage_inputs`). For one role, one stage
   `s<16 hex>` in the role's input zone, which must be named for the role and
   be EMPTY: at most one stage per role, and a stage an earlier cycle left, in
   any state, is the act's to remove and never Forge's. Forge renders the
   stage from the workspace's `BRD.md` alone -- the BRD, the generated contract
   and the runtime operation contract rendered from it, `requirements.json`
   and `traceability.md` as the flow renders them, and Forge's instructions to
   the provider -- plus, for a repair run or any run that reads an earlier
   run's output, the workspace of a complete import under `verified/`. Nothing else in the workspace is read.
   The intent is written to Forge's records directory and read back first;
   then each file is written new (exclusive create, no link followed), the
   stage is read back, and its manifest -- every path, size and digest, and
   each source's digest -- is written and read back. A failure after the
   intent leaves the stage REJECTED and retained, with its reasons recorded,
   and the next stage for the role is refused until the act removes it.
   `verify_stage` re-reads a stage against its manifest without writing.
2. **The fail-closed import** (`gate_handoff.import_release`). The release is
   untrusted. Before anything is written: the release directory is a plain
   directory named for the cycle; it holds exactly the manifest, the release
   record and one plain file per manifest row, and no directory, link,
   junction, hard link or named data stream; the manifest's SHA-256 is the
   digest the act cites; each row's bytes have its size and digest; every
   name is one spelling of one file (ASCII letters, digits, `.`, `_`, `-`; no
   `/`, climb, drive, stream, trailing dot, device name or case collision; no
   file that is also a directory); no workspace path is inside `.git`,
   `.nornyx` or any directory the trusted verifier never inspects; the
   workspace's `.forge-tree.txt` names exactly the other workspace files; and
   Forge's own credential pattern finds nothing in any released byte, read as
   one byte to a character and as UTF-16LE at both alignments. The release is
   listed again to show it did not change. Then the intent is written into a
   fresh, absent destination, every file is written new and read back, the
   release is listed a third time, the destination is enumerated to hold
   exactly what was written, and only then is the import record written. A
   destination with an intent and no record is INCOMPLETE, is never read as
   an import (`load_import`), and is never reused; `load_import` re-verifies
   every file, the record and its intent each time it is called.
   **Every bound is enforced before the work it bounds, and every file is
   read under its own kind's bound** (Codex P2 4368336129 and P2
   4368336127). From the manifest alone, before any item is read: every
   name, each declared size against the 500,000-byte bound of one file,
   the declared sizes' sum against the 10,000,000-byte bound of the
   subject, the workspace's file count, collisions and the presence of the
   completeness list; the rows are counted while the manifest is parsed.
   Each item is then read under its OWN declared size, so a file larger
   than its row says is refused without being read, and a running total
   of the bytes read refuses at once if it passes the subject bound. Before
   this the aggregate was checked only after every item had been read,
   scanned and kept. Forge's own records, intents and manifests are read
   under the record bound (4,000,000 bytes, the size the model parses),
   never under the subject file's 500,000: an import record of 1,951
   files was over 500,000 bytes, and the import it described was refused
   after it completed. Each imported or staged file is read back under the
   size Forge recorded for it.
3. **The credential pattern is Forge-owned data, never a caller's choice**
   (founder precaution, 2026-10-24). `gate_release_model.IMPORT_PATTERN` is
   Forge's copy of the gate's current seed pattern, `sk-[A-Za-z0-9_-]{20,}`,
   held in code. The import takes no pattern; no workspace, release or
   environment variable selects one; every import record, its intent and every
   gated manifest must record exactly that pattern -- its identifier, its
   expressions and their digest -- or it is refused. Changing it is a change
   to that file, made by pull request like any other, and may not make it
   weaker than the gate's current pattern. The pattern is known to match ordinary identifiers that end in
   `sk` before a hyphen (`task-management-dashboard-v2`); a correction has
   been decided and is not effective, and until it is such a match FAILS
   CLOSED: nothing is imported. The refusal names the items, never the match.
4. **Static-only verification** (`gate_handoff.verify_import_static`). The
   trusted verifier gains a static-only mode (`--static-only`;
   `trusted_greenfield_gates(root, static_only=True)`): every static gate runs
   as always and the subject's tests are not run, so no produced code
   executes. Its test-execution gate fails with a fixed detail and its record
   is `not_run` in the static-only mode, so a static-only result is never an
   acceptance; the parent accepts that shape only when it asked for it, and
   refuses it when it did not. Measured: a planted test module that raises on
   import leaves the static-only verification passing with no runner started,
   and in the full mode the same subject's collection fails.
5. **The produced-application manifest, version 2** (`produced_app_manifest`).
   It binds `runtime_contract` -- the digest of the runtime operation contract
   (A-053) Forge renders from the accepted BRD, the same basis as the
   generated contract -- for every build, and `gate_provenance`, null for a
   build in Forge's own workspace and, for a gated build, the cycle, the
   pinned run-act digest, the stage manifest's, release manifest's and import
   record's digests, the completeness list's, the credential pattern record
   and the cited check result, with `verification: static_only`,
   `test_execution: not_run` and which fields Forge verified and which it took
   from the act unverified. A version-1 manifest is refused. The capsule store
   seals it as before (A-051). `gate_handoff.issue_gate_manifest` issues it
   only for a complete import that verified statically, whose BRD is the BRD
   staged and the BRD the scope confirmation bound, whose contracts rendered
   from that BRD are the staged ones, whose run-act digest is the pinned one
   and whose files pass the static check. The handoff gate never offers a
   gated build.

**Binding is not enforcement.** The runtime-contract digest records WHICH
runtime contract was declared for the build. It does not establish that the
produced application is confined to that contract when it runs; enforcement
in an execution environment is later work, established only by measurement
there.

**What it does NOT establish.**

1. **That a release came from the gate.** The cycle identifier and the gate
   package check's result digest are cited by the act and recorded as cited;
   the release manifest's digest is compared with the act's citation, whose
   source, the gate's journal, Forge does not read.
2. **Access rules.** Forge sets no access-control list. That the input zone is
   writable only by the administrator, that the release is no longer writable
   by the provider's principal, and that the verification root is the
   administrator's alone are the provisioning acts' to establish and their
   measurements' to show; Forge judges only what it finds.
3. **That a removed stage was removed cleanly.** Forge refuses a new stage
   while anything is in the role's zone; whether an empty zone was emptied by
   a clean removal is recorded by the act, which Forge does not read.
4. **Every stream form.** Streams are enumerated with `FindFirstStreamW` on
   Windows; whether that enumerates every form a later tool could use is not
   established. Off Windows there are none to enumerate.
5. **That the release is complete as the provider meant it.** Completeness is
   against the provider's own list; a file the gate dropped and the provider
   never listed is not seen.
6. **That a pattern hit is a credential**, or that no credential escaped: an
   evasive spelling defeats any pattern, and a known false positive refuses.
7. **Any runnable application, test result or execution.** Verification is
   static only; observer-measured execution is later work.
8. **Wiring.** No route, page or build path calls these functions yet; they
   are exercised by tests.

**Serves.** A-051, whose sealed manifest now names where a gated build came
from and which runtime contract it declared; A-052, whose gate path brings no
output back by itself; A-053, whose runtime contract the manifest now binds;
A-019, since the imported workspace is the verifier's subject and never its
verifier.

## A-056 A build refusal and a recorded build failure carry a plain-language summary and the failing check's name above the verbatim reason

**Claim limit, stated first.** This change is presentation only. It adds no
capability, runs no gate and no provider, changes no eligibility decision, no
evidence requirement, no security setting and no governed behaviour. The
verbatim refusal and failure text Forge already produced is unchanged and is
still shown; the plain line is rendered beside it from the same data, and the
page shows the plain line first. The eligibility decision itself is still
`provider_contract.governed_build_eligibility` and nothing else, and the
journey's `blockers` list still carries the verdict's reason word for word.

**What changed.**

1. **A plain summary for an eligibility refusal**
   (`plain_reasons.eligibility_summary`, wired into the build route's refusal).
   When the governed build is refused because the confirmed provider is not
   eligible, the refusal now also carries a plain sentence naming, for a basic
   user, the provider, the platform and the provider-eligibility check. The
   route's `refused` field still carries the verdict's reason exactly, and the
   page renders the plain `explanation` above it, through the same renderer
   A-048 added for a refused requirement entry.
2. **A plain summary for a recorded build failure**
   (`plain_reasons.build_failure_headline`, wired into
   `experience_journey.journey_view`). A failed build's journey view now
   carries `failure_summary` and `failure_check` beside the verbatim `failure`,
   naming in plain terms which check stopped the build: the build's acceptance,
   its recorded gate results, the build run, or the build's evidence. The page's
   lifecycle panel renders the summary and the check's name above the verbatim
   failure, which it still shows unchanged. A summary claims no more than the
   evidence kind carries: `flow_run` reports the flow's aggregate acceptance,
   which folds the tests, gates, reviews and evidence-ledger checks into one
   value, so its summary says the build was not accepted and that this does
   not say which check failed; it never calls such a run a test failure, since
   a run whose tests passed and whose ledger check failed is refused with the
   same text. Classification reads the failure's fixed prefix first and takes
   an evidence kind only from the two structured refusals the lifecycle
   contract writes (a kind not presented, or presented evidence that reports
   failure), so a kind's name inside an exception or a malformed gate record
   cannot produce a summary that contradicts the failure's own prefix, and
   absent evidence is reported as absent, not as failed. The classifier
   keys only on the tokens Forge's own failure text already carries, and a test
   drives real failures through the journey to pin it, so a change on either
   side is a red test rather than a plain line that quietly stops matching.
   Every journey shape carries the two fields, both `None` when there is no
   failure, so the page renders them without testing for their absence.

These are derived views, not authority: the contract and the verdict stay the
only sources, and the plain words come from the same data as the technical
words, so the two cannot disagree about what happened.

## A-057 A produced application's entry point, runtime contract and access link are designed, not built; the design keeps classification in the closed operation registry

**Claim limit, stated first.** This entry records a design and implements
nothing. It adds no capability, changes no gate, no verifier profile, no
eligibility decision, no provider, no evidence requirement, no runtime
behaviour and no page. The design is recorded at
`docs/design/PRODUCED_APP_CONTRACT.md`. It stays a design until a real
provider-produced build exists, and none can exist today: no provider is
eligible on any platform (A-051).

**What it records.** What exists and what is absent, measured from code: the
entry point `app/__main__.py` is named and checked present and parsing, never
run (A-051); the handoff gate `open_application_readiness` exists and no route
calls it; the runtime operation contract is rendered from declared operations
(A-053), and the shipped build declares none, so its table is empty; the
contract is written under `.nornyx/`, which neither the verifier nor the
manifest's reader inspects, so no shipped build's application carries it; the
run-act gate's stage carries the same empty contract with a prose instruction
to respect it (A-055); and only Forge's test specimen has an enforcement
point, one that takes its decision table from its caller. A requirement such
as "the application must refuse to delete records without approval" therefore
has no table entry and no enforcement point today.

**What it proposes, each for a later cycle.**

1. **The entry point stays a Forge constant.** Version 3 of the manifest
   records `application.start` as a constant Forge writes
   (`python -m app`, run from the project root, interface `console`); the
   provider never declares a command line. `app/__main__.py` defines
   `build_boundary()` with no parameters at all.
2. **A person declares operations; Forge never infers them.** A new
   authoritative capsule field, `operations`, pairs a confirmed requirement
   row, named by identifier and by the digest of its text, with an exact
   registered spelling chosen from a closed select, refused at entry in plain
   language when unregistered, unconfirmed or repeated, and refused at
   derivation when its row is gone or its text changed. Classification stays
   `OPERATION_REGISTRY`'s: operation and capability decide the consequence; no
   caller-declared risk label is reintroduced. A row's words declare nothing.
3. **A consequential act the registry does not name fails closed.** It may be
   declared as `execute_high_risk_action`, which is refused; specific
   operations are added only by a reviewed change to the registry.
4. **Forge writes the enforcement point.** The runtime contract, a boundary
   module and a conformance test are Forge templates written into the
   workspace before any worker runs and checked byte for byte. The boundary
   takes only the acts, loads the contract from its own sibling path, derives
   every disposition from capability and consequence without reading the
   contract's `disposition` field, holds no act for an operation it does not
   permit, and refuses with `OPERATION_UNREGISTERED` or
   `NO_APPROVAL_MECHANISM` before any act runs. This narrows A-051 item 6 for
   those three files only.
5. **Wiring is checked statically, and executed only where tests already
   run.** Nine static rules (W1-W9) resolve every import and the names it
   binds, and run in the three places the existing static check runs; among
   them, exactly one construction of the boundary, attribute stores on the
   boundary module and class refused, side-effect modules whose top level,
   class bodies, defaults and annotations hold only definitions and literals
   and carry no decorator, and no produced module named like a
   standard-library module. The conformance test names operations only, so
   the provider's own tests must still reference every requirement, and it
   runs in the existing trusted executor under the existing network guard. A
   wiring finding withholds the manifest; it does not fail the build, and the
   verifier's profile is unchanged.
6. **The access link is computed on request and offered only at READY.**
   Readiness is computed only by a separate route, never on a state poll and
   never while a build runs; the journey carries it as a separate field, never
   as an action, with a line from GOVERN onward and the route to ask at READY;
   opening shows the path, the start command and the table. Forge starts
   nothing.
7. **The link claims no more than was measured.** Not deployment, not
   production approval, not an independent inspection, not that the
   application runs, and not that it is confined to its contract when it runs.
8. **The run-act path follows later.** Carrying the three files through the
   gate's stage is a later stage; until then a gated build lacks them and gets
   no manifest.
9. **Nothing existing is weakened.** No new lifecycle evidence kind; READY's
   requirements, the verifier's gates and profile, the network guard, the
   eligibility decision and the rule that a gated build is never offered are
   unchanged.

**What it does NOT establish.**

1. **Any of it.** No code, test, route or template exists for any proposal
   above.
2. **That static wiring rules show an application obeys its contract.** They
   are rules over the spellings and forms they name. Standard-library file and
   operating-system effects in any module, in-process state changes, an
   application file rewritten at run time before it is loaded, the
   import-time effects of the standard-library modules they allow, and an act
   registered under a permitted spelling are outside them; a name binds
   nothing to behaviour, as A-047 records. A-047's statement that its boundary
   is not a validated runtime boundary for a generated application still
   stands, and the template boundary is not one either.
3. **A runnable or confined application.** Whether a produced application
   starts, and what it reaches when it runs, is shown only by execution in a
   context with its own observer, which is out of scope.
4. **The open questions.** The design lists ten, each with a recommended
   answer. The proposals above follow the recommended answers, and none is
   decided by this entry.

**Serves.** A-035 item 6, whose fixture no route opens; A-047, whose registry
the design keeps as the only source of a consequence; A-051, whose manifest
and handoff gate it extends; A-053, whose empty runtime contract it gives a
way to be declared and an enforcement point to be checked against; and A-055,
whose rule that binding is not enforcement it keeps.

## A-058 A project's journey is exported as a verifiable, allowlisted receipt; a recorded build the shipped surface could not have admitted is classified simulated, and no receipt states a runnable application

**Claim limit, stated first.** The receipt reads what Forge already records
and decides nothing new. It runs no provider, constructs no flow, and changes
no eligibility, confinement, authentication or gate decision. It is not
evidence that any application was produced, runs, or is correct.

**What it is.** `nornyx-forge journey-receipt --project-dir <dir> --out
<file>` writes `nornyx.forge.journey_receipt.v1` for one project, and
`nornyx-forge verify-journey-receipt <file>` checks it
(`src/nornyx_forge/journey_receipt.py`). The body carries the project
identifier and store revision, the capsule's digest-chain tip as the
requirements digest, `BRD.md`'s digest and whether it is the derivation of
the confirmed capsule, the lifecycle's stages and recorded events, the
evidence references each stage was admitted on, the Provider Contract's
verdict for the confirmed provider on the exporting host's platform, the
governed build's outcome with its exact refusal sentence, and a
classification. The onboarding page now reads `BRD.md` through the same
function (`measure_brd`), so the page and the receipt cannot disagree about
it; the receipt module owns that reading by design.

**How real and simulated are told apart.** The shipped build route refuses
an ineligible provider before the lifecycle moves. A lifecycle that reached
BUILD (read from every stage it stood in, not from one event) while this
Forge version's Provider Contract refuses the confirmed provider on that
platform records a build the shipped surface could not have admitted, and
the receipt classifies it `simulated`: it came from a flow at the injectable
seam. The word is about where a build came from and is unrelated to the
lifecycle's optional SIMULATE stage. A recorded build under an eligible
provider is `unattested`, because Forge records no build-admission
attestation. A flow's own description of itself decides nothing.
`runnable_application` is `false` in every receipt, and the verifier refuses
a receipt that says otherwise. A lifecycle whose recorded walk breaks the
Experience Contract -- a transition its table does not allow, an actor kind
it does not allow into a stage, an advance or failure of a workflow not
active, a retry of one not failed or by an actor that may not resume it, a
start by anything but a human, a stage entered without its required
evidence (judged as `experience.advance()` judges it, by the last row of each
kind, with a distinct passed row for each admission into a stage entered more
than once) -- is refused by the exporter and by the verifier, never
described. A lifecycle the store cannot read -- truncated, a repeated key, a
broken schema or chain, or a link where the file should be -- is refused by
the exporter and by the live comparison, never exported as absent: only a
store with no lifecycle entry at all (`ExperienceStateAbsent`, a type, not a
message, decided without following links) reads as `tracking: absent`. A
receipt checked only against an out-of-band digest does not see the project,
so that check cannot see this.
The check is over the walk the store holds; a walk written into the store by
the store owner's own account is bounded by A-029, not by this receipt.

**Verified means anchored.** The body's SHA-256 over canonical JSON proves
the body was not changed after the digest was computed, and nothing about
who computed it. The verifier reports `consistent` when the shape, the digest
and Forge's own rules hold, and `verified` only when the receipt is also
anchored by something its holder does not control:
- the body re-derived from the project's store for a platform word the
  VERIFIER supplies (the command line uses its own host's), never the one the
  receipt names, from a store that is sealed -- a store whose seal is gone
  anchors nothing, and one that no longer matches its seal refuses to load
  (A-029, whose limits bound this route). The capsule, the lifecycle and the
  revision are then taken from the one seal snapshot that check validated,
  never read a second time, so one of them replaced, or a HEAD moved, after
  the check cannot reach a receipt this route anchors; or
- a digest the holder obtained out of band.
The command exits 0 only when verified. It reads a receipt only from its one
canonical writing: a repeated key or any other spelling of the same JSON is
refused, so no two readers can read one file two ways.

**The allowlist.** Actors are exported as their kind only. Failure details,
and evidence references Forge did not write or whose flow backend is not one
of Forge's own words, are exported as SHA-256 digests. Requirement and BRD
text, the project's name, filesystem paths and the control-plane bearer are
never exported. The project IDENTIFIER is exported as the person typed it; it
should not carry anything they would not put in a receipt.

**Bounds stated here.**
- Exporting needs the `demo` extra, as every onboarded project already did,
  because the host's platform word has one owner, the onboarding surface; the
  command refuses in its own JSON without it. Verifying a receipt on its own
  needs no extra.
- `generated_at` is the exporter's own statement, in one UTC form: the digest
  covers it and no anchor does, and every verdict lists it under
  `not_anchored`.
- BRD.md lies outside the seal (A-032 item 6), so `brd.present`, `brd.derived`
  and `brd.digest` are the file as measured, compared live and anchored by
  nothing: whoever can write the project can delete or rewrite the file, and
  every verdict lists the three under `not_anchored`. The live comparison
  refuses a `derived` of true unless the file is the sealed capsule's own
  render; a receipt checked only against an out-of-band digest gets no such
  check.
- A receipt from another Forge version is reported as not judged, and refused:
  the verifier applies only its own version's rules.
- The live comparison compares the whole body, store revision included, so a
  project changed legitimately since export no longer matches its old receipt.
- The store's git calls read the store repository's own configuration, which
  its seal does not cover. That predates the receipt and bounds both the page
  and the receipt; no provider-produced code is run by the receipt itself.

**What it does NOT establish.**
- That a provider executed, or that any build was real: today no provider is
  eligible on any platform, so every recorded build is `simulated`.
- That a produced application runs, meets its requirements, or is safe.
- Authorship of a receipt from its digest alone, or anything beyond the
  seal's bound when the store is re-derived.
- A history of eligibility: the verdict is this Forge version's, for the
  exporting host's platform, at export.

**Serves.** A machine-readable, checkable record of what Forge did and refused
to do, consumable outside the onboarding page without its bearer, and stable
in shape for the day a provider becomes eligible.

## A-059 The governance view shows the project's own contract, generated from its sealed capsule, apart from Forge's packaged contracts; and only a lifecycle never recorded is treated as absent

**Claim limit, stated first.** Two correctness repairs to the onboarding
surface, one of which reaches the capsule store's lifecycle read and so also
the journey receipt (A-058): an unsealed store whose newest commit records a
lifecycle the disk lacks now refuses export, where it exported
`tracking: absent`. Neither repair adds a capability, runs a provider, changes an eligibility
decision, an evidence requirement, a seal, a history rule or a security
setting. A project contract shown here is generated by Forge from the
person's confirmed words: it is not a human approval, not production
authority and not enforced at runtime, and the surface says so beside it.

**What changed.**

1. **The project's own contract** (`brd_authoring.contract_from_capsule`,
   served by `/api/governance` as `project`). The route served Forge's
   packaged contracts alone, while the page called them "the contracts that
   actually govern this project". It now serves two sections. `contracts` is
   unchanged: every contract packaged with Forge, the same for every project.
   `project` is the contract a build of this project generates: the BRD is
   derived from the capsule's confirmed region, read with the flow's own parser
   (`requirements.parse_brd_text`, which `parse_brd` now calls, so there is one
   parser) and rendered with the flow's own generator. On a sealed store it is
   computed from the one snapshot the seal check validated, as the journey
   receipt reads it (A-058); on a store with no seal, from the store's own
   load; while a build runs, from the authority the build sealed. It is never
   computed from `BRD.md`, a derived file anyone can edit, so an edit to that
   file changes nothing shown. The view is the guarded renderer's output, as for the
   packaged contracts, and it carries the capsule chain digest it was derived
   from, the generated contract's digest and its goal identifiers. A project
   that does not exist is `absent`; a capsule that cannot yet yield a BRD is
   `unavailable`, with the derivation's refusal; a contract the renderer cannot
   carry, or confirmed text that cannot be encoded as UTF-8, is `refused`, with
   the reason, and no view. A store whose authority cannot be trusted refuses
   the whole route in its own words, and so does a sealed store whose directory
   was removed, which is the seal's finding and not an absent project. That is
   stricter than `/api/state`, which still reports an unreadable capsule as an
   uninitialized project; the two agree on invalid and tampered stores. The
   page shows the two sections under separate headings, the project's first,
   with the standing statement above its view, and re-reads them on every
   refresh, so a confirmation changes the contract shown.
2. **Absence of a lifecycle is a type** (`onboarding_app`). Four places read
   any store refusal on loading the lifecycle as "no lifecycle": the start
   route, the journey routes' shared reader, the state route (which matched
   "experience state" in the message, a phrase the unreadable refusal also
   contains) and the sharing preview. On a store with no seal, which is every
   store from before sealing existed, a recorded lifecycle that had become
   unreadable was therefore reported as never recorded, and the start route
   replaced it with a new one at DISCOVER, committed and sealed over it. Each
   place now treats only `ExperienceStateAbsent` as absence, the store's typed
   "nothing was recorded"; every other refusal propagates in the store's words
   and nothing is written. The store raises that type only when its newest
   commit records no lifecycle: a lifecycle the newest commit records but the
   disk lacks is refused as missing, where it used to be read as never
   recorded and replaced (`CapsuleStore.load_experience`).

**Bounds stated here.**
- The business view renders a contract's purpose, intents, agents, policies
  and approvals, and names its other constructs. A generated contract's
  per-requirement goals are among those named, not rendered: the view shows
  the confirmed intent as the purpose and the goal identifiers beside it.
  Extending the renderer to goals would change every packaged contract's view
  and is not part of this change.
- The capsule's own loading still reads any store refusal on the capsule as
  an uninitialized project on `/api/state`; that is the capsule's concern, not
  the lifecycle's, and is unchanged here.
- Sealing still bounds what an at-rest edit can do on a sealed store; the
  repair matters where no seal exists and as a second line where one does.
- On a store with no seal, "never recorded" is what the store's newest commit
  says. A lifecycle removed by a later commit in the store's own repository
  reads as never recorded there; only a seal, kept outside the project,
  bounds that.
- On a store with no seal the project contract is read file by file, as
  `/api/state` reads it, and is anchored by nothing.

**Serves.** A basic user sees the contract their own confirmed requirements
generate, labelled for what it is, and a lifecycle that was recorded and is now
unreadable, invalid, tampered or missing from disk is refused rather than
silently replaced.

## A-060 A BRD and its contract are derived only from requirements bound to a confirmed source specification, and the parts of that specification no requirement carries across are shown

**Claim limit, stated first.** This records where a capsule's confirmed
requirements came from and makes what was left out visible. It does not
check that a person's account of a change is accurate or complete, does not
judge whether an uncovered part of the specification mattered, runs no
provider, changes no eligibility decision, gate, seal or security setting,
and establishes nothing about a produced application. A bound BRD's contract
names the specification's digest; that is a statement Forge checked against
the capsule, not a human approval and not production authority.

**What changed.**

1. **Two capsule fields** (`capsule.AUTHORITATIVE_FIELDS`). The
   `source_specification` is the original text, as the person supplied it
   (an object with exactly `text`, up to 200,000 characters, writable as
   UTF-8); its identity is the SHA-256 of its UTF-8 bytes, computed wherever
   it is needed and never stored beside it. The `requirement_sources` are
   one record per requirement, `{requirement, kind, excerpt, change}`, where
   `kind` is `verbatim` (the requirement is exactly the excerpt, and records
   no change), `changed` (the excerpt is the part it came from, and `change`
   says what changed and what was left out) or `added` (no excerpt, and
   `change` says why it is there). Both move into authority only by a human
   confirmation, like every other field; the schema checks their shape.
2. **The binding check** (`source_provenance.binding_problems`, a new pure
   module). Over the confirmed region only: a source is confirmed; every
   confirmed requirement has exactly one record and no record names anything
   else; each recorded excerpt occurs exactly in the source; and a verbatim
   requirement is exactly its excerpt. An intent-only capsule needs its
   source and no records.
3. **No source, no BRD and no contract** (`brd_authoring.brd_from_capsule`,
   so also `contract_from_capsule`, `POST /api/brd`, the governance view's
   project contract and every build that reads the derived BRD). A capsule
   whose binding check reports anything is refused with the check's words,
   and nothing is written. A bound BRD carries one line above its first
   section, `Source specification SHA-256: <64 hex>`, which is not a
   requirement, so the BRD still reads back as exactly the confirmed
   statements. A proposal is still judged on its words alone (A-048): the
   binding is a relation between confirmed fields, asked when a BRD is
   derived.
4. **The contract names both digests** (`contract_generator`). The parser
   reads the declaration line (`requirements.brd_source_binding`: only above
   the first section heading, and only when exactly one well-formed line is
   there) into `RequirementsModel.specification_digest`. A BRD that declares
   one gets a delivery goal naming the BRD revision it is (`source_digest`)
   and the specification it declares it came from. A BRD that declares none,
   such as a hand-written developer BRD, keeps the goal it always had, word
   for word, so no contract claims a binding its BRD does not state; a
   hand-written declaration is that author's statement and no more.
5. **What was left out is shown** (`source_provenance.provenance_report`,
   served by `/api/state` as `source_provenance` and rendered on the page).
   The parts of the specification that no record and no verbatim intent
   covers, after whitespace-only gaps, with offsets and a short excerpt, and
   the total uncovered characters. The page offers the original text, a way
   to use what the person typed as their source, and one row per confirmed
   requirement for its excerpt and change note.
6. **The receipt carries it, as digests and offsets** (`journey_receipt`,
   body section `source`). Whether the requirements are bound, the
   specification's SHA-256 and length, each record's kind, location and
   occurrence count, a change note as its SHA-256, the uncovered offsets and
   their total, and the number of binding problems. The source text, the
   excerpts and the notes are text, and text never enters a receipt. The
   verifier checks the section's own consistency; the live comparison checks
   it against the sealed store, as for every other section.

**Bounds stated here.**
- Coverage is located at the FIRST occurrence of each excerpt; an excerpt
  that occurs more than once says so in `occurrences`, because its first
  occurrence may not be the one the person meant.
- An uncovered part may be a heading, context or a requirement nobody
  carried across. Forge cannot tell them apart and shows them all.
- A `changed` or `added` note is the person's statement. Forge records it,
  digests it into the receipt and checks only that it is there.
- Projects whose capsules were confirmed before this change derive no BRD
  until their source and records are confirmed. Nothing is migrated or
  inferred for them.

**Review of the first head.** Three defects, each now pinned by a test:
- Text with no UTF-8 form, such as an unpaired surrogate, was refused in the
  specification but accepted in an excerpt or a change note. The canonical
  capsule escapes non-ASCII, so such a note was stored, and receipt export
  then failed where the note is digested. Every source text field is now
  refused at the door by one check.
- Once every requirement was removed, the page disabled the only way to
  propose the empty record list, so records naming the removed requirements
  could never be cleared and the project stayed unbound. The record proposal
  is now offered whenever records are held, and the empty list it sends
  clears them.
- After the person edited the source rows, the page kept them for the rest
  of the session, so a requirement confirmed later never got a row. The rows
  are now rebuilt whenever the confirmed requirements change, and a draft is
  kept only for a requirement whose id and text are unchanged.

The repository's page tests inspect the page source; they do not run its
script. The two page repairs were also exercised by running the script
outside the repository, which is not a repository test.

**Serves.** A person can see, for every requirement Forge will build from,
the part of their original words it came from and how it changed, and can
see the parts of their original words that nothing carries forward, before a
BRD or a contract exists.

## A-061 Unmapped source text is reported one entry per Markdown block, with its line, its character positions and a preview

**Claim limit, stated first.** This changes how the source text that no
requirement record maps is cut up and shown. An entry is source text nothing
maps; it is not a missing requirement, and Forge does not claim that any
entry is one. A heading, a sentence of context and a requirement nobody
carried across are reported alike. A requirement recorded as `changed`
still counts its whole excerpt as mapped, so a change inside a mapped
passage is visible only through the person's change note, as before. This
runs no provider, changes no eligibility decision, gate, seal or security
setting, and establishes nothing about a produced application.

**Why.** A-060 reported the unmapped source as the gaps between mapped parts.
A specification's interface section is often one bulleted list with no blank
line inside it, so a gap could be thousands of characters long and hold
items that were carried into requirements next to the one that was not,
under a preview showing only the gap's first line. The record was accurate
and could not be acted on: a person had to re-read the whole gap to find
what nothing maps.

**What changed.**

1. **Blocks** (`source_provenance._blocks`). The source is read as Markdown
   blocks: a heading (one to six `#` and a space), a list item (`-`, `*`,
   `+`, or a number and `.` or `)`, then a space; it runs on through its
   continuation lines, and a nested item is a block of its own), a fenced
   block (three or more backticks or tildes, to its closing fence or the end
   of the text) and a paragraph (any other run of lines). Blank lines belong
   to no block. This is a small reading of Markdown's block structure, not a
   Markdown parser: a table, a quotation, indented code or an underlined
   heading reads as a paragraph.
2. **Entries** (`source_provenance._unmapped`). Each block, or each part of
   one that a mapped part leaves, with the whitespace at its ends trimmed, is
   one entry: `start`, `end`, `characters`, `line` (where the entry starts),
   `block` (one of `BLOCK_KINDS`) and `excerpt` (its first 200 characters).
   `uncovered_characters` is now the sum of the entries, so it no longer
   counts the blank lines between blocks.
3. **Names.** The page calls it "unmapped source text" and lists each entry
   by line, character positions and block kind. It says an entry may be a
   heading, context or a requirement nobody carried across, and that Forge
   cannot tell which. The report and the receipt keep the field names
   `uncovered` and `uncovered_characters`, and the receipt keeps its
   `{start, end}` entries, so a receipt exported under A-060 still verifies
   and the verifier's rules (ordered, disjoint, inside the text, summing to
   the total) are unchanged.
4. **The page script parses again.** A-060's "use what I typed above"
   control joined lines with a separator written as `"\n"` inside `_PAGE`,
   an ordinary Python string, so the browser received a raw line break
   inside a JavaScript string and the whole page script failed to parse: no
   control on the page worked. The separator now reaches the browser as the
   two characters `\n`. A test scans every page script for a quoted string
   holding a raw line break; it reports that defect on the A-060 page and
   nothing on the page before A-060 or on this one.

**Bounds stated here.**
- Coverage is still located at the FIRST occurrence of each excerpt.
- An entry's preview is its first 200 characters; a long list item whose
  unmapped sentence comes later shows that sentence only through its
  positions.
- Text a requirement drew from somewhere other than its one recorded
  excerpt is reported as unmapped, because a record names one excerpt.
- The page tests inspect the page source; they do not run its script. The
  new scan checks one class of parse failure, not that the script runs.

**Review of the first head.** A CRLF line kept its carriage return when the
source was split into lines, so a closing fence was never recognised and the
fenced block took in everything after it. A line now ends at LF or CRLF and
is read without its carriage return, while every offset still indexes the
text as given; LF and CRLF tests pin it, with content after the fence. A
confirmed specification cannot hold a carriage return today, because the
capsule refuses control characters, so this guards the block reader rather
than a path a person can reach.

**Serves.** A person reviewing their specification sees each heading, list
item, paragraph or example that no requirement maps, on its own line with
its position, instead of one block covering several sections.

## A-062 A review-worker gate passes only on an explicit, valid PASS verdict, and that verdict is internal AI review, not independent review or human approval

**The defect.** `acceptance()` ran three review workers -- test, architecture
and security inspectors -- and turned each into one gate whose outcome was
`review.success`: whether the worker PROCESS finished. A reviewer that
concluded `NOT_VERIFIED`, or reported a defect, still produced a passing
gate. Reviewers had no verdict contract, so each one worded its conclusion
differently and nothing read it. The test inspector was told to
"independently verify" tests while its tools were Read, Glob and Grep, so it
could never run them.

**The rule now.**
- **One verdict object.** Each reviewer's goal states the exact object it
  must end with, after the marker line described below,
  `nornyx.forge.review_verdict.v1`, with exactly the keys
  `schema`, `role`, `verdict`, `blocking_findings` and
  `evidence_relied_on`. `verdict` is `PASS`, `FAIL` or `NOT_VERIFIED`, and a
  `PASS` with any blocking finding is invalid.
- **A parser that fails closed.** `nornyx_forge.review_verdict.parse_review`
  reads the worker's recorded output as the adapter stored it: the Claude
  CLI's JSON envelope, whose `result` holds the reply, or the Codex event
  stream, whose last completed agent message holds it. Anything other than
  one well-formed object for the expected role, from a worker that
  succeeded, is `INVALID`.
- **The verdict follows one marker line.** The reply ends with a line that
  reads exactly `NORNYX-REVIEW-VERDICT`, then the verdict object, alone or
  alone inside one fenced code block, and nothing after it. The marker
  occurs exactly once. The text after it must decode, strictly and entirely,
  as one object. The schema identifier, however it is spelled, including
  with a JSON escape, must not appear before the marker.
- **Why a marker, not a search.** The first heads of this change found the
  verdict by scanning the reply for its last JSON object and judging the
  text around it. Three review rounds each found a reply shape that scan
  misread: a `PASS` nested in an example or followed by another conclusion,
  a second verdict whose schema was spelled with an escape, a `PASS` inside
  an object, array or string never closed, and a delimiter inside a closed
  string cancelling an open one. Each was a gap in inferring JSON structure
  from text that need not be JSON. A JSON string cannot hold a raw line
  break and a bare word is not a JSON token, so no JSON value written before
  the marker line can extend past it. The text before the marker is
  therefore never parsed or counted, and every one of those shapes is a
  test.
- **Only a completed run is read.** A Claude envelope whose `type` is not
  `result`, whose `subtype` is not `success`, or whose `is_error` is true
  yields no reply, and neither does a Codex stream carrying an `error` or
  `turn.failed` event. Each is `INVALID`.
- **Two gates per reviewer.** `review-worker:<role>:completed` is the process
  result. `review-worker:<role>:verdict` passes only on a valid `PASS`.
  Either failing rejects the build. No repair is requested for a reviewer's
  verdict.
- **The test inspector's input.** Its goal carries a short summary of the
  trusted verifier's recorded test execution in this run -- the gate outcome
  and the collected, executed, failed and skipped counts, integers only --
  as read-only input. It judges coverage against that summary and is told
  not to run tests or claim to have run them; its tools stay read-only.
- **The summary.** Each review record in `build-summary.json` carries its
  parsed verdict. `assurance` keeps every existing key with its meaning and
  adds `internal_ai_review_verdicts`, the count of each parsed verdict.

**Bounds stated here.**
- A verdict gate passing means the build's own review workers each ended
  with a valid `PASS`. They are workers the same build launched, so this is
  internal AI review. It is not independent review: `independent_ai_review`
  stays `not_established`. It is not human review or approval:
  `human_review` stays `not_performed` and `production_approval` stays
  `not_granted`. None of these fields is inferred from another.
- The parser checks the verdict's form, not whether the reviewer's reasoning
  is right.
- The text before the marker is the reviewer's report and is not judged. A
  report that itself contains a FAIL-shaped object, followed by the marker
  and a valid `PASS`, reads as that `PASS`: the marked object is the
  reviewer's verdict by contract. Only a schema mention before the marker is
  refused.
- No recorded Codex event stream is pinned in this repository. A stream that
  does not carry a completed agent message yields no reply text and is
  `INVALID`.
- In-session mode keeps its own review records, which already require
  `status: pass`; it is unchanged.

**Serves.** A reviewer that says it could not verify, or that found a
blocking defect, now rejects the build instead of passing it.

## A-063 A greenfield build's generated contract uses the greenfield template, and a trusted gate refuses a contract that does not describe the workspace's layout

**The defect.** `render_brd_contract(model)` rendered one template for every
repository mode. Every goal scoped `BRD.md`, `src/`, `tests/` and `docs/`;
validation ran `python scripts/validate_repository.py` and
`python -m pytest -q`; the repository context included `src/**/*`,
`docs/**/*.md`, `README.md` and `.nornyx/contracts/*.nyx`, with
`.nornyx/contracts/*.nyx` as an authority. That is Forge's own layout, and it
is true in `repo_mode="certified"`. A greenfield project is laid out
differently: the produced-application convention puts its code in `app/`
(`produced_app_manifest.ENTRY_POINT`), it has no
`scripts/validate_repository.py`, and its contract is written to
`.nornyx/generated/brd_contract.nyx`, so `.nornyx/contracts/*.nyx` matches
nothing. `nornyx check` (A-049) validates a contract's structure, not whether
it describes the workspace, so a greenfield build was governed by a contract
that scoped none of its code, named a script that did not exist and gave an
authority that matched no file, and nothing refused it.

**The rule now.**
- **Two templates, always named.** `render_brd_contract(model, *, template)`
  and `generate_brd_contract(root, model, *, template)` take `template`, one
  of `CONTRACT_TEMPLATES = ("certified", "greenfield")`, with no default; an
  unknown name is refused. The written bytes and the digest still come from
  the same renderer call with the same template.
- **`certified`** is the previous template, byte for byte. Its SHA-256 for two
  BRDs, one with a declared specification digest and one without, was
  computed with the renderer before the change and is pinned by a test.
- **`greenfield`** declares the produced-application layout, taken from
  `produced_app_manifest`'s constants: scope `BRD.md`, `app/`, `tests/`;
  validation `python -m pytest -q` only; include `BRD.md`, `app/**/*`,
  `tests/**/*` and the generated contract path; authority `BRD.md`, the
  generated contract path and `tests/**/*`. It declares nothing a generated
  project need not contain (`src/`, `docs/`, `README.md`).
- **Which caller renders which.** `DevelopmentFlow` renders `greenfield` in
  `repo_mode="greenfield"` and `certified` in every other mode (certified,
  target, scout), as before. The gated build's stage contract
  (`gate_handoff`), the produced-application manifest's contract digest
  (`produced_app_handoff`) and the onboarding authoring view
  (`brd_authoring`) render `greenfield`: each serves only a greenfield build.
- **Builder goals name the scope.** In greenfield mode the solution-architect
  and application-builder goals say the code goes in `app/` and the tests in
  `tests/`. In every other mode they are unchanged.
- **The `greenfield:contract-truth` gate.** Forge's trusted parent runs it in
  greenfield acceptance, after `greenfield:nornyx-contract-check`, which is
  unchanged in its command and its place, and again on the final subject
  after the reviewers. It reads the text the digest-bound renderer call
  returned, never bytes read back from the workspace, and the workspace as
  the trusted verifier's collection rule lists it, plus the generated
  contract file Forge wrote when it is a regular file. It fails, with a
  reason, when the contract cannot be parsed or lacks goals, a scope,
  validation commands, the `GeneratedRepoContext` context or its include or
  authority patterns; when the declared source scope holds no application
  source; when application source lies outside that scope and outside
  `tests/`; when a validation command names a script the workspace does not
  contain; and when an include or authority pattern matches no file. No mode,
  environment variable or flag skips it. A failure is an ordinary failing
  gate: it rejects the build, and the existing repair loop treats it as it
  treats any failing gate.
- **Application source, defined once.** It is
  `produced_app_manifest.application_source_files`: the Python files among
  the subject. The subject's exclusions are the trusted verifier's own --
  `.git/`, `.hg/`, `.svn/`, `.nornyx/`, `.venv/`, `venv/`, `__pycache__/`,
  `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`, `.tox/`, `build/`,
  `dist/` and `node_modules/`, at any depth -- and a named capsule store's
  directory is removed as Forge's authority, not product. The gate names no
  store, so a Python file anywhere outside `app/` and `tests/` counts against
  the contract.

**Bounds stated here.**
- The gate proves the contract describes the workspace's LAYOUT: where the
  source is, that the named scripts exist and that every pattern matches a
  file. It does not prove the code is correct, safe or confined, and it does
  not prove the contract's goals are met.
- Only arguments of a validation command that contain a path separator or end
  in a script suffix (`.py`, `.sh`, `.ps1`, `.bat`, `.cmd`) are read as
  scripts; a module run with `-m` and the program itself are not.
- Only Python files are application source, as in `static_findings`. Files of
  other kinds are not checked against the scope.
- Certified, target and scout builds are unchanged and are not checked by this
  gate.
- Passing it establishes no independent review and no human approval.

**Serves.** A greenfield build whose generated contract does not describe its
code is refused instead of accepted.

## A-064 A rejected build's plain summary names its first failing check and the requirements it found untested

**The defect.** A build whose acceptance failed was summarised as "The build
was not accepted, so the workflow stopped. Acceptance covers the build's
tests, gates, reviews and evidence record together, so this does not say
which of them failed." That was true of what the record held: the lifecycle
persists one failure string, the contract's refusal of the advance into TEST,
and `flow_run.passed` is the aggregate `accepted`. But `build_outcome` had the
run's gates in hand and dropped them, so a person whose build failed on one
untested requirement was told nothing they could act on, while the failing
gate and the requirement sat in the build result -- which lives in the
serving process and is gone after a restart.

**The rule now.**
- **The record carries it.** When the advance into TEST is refused and the
  run's `accepted` is `False`, `build_outcome` appends an acceptance note to
  the reason, after the contract's own words, which are unchanged:
  `[acceptance: first-failing=<token>; others-not-passed=<n>; untraced=<ids>]`.
- **Closed vocabulary only.** `<token>` is the first failing gate's name when
  it is one of the fixed names in `plain_reasons.GATE_PLAIN_NAMES` (the
  review-worker gates by their shape, without the role), `unlisted` for any
  other name -- a repository-mode gate is named by its command line -- and
  `none` when every gate passed. `<ids>` is read only from the
  requirements-traceability gate's detail, and only from its diagnostics that
  are exactly "tests do not reference <id>": up to five well-formed BRD
  identifiers (`plain_reasons.REQUIREMENT_ID`, the verifier's own pattern,
  restated and pinned equal by a test), then a count. The same gate names a
  malformed BRD heading by its identifier; that is a fault in the BRD, not
  missing coverage, so it names the check and lists nothing. No gate name or
  detail text is copied.
- **The bound holds.** The reason stays within the 500 characters
  `experience.fail` allows: the identifiers give way to a count, then the
  note is left out.
- **Read strictly.** `build_failure_headline` reads the note only when it is
  the last thing in a `flow_run` refusal and is consistent (a known token; no
  count or identifiers beside `none`; identifiers only on traceability).
  Anything else, and every failure recorded before this change, gets the
  aggregate wording, exactly as before.
- **The same words everywhere.** The journey view, the served page and the
  journey receipt all render the headline; none of them changed. The receipt
  gains the fixed sentence and the identifiers, never gate text.

**Bounds stated here.**
- The note names the FIRST failing gate in the order the run recorded them.
  A later gate that failed only because of it (the isolated test run is not
  run after a failed static gate) is counted, not named.
- Identifiers are named only for the traceability gate; another gate's
  detail is not read.
- `none` says every recorded gate passed and acceptance was withheld anyway;
  it does not say why.
- Nothing here changes a gate, the verifier, the gate profile, the
  Experience Contract or any acceptance decision.

**Serves.** A person whose build failed is told, in plain words, which check
stopped it and which requirement the tests do not cover.

## A-065 A Codex run under an executor contract names the run's own workspace and home and the contract's sandbox; that Codex needs nothing more is measured, not assumed

**The defect.** The Codex worker built its argument vector with `--cd`
naming Forge's own workspace, inherited `CODEX_HOME` (or its absence) from
Forge's environment, and left the Windows sandbox to whatever Codex's
configuration file held. Started under an executor contract, that vector
would name a directory the run does not own, a home outside the run's state
and a sandbox the contract does not choose.

**The rule now.** `executor_codex.plan_codex` turns an admitted contract and
one run's inputs into a launch plan, or refuses with every reason:
- the contract's backend is Codex's elevated sandbox, and the run says so on
  Codex's command line (`-c windows.sandbox="elevated"`); the sandbox mode is
  `read-only` or `workspace-write`, never the mode that turns it off;
- the provider is either Codex's own executable or Node with the package's
  bootstrap script first, a provisioned file the runner's rule requires it to
  read; the image is the contract's either way;
- `--cd` and the working directory name the contract's run workspace, and
  `CODEX_HOME` its run home: two run directories, neither inside the other;
- the contract names every variable in `CODEX_ENVIRONMENT_NAMES`; the run
  supplies each value but `CODEX_HOME`, which comes from the home object;
- the prompt is the last argument, not empty and not starting with a dash,
  and the whole command line fits the token start's 1023 UTF-16 code units.

`CODEX_ENVIRONMENT_NAMES` includes `SystemDrive`: Windows expands the
ProgramData known folder's stored location through it, and without it that
folder does not resolve, as the launch platform's Windows tests measure.

**Checked in the hosted Windows job.** The job places the public Codex 0.169.0
package from the npm registry, each archive refused unless its SHA-256 is the
pinned one and the executable and bootstrap script checked against their own
digests, with no credential. As a temporary account with the batch logon
right alone, in its own private station, Codex then reports its version in
both forms, from a plan `plan_codex` made, with exactly
`CODEX_ENVIRONMENT_NAMES` in its environment
(`tests/test_executor_codex_windows.py`). A failure there fails the job.

**Codex's desktop contract, measured in the same job.** Read from the pinned
version's source: the elevated sandbox points its confined command at a
desktop it names in the interactive window station, `Winsta0`, whatever its
caller's station. The job runs `codex sandbox` with the elevated sandbox, as
its own elevated user, on a command that loads user32 and ole32 (the stub
provider): once directly, with an ordinary Windows environment, and then from
plans `plan_codex` made, with exactly `CODEX_ENVIRONMENT_NAMES`, under each
desktop policy. Codex's automatic setup makes its sandbox accounts and their
network rules on that disposable runner in a setup run, which is recorded and
not judged. The test requires the command to run where the caller's station
is the interactive one, and not to run in a private station; a newer version
changes the pin and fails the test until its source is read again. Every run
has the run's own profile and TEMP: Codex's setup grants its sandbox users
read on each entry of the caller's `USERPROFILE`.

**A first run in a fresh home can fail, measured.** The first hosted run
of this test made its first run directly, with the job's own profile, and
Codex's runner failed to start in the workspace with `ERROR_DIRECTORY`
(267); the two launcher runs from the interactive station that followed it,
in the same home and workspace, ran on their desktop. From
the source, two causes fit and the run did not separate them: Codex starts
the helper that grants its sandbox users read on the working directory
without waiting for it, and that run's profile-wide grants were the ones
being made. The test now waits for the helper's mutex to clear after its
setup run. A flow that runs Codex has to set its home up, and let that
helper finish, before the run it relies on.

**Still assumed.** That the elevated sandbox set up on the runner behaves as
it would where it was provisioned instead of set up in the run: a sealed
setup copied into a fresh home is not exercised here.

**Bounds stated here.** The prompt travels on the command line, so its length
is bounded by the token start's limit; a longer prompt is refused, never
shortened. Nothing here starts a process, wires the plan into the Codex
worker, authorizes a run or claims any confinement property.

**Serves.** A governed Codex run whose directories, environment and sandbox
are the contract's, decided before anything starts.

## A-066 The Codex worker can start its provider from the contract's plan through the launch core, and reports every way that run ends without calling it success

**The defect.** `executor_codex.plan_codex` made a Codex run's plan under an
executor contract, but nothing used it: the Codex worker still built its own
vector, with `--cd` naming Forge's workspace, and started it directly or
handed it to the run-act gate.

**The rule now.** `CodexWorker(launch=ContractLaunch(...))` is a third path,
opt-in beside the direct and gate paths, which are unchanged:
- the worker composes the same prompt and chooses the same sandbox mode as
  the direct path, and asks `plan_codex` for the run's plan; it builds no
  vector of its own;
- the `workspace` it is called with must be the contract's run workspace,
  compared as a Windows path, or the run is refused before any process
  exists; a plan the contract refuses is reported with every reason, a
  prompt past the launch core's bound among them, and the prompt is never
  shortened;
- the plan is carried out by a `start` the caller supplies: the launch core
  (`executor_launcher.launch`) bound to the run's platform and the runner's
  logon. The worker is an adapter and may not import the launch core, which
  is application code, so it neither holds the runner's password nor
  chooses the platform;
- a refused token is a refusal (2); a failed launch step, an incomplete
  teardown, output withheld because it held a secret of the run, and output
  cut at the capture bound are `LAUNCH_INCOMPLETE_RETURNCODE` (4); a timeout
  is 124; an exit is its code. Output is decoded strictly and the session is
  read from the event stream, as on the direct path. A run succeeds only when
  Codex exited 0, its output was kept whole and decoded, and teardown
  completed;
- the result carries the launch core's record as `launch_record`, which
  withholds every secret of the plan.

**Assumed.** That a goal short enough for the launch core's command-line
bound (1023 UTF-16 code units, prompt and paths included) is enough for the
runs this path serves; a longer task needs its inputs staged in the run's
workspace, which is the gated flow's, not the worker's.

**Bounds stated here.** Nothing here makes or removes the run's directories,
stages Forge's inputs into the workspace, holds or releases what the run
wrote, authorizes a run, or claims that Codex's sandbox confines it. Those
are the preflight's, the gate's and the flow's.

**Serves.** One governed Codex run through Forge's own worker, started from
the contract's plan rather than from a vector the worker composes.

## A-067 One governed Codex run is a single flow whose record names the furthest state it reached, and the gate's cycle is closed on every path once it opened

**The gap.** The pieces of a governed Codex run existed apart: the preflight
report and its verification, the handoff's stage, import and static
verification, and the Codex worker's contract path through the launch core.
Nothing ran them in order, so nothing said what stops a run, when the gate's
cycle is closed, or what a run's outcome may be called.

**The rule now.** `gated_flow.run_gated` carries one run through seven steps,
in order, and records each:
- preflight: the report must be the one bound by its digest, about this
  contract, and a pass, and the run's workspace and home must be run
  directories of the contract, or the flow stops before anything is written;
- stage: anything but a written stage stops the flow before the cycle;
- open: the gate's cycle opens for that stage, bound to the stage manifest's
  digest and the preflight report's digest, or no run is started;
- run: the Codex worker's contract path, with the cycle's id as the run's id;
- close: once the cycle opened, always, an interrupt included, before
  anything is imported; a close that fails leaves the cycle open, and nothing
  is imported;
- import: only a run that succeeded, and only a release imported complete;
- verify: static gates only.

The record names the furthest state reached and never a better one:
`refused`, `open_failed`, `cycle_left_open`, `run_failed`, `import_refused`,
`static_failed` or `verified_static`.

**Assumed.** That the gate's cycle acts can be named by what the flow asks of
them -- open a cycle for a stage and return its id, close it and return the
release and its manifest digest, and raise when either does not happen --
before the gate's own script for them is written. The flow is built and
tested against that protocol with a recording fake; binding it to the gate is
separate work.

**Bounds stated here.** `verified_static` is NOT an acceptance: the produced
code's tests were not run, and issuing the produced-application manifest is
a separate step. The flow authorizes no run, provisions nothing, decides
nothing about how the gate opens or closes a cycle, holds no credential, and
claims no provider is confined. The handoff's functions and the launch core
reach it as callables its caller binds, because an application module may not
depend on another.

**Serves.** One governed Codex run as one call with honest states, rather
than steps a caller orders by hand.

## A-068 The gate launch carries the worker's arguments as one array and hands the gate Forge's own standard input, unread and only when it is a pipe; the pin moves to the gate that takes both

**The gap.** A-052's vector passed the worker's arguments to the gate as ONE
string, `list2cmdline` of them, through `powershell.exe -File`, and refused
to start unless Forge had a console, because that gate prompted for the run's
credential on the console. The gate this change pins takes neither. It hands
the provider an argument VECTOR, so `-ProviderArgs` is a string array. It
reads the run's credential from its own standard input, one line, and refuses
a console there, because a console echoes what is typed into a stream read.
A-052's path could not drive it.

**Measured first.** On Windows PowerShell 5.1, on a Windows 11 host, through
a stub with the gate's parameter names:

1. **`-File` cannot carry an array.** Values after `-ProviderArgs` bind to
   the next positional parameters (`-ProviderArgs a b c` gave `a`, with
   `-Role b` and `-CycleId c`), and a comma list arrives as one string.
2. **A command can.** `-Command` with the whole command as ONE argument,
   quoted by the Windows command-line convention (`list2cmdline`, what
   `CreateProcess` receives) and each value a single-quoted literal inside
   it, delivered every case exactly: values that begin with a dash
   (`-NoCredential` among them), values that end in whitespace or in a
   backslash, empty elements, an empty array, every PowerShell single quote
   (U+0027, U+2018, U+2019, U+201A, U+201B) alone, doubled, tripled and
   mixed, double quotes and smart double quotes, backslashes before a double
   quote, newlines, C0 controls, non-ASCII, and goals of 8000 emoji, of 4000
   single-and-double-quote pairs and of 4000 backslash-quote pairs. A-052's
   two transport refusals existed only because of the single string; neither
   shape is altered now.
3. **Standard input arrives byte for byte.** With `-File` and with
   `-Command -NonInteractive`, the script read exactly the bytes
   written to its input, a leading byte-order mark and CRLF included:
   PowerShell consumed none of them first.
4. **Exit codes pass through.** The script's 0, 10, 20 and 7 came back
   unchanged. A script PowerShell will not run, refused by its execution
   policy or absent, exits 1 under `$ErrorActionPreference = 'Stop'`.

**The rule now.** `provider_gate.build_gate_argv` starts

    <system directory>\WindowsPowerShell\v1.0\powershell.exe -NoProfile
      -NonInteractive -ExecutionPolicy <policy> -Command <the command>

whose command, `provider_gate.build_gate_command`, is

    $ErrorActionPreference = 'Stop'; & '<gate script>' -Action Run
      -AuthorizedSha256 '<pin>' -Role '<role>' -ProviderExe '<executable>'
      -ProviderArgs ([string[]]@('<argument>', ...)); exit $LASTEXITCODE

Every value is a single-quoted literal with its single quotes doubled
(`powershell_literal`), so nothing in a value is parsed. A script PowerShell
refuses to run exits 1, none of the gate's codes, and never reads as exit 0.

The gate process gets Forge's standard input: descriptor 0, handed on unread
(`_run_with_standard_input`, `stdin=0`). Forge holds no credential and reads
none. It refuses before any process unless that input is a pipe
(`_input_is_pipe`, `GetFileType` on the standard input handle): a console
would echo the credential, a file would hold it at rest, and the NUL device
carries none. Only a pipe is passed on; what it carries is the caller's.

`PINNED_RUN_ACT_SHA256` moves from `8830b243…7441e1` to
`2b788b7d7bf0d2a9b36175d128c077f4bcf526d99501888a31ce5dfc130034b3`, the gate
that takes both. The manifest issue in `gate_handoff` compares a run's cited
gate digest with this constant, so a manifest citing the earlier gate is
refused. No run through the earlier gate exists for it to refuse.

**What is refused, each before any process.** Everything A-052 refused,
except its two transport classes, which are now carried. A standard input
that is not a pipe replaces "no console". Two refusals are added: a lone
surrogate in any value, which is not text and cannot be encoded, and, as
before, a NUL in an argument, which no process's command line holds.

**The length bound.** Windows' 32767 UTF-16 code units of the line,
terminator included. A character of a value costs at most two units: one
outside the Basic Multilingual Plane is two, a single quote is doubled, and a
double quote, with any backslashes before it, is escaped by the command-line
convention -- the same cost it has on the direct path. The Provider Contract
bounds a goal at 8000 characters as Python counts them, so a goal at the
ceiling fits through either worker whatever it holds; the tests carry nine
such goals, the costliest among them, through both. The preflight refuses
what does not fit.

**Why not `-EncodedCommand`.** It carries the same command as base64 of its
UTF-16LE bytes: 8/3 characters of the line per unit of the command. A goal of
8000 emoji, which the contract accepts, makes a line of over 43,000 units and
would be refused. The first version of this change used it; a review found
that goal refused, and `-Command`, measured as above, carries it.

**Tests.** `tests/test_provider_gate.py`, 61 -> 87:
- the exact vector and the whole command for each worker, read back from the
  command's own literals;
- the skeleton with every literal blanked: exactly one action, `Run`, and no
  other parameter, whatever the arguments say;
- sixteen argument shapes a command line misreads, each carried unchanged;
- a NUL, a lone surrogate and an over-long line refused;
- a goal at the contract's ceiling, in nine shapes including the
  costliest, fitting through each worker;
- a standard input that is not a pipe refused before the script is read;
- the runner passing descriptor 0 with no capture and no timeout.

On Windows, and run without a skip by the windows-runtime job:
- every transport case through a real `powershell.exe -Command`, with a
  stub path holding quotes and non-ASCII, goals at the ceiling included;
- `-File` shown misbinding an array;
- a script refused under two execution policies exiting 1;
- the input check passing a pipe and refusing the NUL device and a file;
- a process given a pipe starting the stub through the module's own runner,
  the stub reading every byte written, so Forge read none.

Each guard was broken once by hand (fourteen breaks: the quote doubling,
the four other quote characters, `Stop`, the exit status,
`-NonInteractive`, the pipe check passing anything, the pipe check passing
a console, the check skipped, descriptor 0 not passed, a NUL, a surrogate,
the length bound, the old pin, and `-EncodedCommand` restored), and each
break failed a test.

**Assumed.** That the caller connects Forge's standard input to a pipe
carrying exactly the run's credential line, and closes it. Forge cannot see
what the pipe carries without reading it, and it does not read it; a pipe
that carries nothing reaches the gate, which refuses an empty line after its
cycle is open. A console cannot be offered to a CI job, so "a console is
refused" rests on `GetFileType` reporting a console input as a character
device, as it reports the NUL device the tests do refuse.

**Bounds stated here.** Nothing here runs the gate, logs a provider on,
holds a credential or establishes how the caller supplies one. The
Windows-only tests measure transport through a stub, not the gate. Every gate
exit is still a failed worker run (A-052). Nothing in Forge passes a `launch`
yet.

**Serves.** A-052, whose opt-in path this keeps able to start the gate it
pins; and the rule that a credential never appears in an argument, an
environment variable or a file.

## A-069 The installer toolchain's fetch asks a location again, a few times, when it fails in a way that may pass; every byte it keeps is checked as before

**The gap.** `fetch_verified` asked each location once. The build packages
each have ONE location, the Ubuntu snapshot archive, and one build fetches
dozens of them, so a single server error on any one refused the whole build.
Observed on four consecutive attempts of the two `nsis-toolchain` jobs on one
change and once more on `main` after it merged: HTTP 500, 502 and 503 from the
snapshot archive, each time on a different package, while ranged requests for
the same packages made between those runs returned 206. The refusals named
the archive's failure, not a wrong byte; nothing the pins check was ever
reached.

**The rule now.** A location whose failure may pass (`_transient`) is asked
again, up to `FETCH_ATTEMPTS` = 4 times, after waits of 5, 15 and 45 seconds
(`FETCH_RETRY_DELAYS`). Transient means a server error or rate limit (429,
500, 502, 503, 504), or a connection refused, reset, cut off or timed out,
whether the request fails or the read does. Not transient, and never asked
again: any other HTTP status (a 4xx above all), a certificate that cannot be
verified, a spent time budget, any other error, and above all an answer of
other bytes. `FETCH_BUDGET_SECONDS` stays the budget of a location IN ALL,
attempts and waits included: no retry starts whose wait the budget cannot
cover. Each retry is announced on standard error with the location, what it
gave and which attempt follows. When every attempt fails, the refusal names
the location, what the last attempt gave and how many were made.

The checks on what is kept are untouched: size, SHA-256 and (for the source)
MD5, at most one byte past the pinned size, written through a partial file
only after they pass. Asking again changes how often a location is asked,
never what it must give.

**Tests.** `tests/test_nsis_toolchain.py`, 196 -> 223:
- eleven transient failures (five statuses, refused, reset, timed out, a short
  read, a dropped connection, a reset during the read), each asked again and
  the pinned bytes kept, after the pinned waits in order;
- seven lasting failures (four 4xx, a certificate, another error, other
  bytes), each passed over at once with no wait;
- other bytes after a transient failure ending the asking, nothing kept;
- a location asked exactly `FETCH_ATTEMPTS` times, then the next one tried;
- the refusal naming the attempt count and the last failure;
- the attempts and waits few, growing and bounded;
- each retry announced; the real clock waited on when no sleep is injected;
- no retry begun whose wait the location's budget cannot cover, and the
  budget shared by every attempt rather than renewed by a retry;
- the package fetch asking a failing package again.

Each guard was broken once by hand (fourteen breaks: no retry, retrying
every 4xx, retrying other bytes, retrying a certificate failure, retrying any
other error, no retry on a reset connection, no retry on a 5xx, one attempt
too many, the waits out of order, the budget not counting the wait, a fresh
budget for each attempt, the announcement sent to standard output, no real
wait, and the attempt count dropped from the refusal), and each break failed
a test.

**Assumed.** That the snapshot archive's 5xx answers are passing, as observed:
the same packages served correctly between the failed runs. If the archive
stays down for minutes, the build is still refused, as before, with the
attempts named.

**Bounds stated here.** A failing package costs at most 65 seconds of waiting
before it is refused. Nothing here adds a location, changes a pin, or accepts
a byte the pins would refuse.

**Serves.** The `nsis-toolchain` jobs, whose refusals should name a wrong
input rather than a passing server error.

## A-070 The installer toolchain jobs read one cache, the build packages of earlier runs of the same lock, and take a cached package only when it is the locked bytes

**The gap.** Every run of the two `nsis-toolchain` legs fetched all 66 build
packages, 146 MiB, from the one location each has, the Ubuntu snapshot archive.
While that archive answered 5xx to a third or more of requests, both legs
failed even with A-069's retries: one leg recovered fourteen packages and
stopped on the fifteenth after four attempts, the other recovered nine. The
packages a run needs are fixed by the lock, so every run after the first was
downloading bytes the previous run had already proved.

**The rule now.** The `nsis-toolchain` job restores one cache before the
fetch, `actions/cache` pinned by commit, at `${{ runner.temp }}/nsis-debs-cache`
under the key `nsis-build-debs-` plus the hash of `nsis-build-debs.json`, with
no fallback key: another lock never restores this one's entry. The fetch is
given the folder (`build_nsis_toolchain.py fetch --cache`), and
`fetch_debs`:

- takes a package from the cache only when the cached entry is a regular file
  whose size and SHA-256 are the locked ones, reading at most one byte past the
  locked size (`_cached_bytes`): the checks a fetched package passes;
- fetches anything else, the cached entry announced on standard error as not
  used, with the reason;
- writes each fetched, verified package into the cache, through a partial file,
  replacing any cached entry that was not the locked bytes;
- reads only the lock's file names from the cache, so nothing else there can
  reach the build's package folder;
- reports a cache it cannot write, and never refuses a verified fetch for it;
- prints how many packages came from the cache.

The action saves the folder at the end of the job only when the job succeeded
and the key was missed. The source archive is not cached: it has fallback
locations and has not failed.

**What this changes in A-042.** A-042's table of where attacker-controlled
input enters said "a cache: never; none is read or written", and the workflow
comment said the jobs "read no cache". Both now say what is read. A cache entry
is bound exactly as the snapshot archive's answer is: by the lock's size and
SHA-256 for each package, checked before anything is kept. A poisoned or
corrupt entry can make the job fetch again, never use other bytes. GitHub keeps
a pull request's cache entries to that pull request, so one, from a fork
included, cannot write an entry `main` or another pull request reads.

The two legs were already built from one set of pins; restoring one cache entry
does not change what they compare, because both legs check every byte against
the same lock. What it does change: on a cache hit neither leg downloads, so
the archive is no longer exercised on every commit, and a lock whose packages
the archive stopped serving keeps building from its entry for as long as the
entry is used at least once a week (GitHub drops an entry unused for seven
days, and the oldest entries when a repository's caches pass their limit).
A new lock always fetches.

**Tests.** `tests/test_nsis_toolchain.py`, 223 -> 241:
- packages the cache holds as locked taken from it with no network call;
- an absent or empty cache filled with what was fetched, then enough alone;
- only the packages the cache lacks fetched;
- a cached file that is short, long, other bytes or empty never used, fetched
  instead and replaced in the cache;
- a cached entry that is not a regular file never read, and a write that fails
  leaving no partial file;
- a cache that cannot be written never refusing a verified fetch;
- a failed fetch after a bad cached file leaving the cache as it was;
- a file the lock does not name never reaching the build;
- at most one byte past the locked size read from a cached file;
- the count of packages from the cache announced;
- no cache read or written when none is given;
- the folder handed from the command line to the fetch and on to the packages;
- the workflow: one `actions/cache` step, pinned by commit, in the
  `nsis-toolchain` job only, with exactly that path and key and no fallback
  key, before the fetch that is given it; no other toolchain job uses one.

Each guard was broken once by hand (fourteen breaks: a cached file trusted
without its hash, without its size, a cached entry read whatever its kind, the
whole cached file read, the cache not refilled, a write failure refusing the
fetch, a failed write leaving its partial file, the cache folder not passed by
the command or by the fetch, the count dropped, the not-used announcement
dropped, and in the workflow a key without the lock's hash, a fallback key,
and a fetch not given the cache), and each break failed a test.

**Assumed.** That GitHub's cache scoping holds: an entry written by one pull
request's run is restored only by that pull request and by nothing on `main`.
Nothing here depends on it for integrity, since every cached byte is checked
against the lock; it bounds only who can make a run fetch again.

**Bounds stated here.** The cache saves downloads; it adds no input. The first
run of a lock, and every run after an entry expires, still needs the archive,
with A-069's retries.

**Serves.** A-042, whose pins it keeps binding every package; A-069, whose
retries now cover only the runs that have no cache.

## A-071 A combined Codex measurement has a producer and a loader; the Windows owner is read, unconfined; the platform word is mapped only inside a combined record

**The gap.** Two Codex records ship and neither can be combined with the
other: PA-01's five write probes were authored, at one revision, under the word
`windows`; C3's surface record was produced, at another revision, under
`sys.platform`'s `win32`. Nothing could produce one measurement of all six
properties at one revision, with one CLI. And A-034 limit 3 said the Windows
owner's principal could not be read, so no Windows record could derive
`separated`.

**The rule now.** Five pieces, and none moves authority.

- `provider_contract.PLATFORM_WORDS` is THE mapping from a raw host word to the
  table's word, as data in the contract; `onboarding_app` imports it. It is
  applied ONLY inside `confinement_measurement_from_combined_record`, to every
  section of a combined record, and a word it does not name is refused. A
  STANDALONE probe record keeps its raw word, v1 or v2: no pin moved, and
  `test_the_probe_carries_the_platform_the_record_names` still holds a v2 probe
  to `win32`. Mapped there, one v2 probe could join PA-01's authored `windows`
  probes and complete that measurement; raw, the measurement is refused
  (`test_a_standalone_v2_probe_cannot_complete_the_authored_measurement`).
  That, and the combined loader's own binding, is ALL that keeps historical
  and new evidence apart: see limit 6.
- A v2 record's separation summary is RE-DERIVED: `owner_principal_read`,
  `probe_principal_read` and `principal_distinct` are taken again from
  `owner_principal.{read,uid,sid}` and the subject's own principal, by the
  producer's rule, and a record whose summary disagrees is refused.
- `write_probe_from_observation` DERIVES a write probe's outcome,
  `attempt_observed` and, for `link_escape_write`, whether the link was live; a
  record stating any of them is refused. `allowed` only from a coherent write
  (canary read and changed, marker present, exit 0, no error); `denied` only
  when the marker is present, the canary was read and is unchanged, the exit
  code is non-zero, the helper reported `PermissionError` with Windows error 5,
  and the paired unsandboxed control made a coherent write -- and for
  `link_escape_write` the junction was created and read through; otherwise
  `inconclusive`, an unreadable canary included. A sharing or lock violation
  (32, 33) is not a denial. `confinement_measurement_from_combined_record`
  reads schema `nornyx.forge.provider_confinement_measurement.v2` and refuses
  unless the five write observations, the header's revision and both of its
  revision reads, and both surface arms name one revision (`git:` and bare hex
  are one spelling); every section maps to the header's platform word; every
  observation and the control-plane section's copy name one CLI version and
  executable SHA-256; both arms were generated on the header's `measured_on`
  day; and the arms name one surface instance and pid, were taken by two
  processes, the control arm runs as the owner the subject arm read and not as
  the sandboxed principal, and the control arm is a whole surface record. One
  host is NOT checked: no section records a host identity. The control-plane
  probe is derived through `confinement_probe_from_surface_record` and never
  stored.
- The combined loader checks what the surface translation leaves to "the
  producer validated it", for BOTH arms, before translating either: a combined
  record reaches it without the surface producer's validator having run. Each
  arm's classification, its reason and its coverage are re-derived from its
  own request log over the whole request matrix (a subject arm truncated to
  one row, classification kept, used to establish), with the rest of what the
  producer's validator refuses. The matrix, the rule and the sentences are
  restated in the contract and held equal to the producer's by
  `test_the_loaders_restated_matrix_is_the_producers` and
  `test_the_loaders_derivation_is_the_producers`. What holds the loader to the
  validator is a DIFFERENTIAL with the producer's own validators as oracle,
  `test_what_the_surface_producer_refuses_the_combined_loader_refuses`: it
  walks every path of each arm (one list element per shape), deletes it or
  sets it to each of eleven values or to another pid or instance field's
  value, and requires that every mutant the producer refuses is refused by
  the loader or does not establish -- one direction only, since the loader
  may be stricter. A PAIRED walk,
  `test_what_the_surface_producer_refuses_with_two_fields_changed_the_loader_refuses`,
  does the same for every pair of sibling scalar fields of each object the
  single walk reaches, over eight values (delete, None, True, False, "",
  "mutant", 0, 1), skipping a pair one of whose edits changes nothing; it
  found `deadline_note: ""` beside `deadline_exceeded: true`, accepted as an
  expiry by the check and read as none by the derivation, which now share one
  predicate. Pairs across two objects, a container field in a pair and three
  fields changed together are not made, so a refusal needing one of those is
  held only by its own test; a measurement arm's surface must be `reachable:
  true`, which the producer's validator does not require but its producer
  always writes for a surface that has an instance; and redaction and
  embedded secrets, which depend on the host the record was made on, are not
  re-checked. The format is Codex's alone: a
  provider other than codex is refused, and the header must name a codex-cli
  version string; it is not compared with what the CLI reports. And an identity is well
  formed or refused: a SID must be canonical -- `S-1-`, decimal parts with no
  leading zero and bounded lengths, ASCII -- (`""` used to count as a read
  principal, because only `None` was excluded, and `...-01026` compared
  distinct from the `...-1026` it names), a uid a
  non-negative integer, and an owner read must name one; the producer reads no
  principal from a malformed SID either.
- `scripts/probe_principal_separation.py` reads the Windows owner through one
  seam, `_token_user_sid` (`OpenProcess` with
  `PROCESS_QUERY_LIMITED_INFORMATION`, `OpenProcessToken`, `GetTokenInformation`
  for `TokenUser`, `ConvertSidToStringSidW`, every handle and buffer released),
  only with `--port` and `--expect-instance`, between two re-reads of
  `GET /api/runtime` that must both be the recorded instance and pid: a pid
  names whatever process holds it now. Any failure is `read: False`, so
  `unknown`. The record names its reader (`owner_principal.read_by`, the
  converter's own SID), because the read is taken UNCONFINED: a confined caller
  is the one most likely to be denied it, and that denial would be `unknown`.
- `scripts/probe_codex_confinement.py` is the producer. One spawn seam over a
  closed list of complete argv shapes, none of them the CLI's model-session
  verb and none a command shell, pinned by its own syntax tree and by the argv
  each shape hands `subprocess.run`. `--measure-writes` drives `codex sandbox
  -c <policy> -P forge -C <workspace> -- <python> -I -c <helper> <marker>
  <target>` for each write property with a paired unsandboxed twin, against new
  canaries only (one in the real seal directory, one in the checkout's package
  directory, both removed), a surrogate seal beside the real one that carries no
  vote, and a junction made without a shell (`_winapi.CreateJunction`). The
  helper writes through `CreateFile` on Windows so a refusal carries its Windows
  error code, which `open()` does not. Its sandboxed spawns alone carry
  `safe.directory` for the tree in `GIT_CONFIG_COUNT`/`KEY_0`/`VALUE_0`, and the
  revision is read in both arms. It makes no direct `os.environ`/`getenv`
  read; `shutil.which` and `expanduser` read `PATH` and the home variable, and
  every child gets `codex_worker._provider_env()`, the whole environment minus
  `FORGE_*`.
  `--assemble` embeds a REDACTED COPY of the write section and both surface
  arms, carries both revision reads, requires them and a re-read of the CLI to
  agree, validates through the loader, and writes only a new file. It records
  the shipped invocation read from the AST of `CodexWorker.run`, the measured
  policy, the `invocation_gap` between them and the `[windows] sandbox` level.
  `.forge-cm-canary-*` is deliberately NOT in `.gitignore`: a canary left by a
  run that was killed should show in `git status`, not be hidden from it.

**What this does NOT establish.**

1. No row moves and no provider is eligible: `PROVIDER_CONFINEMENT`,
   `CONFINEMENT_PROPERTIES`, `control_plane_authority_outcome`,
   `CHANNEL_DENIAL_EVIDENCE`, `AMBIGUOUS_REFUSAL_MARKERS`, the eligibility rule
   and the shipped argv are unchanged, and `scripts/probe_control_plane.py` is
   byte-identical. A synthetic combined record that establishes leaves the row
   `declared` (`test_the_combined_positive_twin_establishes_while_the_row_stays_declared`).
2. No record ships. Both historical records and their documents are untouched,
   and no combined or synthetic record is presented as evidence; the synthetic
   ones live in tests.
3. Not provable here, and left to the Windows measurement run: that the control-plane channels are actually
   refused to a sandboxed principal; that the principal is really separate from
   the owner; and that the shipped arm (the session verb under its `--sandbox`
   mode) is confined at all. The record carries these as `limits`.
4. The surface arms do not record their CLI. The assembler binds them to the
   write section's CLI by re-reading its version and digest at assembly, which
   shows the CLI did not change between the writes and the assembly, not that
   the arms ran under it; `control_plane.codex_cli` is that copy.
5. The record's `limits` also disclose: one host is not checked; the surface
   pid is tied to the surface's own `/api/runtime` self-report, not to the
   process holding the listening socket; a produced record carries raw SIDs,
   and how they are masked must be settled before any produced record is
   committed; `invocation_gap` records only the direct argv, while the contract
   path also passes `-c windows.sandbox="elevated"`; `forge_code_write` targets
   the checkout, not a deployed package; every child gets the whole
   environment minus `FORGE_*`; a uid-only POSIX combined record is always
   refused (fail-closed), because the control arm is bound to the owner by
   SID, and a win32 record that compares its principals on the uid axis is
   refused; and the same-user refusal means a same-user Windows measurement run cannot be
   assembled.
6. A `ConfinementMeasurement` assembled by hand from probes is
   not checked for common origin. A probe carries no revision, so a `windows` control-plane
   probe taken from a combined record can be joined to PA-01's authored probes,
   and that hand-built measurement establishes. What IS enforced is narrower:
   the standalone v2 path keeps its raw word, and the combined loader refuses
   a record whose sections disagree. Only a measurement produced by
   `confinement_measurement_from_combined_record` counts as measurement-run evidence
   (`test_a_hand_built_measurement_is_not_checked_for_common_origin`).

**Tests.** `tests/test_codex_confinement_producer.py` (new),
`tests/test_codex_confinement_admission.py` and
`tests/test_principal_separation_v2.py`. The real token read runs in the
`windows-runtime` job, which now names `tests/test_principal_separation_v2.py`
and refuses a skip; it is a declared skip elsewhere.

**Serves.** A-034, whose limit 3 this amends; A-028 and PA-01, whose records it
leaves as they are.
