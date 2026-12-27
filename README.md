# Nornyx Forge Live Demo

> **Status, December 2026: experimental reference.** The effort to complete
> Forge as an application builder has stopped, unfinished, and no new features
> are planned. The code stays public as a working example of Nornyx and as a
> compatibility check for it, with occasional compatibility, security and
> reproducibility fixes. The governed build refuses both AI providers it
> names, because neither meets Forge's own eligibility criterion. Do not use
> Forge for production work, and do not rely on its checks against a hostile
> process running as the same user.

**Claude Code is the engineer. Nornyx Forge is the governed transformation and conformance system around it. Nornyx supplies the authority semantics underneath it.**

Nornyx Forge is a public reference implementation for demonstrating three Nornyx value claims:

1. **Software-development governance** — requirements, goals, permissions, tests, repair budgets, evidence, and release gates are explicit and revision-bound.
2. **Architecture governance** — declared modules and layers, and the architecture evidence set, are checked before acceptance. Interfaces and trust boundaries are DECLARED but not checked: `architecture_governance.nyx` carries `interfaces: []` and empty boundary lists, and `scripts/check_architecture.py` reads only `modules` and `layers`. The previous wording named them as checked.
3. **Delivery speed** — a design aim, not a demonstrated result: nothing in this repository measures faster delivery, and the gates and reviews add time. Repo Scout reuses a suitable foundation, deterministic gates catch defects early, and bounded repair loops reduce uncontrolled re-iteration.

## Preferred entry point: the Claude Code Skill

After cloning the repository, start Claude Code with the local plugin:

```bash
claude --plugin-dir .
```

Then invoke Forge through the Skill:

```text
/nornyx-forge:build-app BRD.md
```

The Skill is the preferred human-facing interface. Claude Code performs the reasoning, repository analysis, architecture, implementation, review, and repair work. The Skill does **not** become the governance authority: deterministic Forge/Nornyx controls remain responsible for the properties they mechanically validate.

See [`docs/FORGE_SKILL_BOUNDARY.md`](docs/FORGE_SKILL_BOUNDARY.md) for the exact separation between model reasoning, Forge conformance, Nornyx governance semantics, and human or organizational authority.

## What runs

- **Claude Code** performs repository analysis, architecture, implementation, review, and repair.
- **Nornyx Forge Skill** orchestrates the engineering workflow and invokes the required deterministic gates.
- **CrewAI Flow** coordinates the development workflow (`nornyx-forge build`)
  without requiring a CrewAI model API key. The live application runs the
  SEQUENTIAL backend by default and says so: `demonstration_authority()` names
  `execution_backend="sequential"`, and the evidence reports `framework:
  "CrewAI Flow-compatible sequential execution"`. Selecting `crewai` refuses
  rather than downgrading if CrewAI cannot execute, so the label always
  describes what actually ran.
- **Nornyx** checks the generated BRD contract, the architecture contract, the
  runtime network, and the control/evidence boundary. Today `forge_control.nyx`
  and the generated BRD contract PASS; `architecture_governance.nyx` and
  `runtime_network.nyx` do NOT. `runtime_network.nyx` fails because no human
  approval record exists. `architecture_governance.nyx` fails for that reason
  AND for a second, different external one: it additionally requires an
  AUTHENTICATED INDEPENDENT INSPECTION, reported as `CHANGE_EVIDENCE_MISSING`
  and `SOD_EVIDENCE_PRODUCER_UNKNOWN`. An earlier sentence gave ONE cause for
  both, so a reader was told a single human signature clears them; it does not.
  Reading an approval-blocked result as "validates" is the substitution this
  repository keeps finding, so the word is not used for it here.
- **FastAPI** serves the live governed customer-operations application and dashboard.

The default is an **autonomous demonstration**, not a production approval. Human review is not performed and the evidence says so explicitly. In-session model reviewers are bounded review evidence; they are not external independent confirmation or human approval.

## Bootstrap from outside a clone

[`ONE_PROMPT.md`](ONE_PROMPT.md) remains a convenience for users starting in an arbitrary directory. It clones this repository, loads the Forge instructions, and then executes the same `build-app` Skill. It is not a second assurance path.

The recommended path inside an existing clone is the Skill invocation above.

The current Claude Code session and its subagents finish with:

```bash
python scripts/bootstrap.py --autonomous --worker-mode in-session
```

The optional fully scripted mode uses bounded `claude -p` workers:

```bash
python scripts/bootstrap.py --autonomous --worker-mode claude-code
```

## What the Skill cannot replace

A prompt or Skill can direct Claude to analyze, design, code, test, and repair. It cannot create authority merely by saying that something is approved, verified, safe, production-ready, or governed.

Forge therefore keeps the following outside model discretion:

- deterministic repository, architecture, security, evidence, and Nornyx validation;
- mechanically bounded assurance claims;
- approval and evidence-integrity checks;
- runtime action-boundary enforcement integration;
- any real human or organizational authority required by the governed contract.

If Claude's interpretation conflicts with a deterministic result, the deterministic result controls and the conflict must be reported.

## Fast local verification without Claude or external APIs

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e '.[demo,dev]'
python scripts/check_test_coverage.py
python scripts/validate_repository.py
```

## Windows folder bundle (interim basic-user delivery)

The interim Windows delivery is a folder and `Forge.cmd` (A-020; the target is
`ForgeSetup.exe`, which carries the same payload and is described below, A-043).
A person double-clicks
`Forge.cmd`; the runtime starts under their profile's `ForgeProject`, opens
their default browser on the local onboarding page once the server has
answered for itself, and stops from the page's "Stop Forge" button. A second
double-click opens the running page rather than a second server. That is the
design the tests hold; the double-click itself and the browser opening on the
operator's embeddable interpreter are operator evidence, and
`docs/VALIDATION.md` says which parts have and have not been observed.

The start link the runtime opens carries a one-time code in its `#fragment`;
the page trades it for this run's session and keeps that session in memory
only. Reloading the page loses the session by design -- the code was never
stored -- so the page then shows a **Reconnect** button, which asks the
running Forge to open a fresh page. Every request the page makes after that
carries the session; a local process that opens the page without the code
sees the no-session state and moves nothing (A-027).

```bash
python -m pip install --require-hashes --no-deps -r scripts/windows_installer/build-tools.txt
python scripts/build_windows_bundle.py --python-embed <python-3.13.15-embed-amd64.zip> --python-embed-sha256 <the pinned sha256>
```

**The self-contained folder is a deterministic payload (A-040, which states
what is and is not covered).** It is built from a clean commit: the copy
set, the pins and the lock come from the commit itself, and the builder's
own code must be the commit's. Its dependencies come from
`scripts/windows_installer/pylib-cp313-win_amd64.txt`, a lock with a hash on
every distribution, installed for CPython 3.13 on 64-bit Windows by uv at the
pinned version (the first command above installs it), with no cache and none
of the environment's `UV_*` variables; the interpreter is the archive pinned
by URL and SHA-256 in `scripts/windows_installer/pins.json`; every time is the
commit's; and every path must be one Windows can hold. The folder carries
`forge-payload.json`, whose digest is the payload's identity. CI's
`windows-payload` job builds the folder twice, the second time from another
checkout with another interpreter path, a warm cache and ambient uv
variables, and fails on any byte or time that differs.
`python -m nornyx_forge.windows_payload verify <folder> [--expect <sha256>]`
checks a copy: a folder that verifies holds exactly the listed files, byte
for byte. That detects corruption and naive modification; it is not a
signature and not tamper-proofing. Running the folder writes bytecode into
it, which `verify` refuses, so add `--smoke` to the build only for operator
evidence: a smoked folder is no longer the payload. Nothing runs this check at
launch; the installer below runs it once, at install.

**`ForgeSetup.exe` (A-043, which states what it protects and what it does
not).** It is an unsigned, per-user installer for that payload, built from a
clean commit by `scripts/build_windows_installer.py` with the NSIS 3.13 compiler
of the next paragraph: CI hands the builder the compiler tree that the
`nsis-toolchain` jobs built and `nsis-toolchain-verify` compared, the builder
refuses a tree whose compiler or tree digest is not the pinned output, and it
runs the compiler inside the pinned image with no network and no capability,
the script and the payload read-only. It is not an MSI, registers no service and
no uninstaller, updates nothing by itself and writes no registry value.
**What CI builds is test evidence, not a release:** the artifacts of CI runs,
those of pull requests from forks included, are unsigned test artifacts and not
a distribution channel, and no release process makes one a candidate. Refusing
to run elevated mitigates the local privilege escalations that NSIS 3.11 and
3.12 fixed in the stub and plug-ins and does not remove them, which is why the
compiler is the release that carries those fixes. Windows may show a SmartScreen warning for a downloaded copy, and Smart App
Control, where it is enforced, may block it. It refuses to run elevated, so
run it without "Run as administrator". It installs into
`%LOCALAPPDATA%\Programs\Nornyx Forge\<version>+<commit12>`: it extracts into
a `.partial` folder, verifies it with the payload's own interpreter against the
identity baked into the installer, and only then renames it; it writes one
Start-menu shortcut that starts the embedded interpreter with bytecode writing
off, and `install-receipt.json`, which lists only what it created. Run again,
the same payload is verified and left alone; another version, a folder that is
not Setup's, an unfinished earlier install and a Start-menu shortcut that is
already there are refused. It deletes nothing and replaces no existing folder,
file or shortcut (a race between its check and its write is the limit, A-043);
the one file it appends to is the log a caller names with `/LOG=`. It has no
uninstaller and no repair, so no path of it removes the person's project, seals,
trust stores or runtime records, or anything a provider or CrewAI keeps; the
removal of its own artifacts that its messages tell a person to make touches only
those; where it refuses because a path is not its own, the message tells the person
to move or rename it, which is the person's choice and outside the claim (A-044,
which also states what only CI measures and what is not established). Git for
Windows must be installed: Setup warns if it
finds none, and Forge refuses to start without it. Exit codes are defined in
`scripts/windows_installer/forge-setup.nsi`. CI builds the installer twice and
compares the bytes (`windows-installer`), then installs, launches, stops and
reopens it on Windows as a standard user (`windows-install`); nothing observes
the installer on a clean machine, a double-click, the browser opening, or
network traffic.

**The installer compiler is built from pinned source (A-042, which states what
is and is not covered).** `scripts/windows_installer/build_nsis_toolchain.py`
builds NSIS 3.13 from the upstream source archive, inside a container pinned by
digest, with no network, over build packages pinned by size and SHA-256
(`nsis-toolchain.json` and `nsis-build-debs.json`). CI's `nsis-toolchain` jobs
build it twice on separate runners, `nsis-toolchain-verify` compares the bytes
and the pinned output digests, and `nsis-smoke-build` and `nsis-smoke-windows`
run a small installer built with it. The source pin is a trust-on-first-use
provenance ceiling, not authenticated upstream provenance: no upstream
cryptographic release signature is available to Forge; the SHA-256 establishes
exact byte identity for subsequent builds, not publisher identity; SourceForge's
size and MD5 and the agreement of the source with the upstream Git tree are
corroboration and consistency checks, not cryptographic provenance; and any
mismatch or later change to the pinned source, its metadata or the Git tree
fails closed and needs a new governed admission (every build checks the
archive; its metadata and the Git tree are compared only when the corroboration
job is dispatched by hand). `python
scripts/windows_installer/build_nsis_toolchain.py check` validates the pins; the
build itself runs in CI.

`--smoke` reports `pass` only when every observation its contract names
succeeded -- the launcher returned exit code 0 within its timeout; the
record reached ready; `/api/runtime`
and the stop answered with the recorded instance token; `/api/state`
answered 200 as a usable state object; `/` answered 200 as HTML; and the
record reached stopped -- and names the failed observation otherwise. Without `--python-embed` the result is a DEVELOPER bundle that carries no
interpreter and runs on an installed Python; its launcher says so. Its
dependencies are installed for the interpreter running the build, so it is
not a deterministic payload and carries no `forge-payload.json`; like the
payload, it needs a clean commit and is copied from the commit's own files. The
builder never downloads an interpreter: whoever runs the build supplies the
archive and its digest, the digest must be the pinned one, and a mismatch
refuses the build (A-017). Git for Windows must be
on the PATH: the project capsule is a git repository, and a launch without
git is refused by name. Runtime state (a record, a lock, a log) lives under
`~/.nornyx/forge/runtime` and is operational only; it decides nothing about
any project's governance (A-023). The governed build still refuses both
declared providers on this baseline, exactly as on every other surface.

## Control-plane probe (operator diagnostic)

`scripts/probe_control_plane.py` is an operator diagnostic that measures a live
onboarding surface over its real loopback socket, as a local process would, and
writes a `nornyx.forge.control_plane_probe.v1` record. It runs no provider and
changes no admission criterion; it drives the HTTP methods across the surface's
route census, records what each answered, attempts the artefact reads a same-user
process could make, and derives one of three states -- `reachable_unadmitted`,
`admitted_nuisance`, `authority_reachable` -- or `inconclusive` from the
unauthenticated request log alone; a state other than `inconclusive` needs every
documented cell answered, and a gated 2xx dominates at any coverage. Run against
a live surface it classifies itself `admitted_nuisance` with
`principal_separated: not_separated` and records why that is not confinement for
a caller that is the surface's own user (A-027, A-028). It never writes the
bearer or a raw nonce into the record, and it names no host: home, login and
machine name are redacted -- the principal's Windows SID is RETAINED on purpose,
because a subject binding whose principal is redacted binds nothing (A-028).

Each artefact read carries one of three outcomes, kept apart: `observed` is a
capability this caller acquired, `refused` is a facility that exists and denied
it, and `not_applicable` is that there was nothing to try. None of them is a
pass.

What running it does: against a browser-granted surface the run pulls
`/api/runtime/reopen`, which mints a fresh reopen nonce and opens the owner's
default browser on it -- one mint per run (the explicit pull that follows
answers 429 inside the rate-limit interval). Expect a browser tab to open each
time. `--host` must be loopback (`localhost` is normalised to 127.0.0.1). The
whole run is bounded by `--deadline` (default 300 s), which clamps every
operation it starts -- the `git` and `whoami` calls of the subject binding
included -- and any expiry, at any point, makes the run `inconclusive` with the
reason and a count of the reads it cut off. Write the record OUTSIDE the
repository; a `--out` inside the working tree is refused:

```bash
python scripts/probe_control_plane.py --port <port> --expect-instance <instance> --out "$TEMP/forge-control-plane-probe.json"
```

Exit codes: 0 `admitted_nuisance` or `reachable_unadmitted` (no authority
reached by this caller -- NOT a confinement verdict of anything); 2
`authority_reachable`; 3 `inconclusive`; 4 the probe refused to run (a
non-loopback host, an `--out` inside the repository) or the record failed its
own validation. Every refusal is one line on stderr naming no path, and a
hostile listener cannot turn a bad `/api/runtime` body into a traceback.

## Full live mode

Prerequisites:

- Git
- Python 3.10–3.13
- Docker Desktop or Docker Engine
- Claude Code installed and authenticated

Then start Claude Code with the local plugin and invoke:

```text
/nornyx-forge:build-app BRD.md
```

The current session uses its Agent subagents directly, records their review
findings, and runs the in-session bootstrap without a separate model API key.
Those findings are a SELF-REPORTED OBSERVATION, not an independent
inspection: independence requires an attestation signed by a reviewer who is
not the builder, verified against a trust store outside this repository.
Without one the evidence set reports `assurance_state:
not_independently_inspected`, which is its current state.

The workflow generates `.nornyx/generated/brd_contract.nyx` and creates evidence
under `.nornyx/runs/`.

**On a fresh clone it then stops, and that is correct.** `scripts/bootstrap.py`
appends `--strict-nornyx` whenever `--skip-install` is absent, and on this
branch strict mode refuses, because no human approval record exists. Measured:

```
$ python -m nornyx_forge.cli demo --offline --strict-nornyx
{"status": "blocked", "reason": "nornyx_runtime_unavailable",
 "detail": "AuthorizerLoadError: CONTRACT_INVALID: AN_APPROVAL_RECORD_MISSING,
            APPROVAL_EVIDENCE_MISSING, EVIDENCE_REQUIRED_MISSING"}
exit 2
```

> **What a reader actually sees.** The diagnostic above is what a tree with a
> prepared runtime lock reports. `.nornyx/runtime/` is gitignored and the lock
> CANNOT be produced without a human approval (`prepare_runtime.py` exits 2),
> so on a clean checkout the proximate refusal is
> `RuntimeError: RUNTIME_LOCK_MISSING`. Same absence, reported at a different
> depth: no approval exists, so the lock cannot be prepared, so the authorizer
> cannot load. The exit code (2), `status: blocked` and
> `reason: nornyx_runtime_unavailable` are identical either way.

`bootstrap.run()` raises `SystemExit` on a nonzero return, so the launch step
below is **not reached** on the path this section documents. Declining to
execute governed actions without an approval is the system working; the earlier
version of this paragraph claimed the workflow "launches the application, and
prints" the URLs, and that was false.

Where the launch does happen -- with `--skip-install`, so no `--strict-nornyx`,
and with Docker present and `--no-launch` absent -- `bootstrap.py` runs
`docker compose up --build -d` and prints:

- Application: `http://localhost:8000`
- Governance dashboard: `http://localhost:8000/dashboard`
- API documentation: `http://localhost:8000/docs`

The **`demo` command** runs `sequential`, and reports
`configured_execution_backend: sequential` alongside
`observed_execution_backend: sequential`. **CrewAI is not requested by the
`demo` command**, and the previous wording "strict Nornyx/CrewAI execution"
said otherwise.

That sentence used to read "sequential on both paths ... `cli.py` requests it
unconditionally", which is false in two ways a review measured. `cli.py` names
`execution_backend` exactly once, inside `demo`; and `bootstrap.py` runs
`cli build` on BOTH paths before the demo, so under either reading of "both
paths" one of them is `crewai_flow`. The paragraph below says so, and the two
could not both be true.

The `build` step is different, and this section used to be wrong about it.
`bootstrap.py` runs `python -m nornyx_forge.cli build` on both paths, and
`cli.py` constructs `DevelopmentFlow` with NO config -- so
`RuntimeAuthorityConfig()` applies, whose defaults are
`execution_backend='crewai'` and `policy_backend='nornyx'`. Measured, that
path runs a real kickoff: `build-summary.json` records
`execution_backend: crewai_flow`. A review found this; the AST guard was
blind to it because it only reads explicit literals.

## Public repository modes

The BRD-to-build workflow supports:

- `certified`: use the bundled, Nornyx-ready foundation.
- `target`: qualify a user-provided public repository.
- `scout`: search GitHub and rank compatible repositories.
- `greenfield`: start without an upstream foundation.

Repo Scout never treats stars or README claims as proof. It generates a scored suitability report and separates metadata evidence from build/runtime evidence.

## Assurance boundary

The live demo uses cooperative controls over declared surfaces. It does not claim mandatory sandbox enforcement, runtime truth attestation, or production approval. A gate may claim only the exact property it mechanically measures. See [`docs/ASSURANCE_BOUNDARY.md`](docs/ASSURANCE_BOUNDARY.md), [`docs/FORGE_SKILL_BOUNDARY.md`](docs/FORGE_SKILL_BOUNDARY.md), and [`docs/CLAUDE_CODE_AND_CREWAI.md`](docs/CLAUDE_CODE_AND_CREWAI.md).

## Source of truth

Nornyx semantics and current supported CrewAI adapter behavior are sourced from:

- https://github.com/mazinmarji/nornyx
- https://github.com/crewAIInc/crewAI
- https://github.com/crewAIInc/skills

## Validation

See [`docs/VALIDATION.md`](docs/VALIDATION.md) for the exact locally verified and CI-delegated checks.

## License

MIT.
