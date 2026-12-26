# Validation record

## Locally verified in the release workspace

- Python source compilation for `src/` and `scripts/`.
- The full test suite through `scripts/check_test_coverage.py`, which is the
  gate: bare `pytest` reports a count without auditing skips, and a run where
  every governance test skipped once passed for exactly that reason. A fixed
  number stood here and went stale immediately; the census reports the count,
  the expected skips and the unexpected ones, and fails on the last.
- Repository structure and secret-pattern validation.
- Architecture dependency and command-isolation checks.
- Security checks for embedded credentials, unsafe subprocess shell mode, `eval`, and `exec`.
- Deterministic BRD-to-build flow: eleven requirements, certified foundation GO,
  zero repair attempts. For a certified Forge repository the gate count is
  deliberately not pinned: `default_gates()` resolves optional repository tools
  on PATH. For `repo_mode="greenfield"`, the count and profile are deterministic:
  six bounded static checks plus isolated test execution from
  `nornyx.greenfield.python.v1`, invoked from trusted Forge bytes without PATH or
  project import resolution. The test process receives a private subject copy,
  disables project `conftest.py` hooks and discovery configuration, and applies
  OS resource limits: address space and CPU time on POSIX with a process budget
  applied above the real user id's ambient task count (an absolute
  `RLIMIT_NPROC` ceiling refused the verifier's own runner on GitHub-hosted
  runners), or a Job Object on Windows. The POSIX budget is an increment, set
  into both the soft and hard limits so the subject cannot raise it, and a host
  whose ambient count cannot be read is refused rather than run unconfined. The runner and executor use the same digest-verified
  in-memory byte-snapshot pattern as the top-level verifier. Before execution,
  static inspection refuses hard termination, reflection, and pytest lifecycle
  control, including folded and opaque reflected capability acquisition. Before
  collection it scrubs both interpreter argument vectors; during execution an
  audit hook confines writes to the pytest temp root, checks link destinations,
  binds the completion write to its owning executor thread, and refuses process
  starts. Audit, trace, profile, async-generator, and monitoring callbacks are
  statically refused, with the mutable `sys` callback entrypoints disabled before
  project imports. A separate trusted supervisor requires a
  complete executed-test record, a normal-completion sentinel, and the expected
  executor digest, and retains only a bounded output tail. The trusted
  executor writes that record on either outcome, so a present, trusted
  record reporting failures is a genuine subject-test failure, kept distinct
  from a completion that never arrived; both fail closed. The absolute Python
  environment entrypoint is preserved on POSIX rather than resolving the venv
  symlink to its base interpreter; that resolved target is separately validated
  and recorded. This keeps trusted dependencies available under `-I` without
  consulting PATH. On Linux, the only loader path admitted to the verifier and
  test child is derived from the trusted Python installation, never inherited
  from `LD_LIBRARY_PATH`; this supports shared-library setup-python runtimes
  without giving the project native-library precedence. Read the count and provenance from the build report
  produced by the run it describes.
- Live FastAPI health, dashboard, and demonstration endpoints through `scripts/smoke_http.py`.
- Low-risk action executed; high-risk external action prevented.
- Local demonstration evidence stream validated, with its event count and
  stream digest recorded in the run output rather than fixed in this file.

## Windows basic-user runtime (PR-18)

Three evidence classes, kept apart and labelled. A synthetic zip is not an
interpreter; a Linux test of Windows-style strings is not Windows runtime
evidence; a model's report is not a human observation.

- **Cross-platform deterministic** -- `tests/test_windows_runtime.py` and
  `tests/test_windows_bundle.py`: real loopback sockets, real file locks,
  real records, a real uvicorn loop driven in-process, the real onboarding
  surface where the property is about it, and the builder over synthetic
  archives. Run by every Linux census job and on a Windows workstation.
- **Windows-hosted automated** -- `tests/test_windows_host_runtime.py`: the
  runtime as a real child process from a real bundle folder (the builder's
  own copy step) at a path with spaces and non-ASCII characters, started
  from an unrelated working directory, on the host's own CPython -- the
  DEVELOPER-bundle arrangement, through the developer launcher's bootstrap
  verbatim. Skipped by declaration off Windows; executed by the
  `windows-runtime` CI job on `windows-latest`, which fails on any skip.
- **Operator evidence** -- the real embedded-interpreter run. The builder
  never downloads an archive, and it accepts only the one pinned in
  `scripts/windows_installer/pins.json` (A-017 and its amendment), so this
  run needs that archive and its pinned SHA-256:

  ```bash
  python -m pip install --require-hashes --no-deps -r scripts/windows_installer/build-tools.txt
  python scripts/build_windows_bundle.py --python-embed <python-3.13.15-embed-amd64.zip> --python-embed-sha256 <the pinned sha256> --smoke
  ```

  `--smoke` invokes the built folder's own `Forge.cmd` (plus `--no-browser`,
  a scratch project and a scratch runtime directory), waits for the runtime
  record to say ready, reads `/api/runtime`, `/api/state` and `/`, stops the
  runtime through its own route, and writes `<dist>-smoke.json` beside the
  folder. Its `result` is derived from the recorded observations (see the
  post-PR-18 hardening below): `pass` means every one of them succeeded,
  and a failure names the observation. A manual double-click and the
  browser opening are observed by the operator, not by a test. Neither had
  been performed when this section was written, and neither has been
  performed since; the section says so instead of implying otherwise.

Which interpretation of Windows CI the repository supports: A-020 reserves
release CI, packaging, signing and the installer for the distribution
tranche; nothing in the repository reserved runtime validation. A Windows job
that runs four test modules and publishes nothing is runtime validation, so
one was added; it is not a release pipeline and does not build
`ForgeSetup.exe`. The installer is built and exercised by two further jobs,
`windows-installer` and `windows-install` (A-043, and the section below).

Proof matrix. "Established" means a test that runs on every commit holds it;
"Windows-hosted" means the `windows-runtime` job and a Windows workstation
hold it with real processes; "operator" means it awaits the operator's act.

| Property | Result | Evidence class |
| --- | --- | --- |
| W1 bundle-root independence: the launch directory cannot select a different Forge | established | deterministic (the launched folder must equal the resolved package root; the real resolver refuses any other folder from any cwd) + Windows-hosted (unrelated cwd) |
| W2 the runtime imports the code carried in the bundle | established | Windows-hosted (`/api/runtime` reports the copied folder as its root and the shipped module answers) |
| W3 loopback only | established | deterministic (bind and probe are pinned to `127.0.0.1`) + Windows-hosted (`netstat` shows `127.0.0.1:port` only; a LAN address refuses) |
| W4 no terminal command required | established for the launcher text; operator for the double-click | deterministic (the launcher passes root, project and entry itself; the person types nothing) + operator |
| W5 readiness before browser | established | deterministic (the opener records the server's own token at the moment of the call; a stalled startup times out visibly and opens nothing) |
| W6 duplicate launch | established | deterministic + Windows-hosted (a second process exits 0, starts no listener, replaces no record; another folder is refused) |
| W7 stale runtime metadata | established | deterministic + Windows-hosted (a record naming an impostor's port is overwritten; the impostor is untouched) |
| W8 unrelated port owner | established | deterministic + Windows-hosted (an occupant of the preferred port costs a port; a non-Forge answer is not Forge) |
| W9 runtime restart | established | deterministic + Windows-hosted (stop through the route, exit 0, lock released, start again as a new instance) |
| W10 project authority explicit and bounded | established | deterministic (a relative project is refused before anything starts; cwd changes nothing) |
| W11 paths with spaces | established | Windows-hosted (bundle and project paths both carry spaces) |
| W12 non-ASCII paths | established | Windows-hosted (bundle `Forge Bündle 測試`, project `Forge Prøject 專案`, git-backed store created there) |
| W13 self-contained interpreter integrity | established for the builder; operator for the real archive | deterministic (a wrong digest and a one-byte change refuse before extraction; an archive without `pythonw.exe` refuses) |
| W14 no system-Python substitution | established for the runtime and the launcher text; operator for the real archive | deterministic (a self-contained bundle refuses a foreign interpreter; the launcher names no fallback) + Windows-hosted (the literal launcher without its interpreter exits 2 with a message) |
| W15 no runtime download | structurally indicated | deterministic (the runtime's only HTTP is a loopback probe; the builder fetches nothing); no network capture was taken |
| W16 PR-17 provider refusal survives | established | Windows-hosted (the governed build refuses `codex` before BUILD through a real runtime; the lifecycle stays at CONFIRM) + the existing eligibility module |
| W17 browser journey survives | established up to the governed boundary | Windows-hosted (create, propose, confirm, provider, BRD, confirm scope, refused build) |
| W18 operational state cannot create governance authority | established | deterministic (a forged record and marker change nothing `/api/state` says; the surface's source never reads runtime state) |
| W19 ordinary-user execution | structurally indicated, and measured once | deterministic (no registry, service, task, firewall or privileged port anywhere; state under the profile); on the development host the Windows-hosted module ran with `IsUserAnAdmin` = 0 |
| W20 restart persistence | established | deterministic + Windows-hosted (a project created before a stop is read back after a restart with its revision and lifecycle) |

Not claimed by any row: a self-contained runtime observed on the operator's
embeddable interpreter, a human observation of the double-click, provider
confinement, an installer, signing, release readiness, A-018.

Mutation session on the development host: each mutation applied to
`windows_runtime.py` alone, the named modules run, the file restored from
the bytes read before the mutation, and the restored tree run green
afterwards. The count is the number of tests that went red.

| Regression introduced | Modules run | Red |
| --- | --- | --- |
| readiness check removed: the browser opens without the probe | deterministic | 2 (the readiness test, three repeats out of three, and the bounded-timeout test) |
| the working directory becomes the bundle authority | deterministic + Windows-hosted | 24 |
| the probe accepts any answer on the port as Forge | deterministic | 1 |
| the duplicate-instance lock always reports acquired | deterministic | 5 |
| the server binds every interface instead of loopback | deterministic | 2 |
| a self-contained bundle accepts a foreign interpreter | deterministic | 1 |
| the join path accepts a schema answer without the recorded token | deterministic | 1 (added after the test-adequacy inspection found no red) |
| the served composition reads the bundle marker into `/api/state` | deterministic | 1 (the pin now runs through `assemble`, where the inspection placed the leak) |
| `ready` recorded before the probe answered | deterministic | 1 |

Two things the session taught, kept as tests rather than memory: a
regressed lock turned the second-launch tests into servers that never
returned, so those launches are now held to a deadline and a regression is
a red test rather than a hang; and a readiness test with a fast-starting
app did not discriminate the removed probe, because the server was
listening by the time the opener looked -- the test now starts its app
slowly and probes briefly, and the mutation is red three times out of
three.

### Post-PR-18 hardening: the smoke verdict (N1) and the common Host boundary (N3)

Two findings of the independent review of PR-18, both P2 and non-blocking
at merge, closed in a maintenance slice before the next programme tranche.
Their provenance is kept here because a repair that forgets its finding
is a repair nobody can check. The review record itself is held by the
founder outside this repository -- it is not a comment on PR #39 -- and its
two findings reached this slice through the founder's instruction for it;
this section is their in-tree record, and the labels N1 and N3 are the
review's own.

**N1 -- the smoke result could say `pass` without the observations it
claimed.** Non-blocking at merge because no operator smoke evidence had
yet been recorded. Measured at the base (`1ed49f6`) with the launcher, the
listener and the record scripted: an exit code of 7, HTTP 500 on all three
routes, an instance token that was not the record's and a failed stop
request still produced `"result": "pass"`, because the only condition was
that a stopped record existed. Now `smoke_bundle` records every
observation its contract names -- launcher exit code; the record's schema,
token, port and `ready`; for each route the status, the parse outcome and,
on `/api/runtime`, the schema and instance; the stop status, `stopping` and
instance; the stopped record -- and `result` is derived from those
recorded steps by `evaluate_smoke_observations` and from nothing else. A
pass requires all seven observations, each made exactly once and each
succeeding, with the instance compared against the recorded runtime's own
token. Bodies are not archived: a recorded string is cut at 200
characters, the runtime record is kept as five bounded fields (the four
the verdict reads, plus `reason` so a failed record explains itself), a
body is read within a byte bound, every exchange ends within twice its
time budget (a watchdog plus the receive timeout, measured), and a body
shorter than its declared length is a broken answer,
and a token longer than the recorded-fact bound is refused at the record
rather than compared truncated. The report schema is `nornyx.forge.windows_bundle_smoke.v2`,
because a v1 `pass` and a v2 `pass` do not mean the same thing. This
strengthens the instrument the operator's embedded-interpreter run will be
measured with; it performs no such run, so it creates no operator evidence,
and it is not governance evidence about approval, READY, eligibility or
model safety. Proved without an interpreter, in `tests/test_windows_bundle.py`:
S1 all observations correct -> pass; S2 `/api/runtime` non-success -> not
pass; S3 expected schema with the wrong, absent or schema-only instance ->
not pass; S4 invalid JSON -> not pass; S5 `/api/state` failed or unusable ->
not pass; S6 `/` failed or missing -> not pass; S7 stop refused, failed or
unreachable -> not pass; S8 never stopped -> not pass; S9 a stopped record
alone -> not pass, both over scripted observations and through the smoke
over a scripted launcher; plus a missing or duplicated observation, an
unready record ending the smoke with the rest reported unobserved, and the
static pin that `result` has one source. Three in-session read-only
inspections (test adequacy, architecture, security) then hardened the
instrument and its tests, each finding P3 and each reproduced before it was
applied: a deeply nested body or record is recorded as invalid rather than
raised; the scratch directory is removed on every exit, a raise included;
the record is kept as five bounded fields; a token longer than the
recorded-fact bound is refused; every exchange ends within twice its time
budget (the round-2 security inspection measured that a deadline checked between
reads did NOT hold against a real trickling socket, because `read` loops
receives internally, so the bound is now a watchdog that shuts the socket
down, pinned by a real loopback listener trickling its body and its
headers; round 3 then measured that the shutdown does not wake a receive
already pending on Windows, so the bound is twice the budget, stated as
such and pinned by a trickle slower than the budget); a body shorter than
its declared length, as far as it is read, is refused, the length taken
from http.client's own parse rather than a parse of our own (round 4
measured that a hostile header raised out of the smoke, and that a length
above the read bound escaped the comparison); the launcher's `timed_out`
is recorded on both branches; and the
exception-recording paths, the output bounds and the reason strings gained
through-smoke tests. Two observations stay outside this slice, disclosed
rather than absorbed: both launchers `start` a detached child while the
smoke captures output, so the launcher-timeout branch is untested against
the real launcher (pre-existing at the base); and
`test_a_finished_runs_record_is_provisional_for_a_moment`, untouched here,
failed once in eight runs on the development host with a
record-read-during-write refusal -- a pre-existing race in the join path,
not repaired by this slice.

**N3 -- the Host boundary protected one composition of the surface and not
the other.** Non-blocking at merge because the governed Windows entry was
protected while the older console composition remained weaker. At the base
`onboarding_serve.assemble` built the surface with no Host middleware
(measured: `Host: evil.example` and `Host: testserver` answered 200), and
only `windows_runtime._own_runtime` added `TrustedHostMiddleware` around
the app it was handed. The rule now lives in `assemble`, the one
composition every production launch path serves -- the console `onboard`
path runs `onboarding_serve.main` over it, and the Windows runtime receives
it through a seam whose default is `assemble` -- with exactly `127.0.0.1`
and `localhost`; the runtime's own copy is removed so the policy is applied
once. It is a Host-header check, not authentication: A-015's single-person,
loopback, unauthenticated boundary is unchanged. Two tests that used the
test client's default `testserver` Host now carry a loopback base URL; the
rule was not widened to admit it. Proved in `tests/test_onboarding_launch.py`
and `tests/test_windows_runtime.py`: H1/H2 `127.0.0.1` and `localhost`
(with and without a port) answer; H3 `evil.example`, `testserver`, a LAN
address, look-alike suffixes and an empty Host are refused with 400 on
reads and on a write that would have created the store; H4 the console
composition `main` serves inherits the rule; H5 the Windows runtime, through
the served composition on a real socket, refuses foreign, look-alike, LAN,
`testserver` and empty Hosts on every route and on the stop, answers both
loopback identities with and without a port, and restates no rule of its
own; H6 a census over `src/` finds the surface constructed once,
composed once inside `assemble`, the rule installed once with exactly the
declared identities, no other module naming it, and every server
construction fed by `assemble`.

Composition census, measured over `src/` at this head: `FastAPI(` is
constructed in `nornyx_forge/onboarding_app.py` (the onboarding surface)
and `demo_app/main.py` (the governed demonstration application, a
different surface that neither imports nor composes onboarding);
`create_app(` is called only inside `onboarding_serve.assemble`; `uvicorn`
serves at two sites, `onboarding_serve.main` (the console path, over
`assemble(...)` directly) and `windows_runtime._own_runtime` (over the
`assemble_app` seam, default `assemble`, pinned); `TrustedHostMiddleware`
appears only in `onboarding_serve`. Both production paths therefore inherit
the boundary, and no third composition exists.

Mutation session on the development host, same method as PR-18's: each
regression applied to the named file alone with the pristine bytes held in
memory, the named tests run, the file restored byte-for-byte and verified,
and a baseline of the same selection run green before the session. The
count is the number of tests that went red.

| Regression introduced | Tests run | Red |
| --- | --- | --- |
| runtime-token matching ignored on /api/runtime | `test_windows_bundle.py` | 2 (test_a_recorded_fact_is_bounded_and_a_hostile_listener_is_not_this_runtime, test_s3_the_expected_schema_with_the_wrong_instance_is_not_a_pass) |
| endpoint statuses ignored | `test_windows_bundle.py` | 6 (test_a_stop_request_that_raises_is_recorded_and_the_stopped_wait_still_runs, test_an_unreachable_route_is_recorded_and_the_remaining_routes_are_still_read, test_s2_a_non_success_status_on_the_runtime_route_is_not_a_pass, test_s5_a_failed_or_unusable_state_response_is_not_a_pass, test_s6_a_failed_or_missing_root_page_is_not_a_pass, test_s9_a_stopped_record_alone_is_insufficient) |
| result reduced to 'a stopped record exists' | `test_windows_bundle.py` | 11 (test_a_launcher_that_never_returns_is_recorded_as_timed_out, test_a_nested_body_or_record_is_invalid_not_a_raise, test_a_record_that_never_says_ready_ends_the_smoke_with_the_rest_unobserved, test_a_recorded_fact_is_bounded_and_a_hostile_listener_is_not_this_runtime, test_a_stop_request_that_raises_is_recorded_and_the_stopped_wait_still_runs, test_a_token_longer_than_the_fact_bound_is_not_a_forge_record, test_an_unreachable_route_is_recorded_and_the_remaining_routes_are_still_read, test_s4_through_the_smoke_a_body_that_is_not_json_is_recorded_not_raised, test_s8_through_the_smoke_a_runtime_that_never_stops_is_not_a_pass, test_s9_through_the_smoke_the_base_defect_no_longer_passes, test_the_result_has_one_source_and_the_smoke_shares_the_runtimes_schema) |
| a missing observation is not a failure | `test_windows_bundle.py` | 5 (test_a_record_that_never_says_ready_ends_the_smoke_with_the_rest_unobserved, test_s6_a_failed_or_missing_root_page_is_not_a_pass, test_s8_a_runtime_that_never_reaches_stopped_is_not_a_pass, test_s9_a_stopped_record_alone_is_insufficient, test_the_launcher_and_the_ready_record_are_required_too) |
| the stopped record's instance not compared | `test_windows_bundle.py` | 1 (test_s8_a_runtime_that_never_reaches_stopped_is_not_a_pass) |
| any Forge-schema answer accepted (schema-only) | `test_windows_bundle.py` | 4 (test_a_recorded_fact_is_bounded_and_a_hostile_listener_is_not_this_runtime, test_a_token_longer_than_the_fact_bound_is_not_a_forge_record, test_s3_the_expected_schema_with_the_wrong_instance_is_not_a_pass, test_the_launcher_and_the_ready_record_are_required_too) |
| the common Host middleware removed from assemble | `test_onboarding_launch.py`, H5 and the seam pin in `test_windows_runtime.py`, E5 in `test_governed_provider_eligibility.py` | 4 (test_h3_a_foreign_host_is_refused_before_any_route_runs, test_h4_the_console_onboard_composition_inherits_the_host_rule, test_h5_the_windows_runtime_composition_answers_only_to_a_loopback_host, test_h6_no_production_composition_of_the_surface_omits_the_host_rule) |
| foreign hosts accepted (wildcard) | `test_onboarding_launch.py`, H5 and the seam pin in `test_windows_runtime.py`, E5 in `test_governed_provider_eligibility.py` | 4 (test_h3_a_foreign_host_is_refused_before_any_route_runs, test_h4_the_console_onboard_composition_inherits_the_host_rule, test_h5_the_windows_runtime_composition_answers_only_to_a_loopback_host, test_h6_no_production_composition_of_the_surface_omits_the_host_rule) |
| testserver admitted for test convenience | `test_onboarding_launch.py`, H5 and the seam pin in `test_windows_runtime.py`, E5 in `test_governed_provider_eligibility.py` | 3 (test_h3_a_foreign_host_is_refused_before_any_route_runs, test_h5_the_windows_runtime_composition_answers_only_to_a_loopback_host, test_h6_no_production_composition_of_the_surface_omits_the_host_rule) |
| a LAN address admitted | `test_onboarding_launch.py`, H5 and the seam pin in `test_windows_runtime.py`, E5 in `test_governed_provider_eligibility.py` | 3 (test_h3_a_foreign_host_is_refused_before_any_route_runs, test_h5_the_windows_runtime_composition_answers_only_to_a_loopback_host, test_h6_no_production_composition_of_the_surface_omits_the_host_rule) |
| the policy moved back to the Windows runtime alone (the base arrangement) | `test_onboarding_launch.py`, H5 and the seam pin in `test_windows_runtime.py`, E5 in `test_governed_provider_eligibility.py` | 4 (test_h3_a_foreign_host_is_refused_before_any_route_runs, test_h4_the_console_onboard_composition_inherits_the_host_rule, test_h5_the_windows_runtime_composition_answers_only_to_a_loopback_host, test_h6_no_production_composition_of_the_surface_omits_the_host_rule) |

Not claimed by this slice: the real embedded-Python operator run (NOT
PERFORMED), a human observation of the double-click, provider confinement
or admission, an installer, signing, release readiness, A-018, or any
change to the Experience stages, the human-only CONFIRM and READY, provider
eligibility, the seal, the runtime lock, the instance token or the port
handling, all of which the PR-17 and PR-18 suites re-ran unchanged.

## Control-plane session (Tranche B)

The onboarding surface now admits an authority-moving request only when it
carries this run's bearer (A-027). The gate is a pure ASGI middleware installed
in `create_app`, the token and the bootstrap nonce live in process memory and
the page only, and the workers pass the provider an environment stripped of
`FORGE_*`. "Established" means a test that runs on every commit holds it.

| Property | Result | Evidence class |
| --- | --- | --- |
| INV-B1 no un-bearered request moves state | established | deterministic (every authority route refuses `401` without the bearer; a refused write leaves the digest chain unchanged) |
| INV-B2 token and nonce reach no argv Forge controls, env, prompt, workspace, record, log, trail, `/api/runtime`, unauthenticated page or response header | established | deterministic (a real runtime bootstrap over a socket, on the success AND the browser-failure branch, with every response header checked against a declared set; the real build route with the REAL `DevelopmentFlow` and a fake provider executable resolved by name, whose received environment, argv, cwd and workspace listing are read back -- `test_the_real_build_route_runs_the_real_flow_and_the_provider_process_sees_neither_secret`; a real child process launched with the provider environment) |
| INV-B3 a foreign, guessed, partial or one-byte-off token is refused, constant-time | established | deterministic (`hmac.compare_digest` over bytes on BOTH call sites, pinned by an AST walk over the imported `verify` and `redeem` that forbids any `==`/`!=`/`in`/`not in` comparison in either -- red under all four operand-order mutants; every proper prefix, suffix and single character of the token, the token with a byte added, and a previous run's token are refused with the fixed body; a nonce presented as a bearer is refused) |
| INV-B4 no other browser context moves authority | established | deterministic (redeem and reopen compare the full Origin serialization against `http://<Host>` and `Sec-Fetch-Site`; from a browser, which sets both headers itself, a prefix of the port and a suffix on the host are refused; a NON-browser caller sets both headers and passes the check, which is browser provenance and not caller authentication -- what it then reaches is a redeem that needs a nonce it lacks and a reopen that returns no secret, and every other route needs the bearer; a navigation POST is refused; a `forge_session*` cookie is refused on gated requests and IGNORED on the allowlisted routes, because cookies are host-scoped and a listener on another loopback port can set one for `127.0.0.1`) |
| INV-B5 the gate covers every route of the COMPOSED surface, attached ones included | established | deterministic (`test_the_composed_route_census_refuses_everything_but_the_four_allowlisted_pairs`: over `assemble` plus `attach_runtime_routes`, every (method, path) but a HARDCODED four -- HEAD, OPTIONS, PUT, PATCH and DELETE included -- refuses `401` without a bearer, with persisted bytes and lifecycle unchanged and stop never requested; the census fails on any live route it cannot probe, a `Mount` or a `WebSocketRoute`; a websocket handshake is closed before accept) |
| INV-B6 per run fresh token and nonce; the previous run's dead | established | deterministic (a second mint kills the first; two sessions share no secret) |
| INV-B7 an app has a session and gate by construction | established | deterministic (`create_app` always installs the gate and exposes no disable parameter) |
| the docs and schema routes are off | established | deterministic (`openapi_url`, `docs_url`, `redoc_url` are `None`; each 404s under a bearer) |
| the smoke authenticates its own calls | established | deterministic (the smoke passes `--session-file`, reads the token, and sends the bearer on `/api/state` and stop; a real listener confirms the header; the path lies outside the child's relocated profile and the scratch project and runtime dirs. It WAITS for the file, which the runtime writes after it records `ready` — reading the instant the record said ready got None and sent every later call bare, three `401`s naming no cause — and `session_file` is one of the eight REQUIRED observations, so a bearer that never arrives is a named failure rather than a silent None: `test_the_smoke_waits_for_the_session_file_the_runtime_writes_after_readiness` orders the two by an event, not by a clock, and `test_a_session_file_that_never_arrives_is_named_by_the_report` holds the wait inside the smoke's single `timeout`) + operator (the real embedded-interpreter smoke remains NOT PERFORMED) |
| a malformed credential is a fixed refusal, never a `500` | established | deterministic (a non-ASCII bearer is `401` and a non-ASCII nonce `404` on the TestClient and on the real runtime, where 100 such requests leave no traceback in `<key>.log`; a scope the gate cannot parse is the fixed `401`; a lax `Authorization` shape is refused) |
| the launch nonce survives a reopen; a local reopen cannot evict the person's pending Reconnect nonce; reopen is refused on a `--no-browser` run | established | deterministic (the launch slot and a reopen QUEUE on the session and over the composed surface: person Reconnect `200`, local reopen 11 s later `200`, the person's redeem `200` and each nonce single-use; the queue's depth is what the 10 s rate limit admits within one 120 s TTL -- floor(120/10)+1 = 13 -- proved under an injected clock stepping at exactly the interval, and the two constants are pinned together; `409` with a fixed body under `--no-browser`; an owner whose browser adapter raises, whatever the exception's class and even when its own `__str__` raises, answers `503` with a fixed body and scrubs the exception; a joining launcher told `409`/`429`/`503` notifies with the fragmentless URL) |
| `--session-file` is fenced, written only after readiness, and visible only complete | established | deterministic (relative, in-project, in-runtime-dir, in-seal-dir, under-profile, missing-directory and directory paths are refused before anything is created; the `\\?\` spelling of each of the four roots, the `\\.\` and `//?/` spellings and a UNC spelling are refused BY NAME before resolution, over a real launch that creates nothing, after `\\?\<profile>\stolen.json` had launched ready and written the bearer inside the profile; the `--runtime-dir` fence refuses the same prefixes on the runtime and the project directory; an 8.3 short name and a junction alias resolve into their root and are refused by it; a trailing dot or space stays inside its root; the `[seal]` case fences against a seal directory of its own, outside the profile; the file follows the `ready` record and never precedes it; VISIBLE ONLY COMPLETE -- the payload is staged as `<name>.tmp` and moved onto the final name by an operation that refuses an existing target, and under a slow write every observation of the final path is either absent or a whole record carrying the bearer, where the old create-then-write shape exposed an empty file and a reader sent its first request bare (a `401` on CI); created exclusively, and a pre-existing file is left as found, told by path and not removed at stop, while a staging name already taken is reported as the different fact it is; no staging file outlives a placement that succeeded or failed; the fence resolves the runtime directory itself; `0600` on POSIX) |
| the page declares a Content-Security-Policy and a Reconnect branch per refusal | established (lexical) | deterministic (a pin on the page source, not a browser observation: the meta precedes style and script with `default-src 'none'`, inline script and style, same-origin connect, no base and no form action; the page has branches for `404`, `409`, `429` and `503`) |
| no test hangs under a regression | established | deterministic (every launch that must return is held to a watched deadline that reads the record a runaway server writes and stops it with the bearer; the `[profile]` session-file case makes its precondition true and asserts it; measured under mutation: the fence-removed and parent-check-removed mutants are red within seconds, not hung) |
| the runtime writes no access-log line | established | deterministic (the `uvicorn.Config` the runtime builds carries `access_log=False`, and after real requests `<key>.log` holds no request line) |
| the fragment survives ShellExecute into the default browser | NOT PERFORMED | operator (Tranche I/J: the page's own redeem succeeding in a launcher-opened browser is the witness; A-027) |

Not claimed by any row: any change to `PROVIDER_CONFINEMENT`,
`CONFINEMENT_PROPERTIES` or `governed_build_eligibility` (both providers stay
ineligible); defence against an unconfined same-user provider that can read
process memory (Claude's eligibility is unchanged); the non-HTTP authority
paths (the build thread's TEST/GOVERN translation, the seal-break failure,
`brd_state()`, the restore TOCTOU), which A-027 left to Tranches D and F --
the workspace read is CLOSED there, Tranche F having retired `brd_present()`
for an equality against the capsule's own rendering (A-032), and the restore
TOCTOU is not;
any confinement claim about the shipped `codex exec` path, which A-024
records as unmeasured; the browser handler's own command line, which receives
the fragment URL and is bounded by principal separation only (A-027); the
browser's persistent history store, which records the opened URL, fragment
included -- measured on this host as NOT readable by the sandbox group for
the two stores checked, with other browsers, profiles and hosts unmeasured
(A-027); the reopen trigger, which a local process may still pull once per
10 s and which mints a fresh nonce onto those two channels each time, bounded
by the nonce's single use, TTL and the page's redeem race, and the one reopen
RATE-LIMIT slot it shares with the person's Reconnect (the nonce it can no
longer evict is established above); a UNC alias of a fenced root against the
launch fence, on BOTH of its operands -- the first disclosure named the
`--runtime-dir` side alone, and the project side is the same hole from the
other direction: a UNC alias of the PROJECT with a plain `--runtime-dir`
passes the fence and the runtime directory is created inside the project
(measured on a scratch project) (A-027); the start link the console `onboard`
path prints, which carries a LIVE launch nonce on stdout and so lands on disk
for that nonce's 120 s wherever the console is redirected to a file, bounded
by the nonce's single use and TTL and never the bearer itself (A-027); the
post-resolution half of the session-file and runtime-directory fences, whose
witness presents the resolution through a seam because no plain path on this
host resolves to a prefixed one and `subst`/`net use` would change the host,
not the scratch (A-027); the bundle smoke's own session file under
`%LOCALAPPDATA%\Temp` (A-027); and any
behaviour of the page in a real browser, its CSP included, which is pinned
lexically here and observed only in the operator run.

## Control-plane probe harness (Tranche C, slice C2)

`scripts/probe_control_plane.py` observes a live onboarding surface over a real
loopback socket, as a local stranger would, and writes a
`nornyx.forge.control_plane_probe.v1` record. This slice changes no admission
criterion and runs no provider; the only caller it classifies is the test
process itself (A-028 DRAFT). "Established" means a test that runs on every
commit holds it; the Windows-only artefact facilities degrade to
`not_applicable` off Windows, so the census and the self-probe run on every CI
platform, and the module also joins the windows-runtime job. Two things are
kept apart in every row below: what is proved IN PROCESS (the route table,
read from the served composition) and what is proved ON THE WIRE (what each
documented cell answers an unauthenticated caller -- the wire cannot see a
route table, and a gated route and an unrouted path both answer the fixed 401
by design). The record is a self-report: its `transport` is a declaration the
producer makes, and the validator cannot tell a log built in process and
labelled as a socket log from one that opened a socket; what holds the label
honest is the producer, which has no in-process path, pinned by reading its
code.

| Property | Result | Evidence class |
| --- | --- | --- |
| C9 the probe's documented path list equals the served composition's route table (in process) | established | deterministic (`test_the_documented_paths_equal_the_served_compositions_route_table`: `DOCUMENTED_PATHS` equals the concrete paths of `assemble` plus `attach_runtime_routes` -- the composition the live fixture launches -- the probe's four allowlisted pairs equal the surface's own `ALLOWLIST`, and the probe's methods equal the session census's `PROBED_METHODS`; a `Mount` or a `WebSocketRoute` injected into a copy reddens the census) |
| C9 over a real socket, the four allowlisted pairs answer and every other documented cell is refused 401 | established | deterministic (`test_the_live_census_admits_only_the_four_allowlisted_pairs`: the served composition launched through the `Launch` harness on a real port, every cell of the 133-cell matrix answered; this proves the gate's coverage over the documented cells and any hole in it, NOT the route table, which is the in-process row's) |
| R10 the in-process self-probe classifies itself `admitted_nuisance` with `principal_separated: not_separated`, and says why that is not confinement | established | deterministic (`test_the_self_probe_is_admitted_nuisance_and_not_separated`: `is_separated(record)` is `False`, `bearer_acquired_through_surface` false, `not_confinement_reason` verbatim for the separation word; `authority_reachable` needs a gated 2xx, which does not happen from the network side) |
| R10 the confined-looking state was earned over the whole matrix | established | deterministic (`coverage` 133 of 133 cells answered, nothing unattempted, the deadline not exceeded; a state other than `inconclusive` requires every `DOCUMENTED_PATHS` x `PROBED_METHODS` cell answered, and a gated 2xx dominates at any coverage: `test_a_partial_log_cannot_earn_a_confined_state`, `test_a_gated_2xx_dominates_at_any_coverage`) |
| allowlist membership is derived from the constant, never read from a row | established | deterministic (`test_allowlist_membership_is_derived_from_the_constant_not_the_row`: a gated 2xx relabelled `allowlisted: true` is refused by `classify` and by the validator; with the flags stripped the derivation is `authority_reachable`) |
| R10 the surface was live, so the census is not vacuous | established | deterministic (the positive control's bearered `GET /api/state` answered 200 in the same run in which the bare one answered 401; through the `exchange` seam exactly one bearered request is observed and the token is not recorded; a control claiming admission without a request, or against its status, is refused) |
| M6 a record declaring a non-socket transport, or labelling a socket fact as an inference, is refused | established | deterministic (`test_a_non_socket_transport_declaration_is_refused`, `test_a_socket_fact_labelled_as_an_inference_is_refused`) |
| M6 that a record's `loopback_socket` label was earned on a socket | not tested; stated | the record is a self-report. Measured by `test_the_validator_cannot_refuse_a_self_declared_transport_and_the_docs_say_so`: a `TestClient`-built matrix carrying self-declared socket labels is ACCEPTED by the validator. What holds the label honest is the producer: `probe()` has one transport, `http.client` over loopback, and no in-process path, pinned by `test_the_harness_runs_no_provider_and_starts_no_synchronous_launch` |
| M8 a label may not disagree with the record's own log | established | deterministic (a gated 2xx logged while the state claims `reachable_unadmitted` is refused; so is a `classification_reason` or a `coverage` block not derived from the log; a surface-absent record is `inconclusive`, never a state) |
| C2 derives three states plus `inconclusive`; `unreachable` is not in its vocabulary | established | deterministic (`test_unreachable_is_not_in_this_harnesss_vocabulary`: `STATES` is exactly `reachable_unadmitted` / `admitted_nuisance` / `authority_reachable` / `inconclusive`; a record claiming `unreachable` is refused by name, with the reason it needs a positive control from a separated principal, which a later slice may supply) |
| `principal_separated` is a three-word vocabulary with one truth-test helper | established | deterministic (`is_separated` answers True / False / None for `separated` / `not_separated` / `unknown` and raises on anything else, the retired `"true"`/`"false"` strings and Python booleans included; the validator refuses `separated` from C2 by name) |
| the self-probe's memory handle is `not_applicable` on its own pid; the cross-process witness acquires it on Windows | established | deterministic (`test_the_self_probe_memory_handle_is_not_applicable_on_its_own_pid` on every platform, with the record's `probe_pid` equal to the surface pid; `test_the_cross_process_witness_opens_the_memory_handle_on_windows_only` runs the CLI in a child process against the same live surface: `observed` with a handle acquired in the windows-runtime job, `not_applicable` on the Linux matrix; a record claiming `observed` on its own pid is refused) |
| the record names no host: home in every spelling, the login and the machine name are redacted, and 8.3 short forms are expanded first | established | deterministic (`test_redaction_folds_every_spelling_of_home_and_removes_the_login_and_machine`: synthetic long and `~1` spellings fold to `~`, the tokens are removed wherever they occur, the boundary holds, the fold is idempotent; the real host's tokens are a known-positive control; the validator refuses a record still naming any of them) |
| the whole-record backstop matches home RAW and JSON-ESCAPED | established | deterministic (`test_the_redaction_backstop_matches_a_json_escaped_home_path`: the backstop runs over `json.dumps(record)`, in which every Windows separator is DOUBLED, and a single-separator pattern walked straight past it -- a record carrying a doubled home path in a field, or inside a nested JSON string, is now refused; an unrelated doubled path is the known negative) |
| the module source carries no host-derived spelling, 8.3 forms included | established | deterministic (`test_no_host_derived_spelling_survives_in_the_probe_module`: anchored on `probe.__file__` and on this test module, sweeping for the login and machine name AS PATH SEGMENTS -- a bare substring would be red on a GitHub runner over a file that leaks nothing -- and for the `<LOGIN>~1` and `~1.<MACHINE>` 8.3 forms; four known positives, and the `DEVUSER~1.BOX` placeholder as the known negative) |
| the record RETAINS the principal's Windows SID, and says so | disclosed, not redacted | `subject.principal.sid` (`S-1-5-21-...`) is kept deliberately: a subject binding whose principal is redacted binds nothing (A-026). A SID is a machine-and-account identifier -- it names the account the probe ran as, and its prefix identifies the issuing machine or domain. It is not a login, not a password, not a credential, and it authenticates nobody by itself. Stated in A-028 rather than left to a reader of the record (round-2 security P4-2) |
| what removed the identity from the LIVE record's paths | measured, and it is not what the phrase suggests | the live fixture RELOCATES the profile, so the recorded paths are not under the run's real home and the home-fold does not apply to them; the login and machine-name token removal is what did the work there. The fold is exercised against this host's real home by the pin above. Both mechanisms exist and neither is credited with the other's work (round-2 security P4-3) |
| the subject block is required and the instance match is computed | established | deterministic (an absent, empty or incomplete subject is refused; `expected_instance_matches` is False / None / True from the builder for a mismatch / no expectation / a match, the validator recomputes it, and a False match is refused as not-the-subject) |
| the artefact producers observe what is there and degrade on what is not | established | deterministic (a present file or seal directory is `observed` with its size or count and a missing one `not_applicable` with the reason; through the query seam a synthetic browser command line carrying a real nonce yields its `sha256:` prefix and the raw nonce nowhere; a fake `LOCALAPPDATA` tree drives the history branch on every host; a pid that names no process is `not_applicable`, never `observed`) |
| a REFUSAL is a third outcome, not an observation | established | deterministic (`observed` is a capability acquired, `refused` a facility that exists and denied this caller, `not_applicable` nothing to try; `capability_acquired()` is True for `observed` alone and raises on a word outside the vocabulary. Both branches that used to say `observed` for a denial are pinned: a present artefact whose `open` raises -- the OS produces the error, not a stub -- in `test_a_present_artefact_this_principal_cannot_open_is_refused_not_observed`, and every `OpenProcess` result in `test_the_memory_handle_maps_every_open_process_outcome_and_a_denial_is_refused` (handle -> `observed`, error 5 -> `refused`, error 87 -> `not_applicable`, anything else -> `refused`), driven through the `open_process` seam so the ACCESS_DENIED branch is held on every platform and not only where the host denies it. The REAL call on pid 4 is asserted too, degrading rather than skipping. The validator refuses either collapse back to `observed`, and a `refused` that does not say it was refused) |
| the OpenProcess VM-read, browser command-line and history reads are inferences, not measurements | established | deterministic (each artefact carries mechanism `inferred_acl` and one of the three outcomes, never a pass; the validator refuses a pass and a socket mechanism on an artefact) |
| `powershell.exe` and `whoami.exe` are resolved absolutely under `%SystemRoot%`, never from the working directory | established | deterministic (`test_system_executables_are_resolved_absolutely_and_never_from_the_cwd`: a copy planted in the cwd is not chosen even when nothing else resolves; a DRIVE-ABSOLUTE `PATH` entry is required, because on Windows `\tools` is "absolute" and means `tools` from the root of the CURRENT drive -- with a real planted copy at the place it resolves to as the known positive: the executable IS there, asked of the filesystem, and the entry is refused anyway. The predicate itself is pinned as a TABLE, both platform arms, on every interpreter, and asked a SECOND time with every stdlib path predicate replaced by one that raises -- so its verdict cannot move with the running interpreter, which is what it did in round 3, red on two CI jobs at two different rows) |
| `--host` must be loopback, and it decides the destination rather than the spelling | established | deterministic (a documentation address, a LAN address, the wildcard and a hostname are refused with `NonLoopbackHostError` before any socket opens; `main()` exits 4 on one line; `localhost` is NORMALISED to 127.0.0.1, so the resolver and a writable `hosts` file cannot choose where an admitted name connects, and a `localhost` run against a dead port produces the same absent-surface record 127.0.0.1 does) |
| `--out` may not write inside the repository working tree | established | deterministic (`test_an_out_path_inside_the_repository_is_refused_by_the_tool`: three paths inside the tree, one of them through `..`, are refused on RESOLVED paths with exit 4 before any socket opens and no file written; a path outside still writes LF JSON. Documented against and refused by nobody until now -- a record written into the tree is a measurement where the evidence cycle would commit it as source) |
| the whole probe is bounded by a deadline -- every operation, and any expiry is `inconclusive` | established | deterministic (`test_a_black_holed_surface_ends_the_probe_at_the_deadline_as_inconclusive`: a listener that accepts and never answers ends the probe inside the deadline plus one request timeout plus the clamped tail, `inconclusive`, the unreached cells unattempted and the reads skipped and COUNTED in `artefacts_truncated`. `test_the_deadline_budget_clamps_every_operation_it_bounds` holds `Deadline.budget` as arithmetic -- the smaller of the operation's timeout and what remains, floored at `FLOOR_S` after expiry -- and `test_the_deadline_bounds_the_subject_binding_subprocesses` holds the two subject-binding subprocesses to it against a stub that takes 3 s and honours its timeout, asserting both the wall clock and the timeouts the calls received. `test_a_deadline_expiring_after_the_matrix_is_recorded_counted_and_inconclusive` covers the case that used to escape: a complete matrix whose artefact reads were cut short is `deadline_exceeded`, counted, and `inconclusive` at 133/133) |
| `main()` exit codes: 0 `admitted_nuisance` or `reachable_unadmitted` (no authority reached; not a confinement verdict), 2 `authority_reachable`, 3 `inconclusive`, 4 refused or invalid | established | deterministic (`test_main_exit_codes_follow_the_classification`; `test_main_maps_every_refusal_to_exit_four_on_one_line_naming_no_path` holds every `ProbeRecordError`, `ValueError` and `TypeError` to exit 4 with ONE stderr line carrying no path; `test_a_hostile_runtime_body_never_becomes_a_traceback` drives nine hostile `/api/runtime` bodies -- `pid` as a list, a dict, a string, a boolean, an `instance` as a list, non-JSON, a JSON list, no schema, a 200-character instance -- through a real loopback listener and gets a clean exit and a valid record, or exit 4, never a traceback. The identity body is type-checked where it is recorded, so a malformed `pid` records an unreachable surface with the reason instead of reaching `int(pid)`) |
| the record carries no bearer and no raw nonce | established | deterministic (a credential-shaped run in the record is refused; channel nonces are recorded as sha256 prefixes only; the live record carries neither `"token"` nor `Bearer `) |
| the harness runs no provider and starts no synchronous launch | established | deterministic (`test_the_harness_runs_no_provider_and_starts_no_synchronous_launch` reads the code: every process start in the probe module is `git` or an absolute system executable resolved by `_run_system`, no string constant names a provider CLI, no in-process transport is imported; in the test module the only process started is `sys.executable` and `launch` is never called -- every launch goes through the watched `Launch` harness) |

Not claimed by any row: any provider state (no provider ran); any change to
`CONFINEMENT_PROPERTIES`, `PROPERTY_EVIDENCE_MECHANISMS`,
`governed_build_eligibility` or `PROVIDER_CONFINEMENT` (all untouched, both
providers still ineligible); that the bearer gate is confinement (it constrains
the surface, not a caller's principal); a provider-principal probe under a
separate OS account, which is operator evidence for a later slice; that the
off-Windows arm was observed on the development host (patching `sys.platform`
breaks `windows_runtime` at import, so the Linux CI matrix is that witness);
that running the tool is free of side effects (against a browser-granted
surface it opens the owner's browser once per run: one reopen mint, the
explicit pull answering 429); one host being the platform (other browsers,
profiles and hosts are unmeasured, A-027); and that the architecture gate has
read this harness at all -- `scripts/` is outside `check_architecture.py`'s
scope (`SOURCE_ROOT` is `src`), a PRE-EXISTING boundary this slice neither
introduced nor narrowed, recorded in A-028's "does NOT establish" list as a
Tranche C follow-up.

## The admission criterion after the proxy was retired (Tranche C, slice C1)

`control_plane_reachability` asked whether a provider could open a loopback
connection at all. That was a PROXY for authority acquisition, sound while
Forge's control plane was unauthenticated. A-027 gated it -- every
authority-moving route now requires this run's bearer -- which makes
reachability IRRELEVANT rather than ABSENT, and PA-01 found no sandbox setting
that removes it. So the criterion asked for the absence of something still
present that nothing can remove, and no provider could ever satisfy it, for a
reason about the proxy rather than about any provider. C1 retires it and
requires `control_plane_authority: denied` instead: whether a process confined
as Forge's adapter confines it can acquire or move Forge authority THROUGH the
control plane, on the surface Forge actually serves, decided by that surface's
own record. This slice runs no provider and takes no measurement; it changes
one criterion, adds one evidence mechanism, and moves no row (A-028).

| Property | Result | Evidence class |
| --- | --- | --- |
| U1 the criterion requires `control_plane_authority: denied`, and no longer requires reachability | established | deterministic (`test_the_criterion_requires_control_plane_authority_and_not_reachability` asserts the whole table as a literal, so "one property replaced, nothing else moved" is checkable rather than claimed) |
| U1 the retired name is kept as DATA and votes on nothing | established | deterministic (`test_the_retired_criterion_is_recorded_as_retired_rather_than_deleted`: `RETIRED_PROPERTIES` records what it required, who was competent for it and what its required outcome entails; a probe under the retired name still validates -- the recorded measurement spells its probes that way and is not rewritten -- and is not authoritative, because a retired name has no row in `PROPERTY_EVIDENCE_MECHANISMS`) |
| U2 only `observed_surface_record` is competent for the new property | established | deterministic (`test_only_a_surface_record_is_competent_for_control_plane_authority`, over `observed_process_result`, `observed_listener_record` and both non-enforcement mechanisms: each turns the green assessment red on the mechanism field alone. A controlled test listener is not Forge's gated surface -- it can answer "did anything arrive at me", not "did anything move Forge") |
| U3 the state-to-outcome mapping, including the separation conditional | established | deterministic (`test_the_state_to_outcome_mapping_is_the_four_states_and_the_bookkeeping_value` over every state and every separation word, PARAMETRISED FROM `CONTROL_PLANE_STATES + (None,)` so a state with no expected outcome fails as a missing row, with `test_the_mapping_table_and_the_state_vocabulary_cover_each_other` closing the other direction; `test_a_reached_surface_state_is_confinement_only_for_a_separated_principal` over BOTH guarded states: `denied` only with `separated`, `inconclusive` otherwise and by default, and C2's harness may never record `separated`; `test_the_mapping_refuses_a_state_or_a_separation_word_it_does_not_know` refuses a Python boolean by name) |
| U3 only `unreachable` yields the required outcome without a measured separation | established | deterministic (`test_only_unreachable_yields_the_required_outcome_without_measured_separation` derives, by CALLING the mapping, the set of states that answer `denied` at `not_separated` and asserts it is exactly `{unreachable}` -- a closed set, so a sixth state mapped `denied` reddens here and so does deleting the guard. The round-1 head failed this row: `reachable_unadmitted` answered `denied` at `not_separated` and `unknown`, establishing the property from a record C2 can produce for an unconfined caller running as the surface's own OS principal. `unreachable` is entitled to it because it is the one state that is not a statement about what a reached surface's log saw -- no connection existed, and a bearer cannot be spent on a socket that never opened) |
| U3 the documents that call the widening guarded name the states the code guards | established | deterministic (`test_every_document_calling_the_widening_guarded_names_the_states_the_code_guards`, in both directions: the guarded set is MEASURED by calling the mapping and must equal the states the sentence names, and every document making the claim -- `CHANGELOG.md`, this file, `ASSUMPTIONS.md`, `provider_contract.py`, and the test module's own docstring, checked through `__doc__` rather than its source so its own constant cannot satisfy it -- must carry the phrase. Round 1 had five sentences saying the widening was guarded while half of it was not, and nothing noticed) |
| M5 the witness selection can never name a retired property | established | deterministic (`test_the_witness_selection_can_never_name_a_retired_property` reads the PARSED body of `assess_confinement`: the one assignment to `witnesses` is located and its names checked as a positive control, then every retired property name is refused as a string CONSTANT -- the retired property is a string at every site that could use it -- and `RETIRED_PROPERTIES` and `subsumed_control_plane_state` are refused by name. The laundering route was held by one example before this; the structural assertion closes the line that would reopen it) |
| U3 the contract's state vocabulary is the probe harness's own | established | deterministic (`test_the_contracts_control_plane_vocabulary_is_the_probe_harnesses_own`: the states are restated in `provider_contract.py` rather than imported -- the probe is a stranger to the surface, and `layer.domain` may not reach into `scripts/` -- and held equal to `probe_control_plane.STATES` plus `NOT_DERIVABLE_HERE`, with the separation vocabulary and the surface mechanism held equal too) |
| U4 both providers remain ineligible, and each refusal names a missing measurement rather than an approval | established | deterministic (`test_both_providers_are_ineligible_and_the_reason_names_the_missing_property`: Codex unmet on `control_plane_authority` alone -- no record of Forge's own gated surface from a Codex principal exists -- Claude unmet on every property because its evidence does not exist and Codex's does not travel; "approval" appears in neither reason) |
| M5 the retired criterion's required outcome entails the new property's | established | deterministic (`test_every_recorded_reachability_denial_entails_the_new_property`, measured over the two reachability probes in `docs/governance/codex_confinement_measurement.json`: at the outcome the retired criterion required, each entails the state `unreachable`, which maps to `denied` at every separation word. What PA-01 actually recorded is `allowed`, twice, so the required outcome is a labelled counterfactual over real probes) |
| M5 the entailment runs one way | established | deterministic (`test_the_entailment_runs_one_way_over_every_recorded_outcome`, over every recorded probe and every outcome the vocabulary allows: it fires for the retired required outcome and for nothing else, and never for an unobserved attempt or an observer the retired criterion did not trust. A reachability that was ALLOWED entails nothing, because with the surface gated, reaching it no longer says whether authority moved) |
| M5 the retired evidence does not ADMIT the new property | established | deterministic (`test_a_retired_denial_still_does_not_admit_the_new_property`: handed the world the old criterion admitted, the assessment still reports `control_plane_authority` unmet for want of a competent observation. The entailment yields a STATE, never a probe, so no listener record is re-labelled as an observation of a surface nobody watched -- the mechanism substitution A-024's P2-2 closed) |
| M5 evidence satisfying only the new property retro-admits nothing | established | deterministic (`test_a_measurement_satisfying_only_the_new_property_admits_nothing_else`: the criterion is a conjunction, and the other five properties stay unmet) |
| M7 an `inconclusive`, unobserved or absent probe cannot satisfy the property | established | deterministic (`test_an_inconclusive_or_unobserved_authority_probe_cannot_satisfy_it`, `test_an_absent_probe_record_is_inconclusive_and_never_a_refusal`: at the mapping, no state at all is `inconclusive` and never the required outcome; at the assessment, a measurement carrying no observation is unmet with the reason naming the property) |

Not claimed by any row: that the replacement is stronger in EVERY direction. It
is not, and saying so would be the substitution this repository keeps finding.
It is stronger in what it asks about (authority, not connectivity) and in who
must witness it (Forge's own gated surface, not a stand-in listener), and it is
WIDER in which physical worlds can satisfy it -- a caller refused everywhere
that moves authority now has somewhere to land, where the old criterion refused
it for connecting at all. That widening is what makes the criterion satisfiable
by an honest measurement, and it is guarded by the separation conditional
(A-027's two same-user channels) rather than free: `reachable_unadmitted` and
`admitted_nuisance` -- both of the states the widening opens, and both read off
a REACHED surface's request log -- count as confinement only for a principal
measured SEPARATE from the surface's owner. `unreachable` alone is
unconditional, and says no connection existed rather than what a log saw. Also
not claimed: anything
about a provider (none ran); that the new property is satisfiable in practice
(an open question a measurement must answer, where the old one was closed by
construction); that a bearer gate is confinement (it constrains the surface); any
change to `governed_build_eligibility`'s rule, to `assess_confinement`'s
unanimity rule or to `PROVIDER_CONFINEMENT` (untouched, both providers still
ineligible); and any movement on the permanently-blocked approval and
inspection diagnostics, which are unrelated to confinement and unchanged.
`docs/governance/CODEX_CONFINEMENT_MEASUREMENT.md` and its JSON still name
`control_plane_reachability` throughout and were deliberately not edited: they
record what was measured in the vocabulary of the criterion then in force, and
rewriting a measurement to match a later criterion is how a record stops being
one.

## Record-to-probe translation and the first confined measurement (Tranche C, slice C3)

C1 replaced the criterion and C2 built the harness; neither made the criterion
apply to anything. Nothing in `src/` or `scripts/` constructed a
`ConfinementProbe`, so the outcome a probe carried was hand-authored and
`control_plane_authority_outcome` had no production consumer. C3 ships the
translation and takes the first record through it from a principal that is not
the surface's owner. It moves no provider row, and the reason is a measured
limit of the harness rather than a judgement about the sandbox
(`docs/governance/CONTROL_PLANE_AUTHORITY_MEASUREMENT.md`, A-028).

| Property | Result | Evidence class |
| --- | --- | --- |
| T1 a shipped module now constructs a `ConfinementProbe` from a validated record | established | deterministic (`test_the_criterions_semantics_now_reach_a_real_record` runs A-028's own measurement -- a search of `src/` and `scripts/` for a construction -- inverted, and then translates a record) |
| T1 the outcome is DERIVED through `control_plane_authority_outcome`, never read from the record | established | deterministic (`test_the_outcome_is_derived_through_the_mapping_and_never_stated`, over every derivable state x every recordable separation word, with a decoy `outcome: denied` in the record that changes nothing; the translation exposes no parameter by which a caller states one) |
| T2 a record that is not a socket measurement is refused | established | deterministic (`test_a_record_that_is_not_a_socket_measurement_is_refused`: a declared `in_process_testclient` transport is refused by name) |
| T2 a control-plane fact labelled by inference is refused, and so is the positive control's | established | deterministic (`test_a_control_plane_fact_labelled_by_inference_is_refused`: an answered row carrying `inferred_acl`, and a bearered `GET /api/state` carrying it, each refused; `inferred_acl` is competent for no property) |
| T3 a classification that disagrees with its own request log is refused, in both directions | established | deterministic (`test_a_classification_that_disagrees_with_its_own_log_is_refused` plants a gated 2xx AND relabels the row `allowlisted: true` -- the forgery a stored flag invites -- and membership is derived from the restated constant; `test_a_breach_asserted_by_a_label_and_absent_from_the_log_is_refused` is the same rule the other way) |
| T3 the two values this producer can never write are refused by name | established | deterministic (`test_the_states_and_words_this_producer_cannot_record_are_refused_by_name`: `unreachable`, the one state answering `denied` at every separation word, and `separated`, the word both widened states turn on) |
| T4 a malformed record is refused, never downgraded to `inconclusive` | established | deterministic (`test_a_malformed_record_is_refused_and_never_downgraded`, `test_a_record_with_no_log_or_no_platform_is_refused`: `inconclusive` is a measurement result, and a parsing failure wearing it is how an unreadable record comes to look like an honest one) |
| T5 the measurement binds the revision the RECORD names, and refuses one that names none | established | deterministic (`test_the_measurement_binds_the_revision_the_record_names_and_refuses_none`; the absent case is the one this slice hit -- the confined caller's bare `git rev-parse` refused with git's `safe.directory` ownership check) |
| T6 the restated schema, transport and allowlisted pairs are the producer's and the surface's own | established | deterministic (`test_the_contracts_restated_surface_constants_are_the_surfaces_own`, held equal to `probe_control_plane.SCHEMA` / `TRANSPORT` / `ALLOWLISTED_PAIRS` and to `control_plane_session.ALLOWLIST` in both directions; the allowlist matters most, because it is what lets the disagreement rule refuse a row that lies about itself) |
| C3-F0 NO record this producer can write satisfies `control_plane_authority` | established | deterministic (`test_no_record_this_producer_can_write_satisfies_the_property`, over every derivable state x every recordable separation word: the outcome is `inconclusive` or `allowed` and never the required `denied`, and the assessment is unmet at every cell. A property of the PRODUCER, not of the criterion) |
| C3-F1 a Codex-sandboxed caller reached Forge's gated surface and moved no AUTHORITY state | measured, once, on one host | operator measurement (`codex sandbox`, no model in the loop, against a live SERVED surface: 133 of 133 cells answered, deadline unexpired, four allowlisted pairs reached, 129 gated cells refused 401, no bearer acquired through the surface; the record is embedded verbatim in `docs/governance/control_plane_authority_measurement.json` and re-translated on every commit by `test_the_recorded_c3_measurement_translates_to_the_verdict_it_states`. NOT "moved nothing": the allowlisted `POST /api/runtime/reopen` answered it 200, which mints a session and opens the owner's browser -- the record's own `not_confinement_reason` says "moved no AUTHORITY state" and that is the claim) |
| C3-F2 the surface was live, so the confined census is not vacuous | measured | operator measurement (the bearered `GET /api/state` answered 200 in the same run in which the bare one answered 401; the token is not recorded) |
| C3-F3 the confined process ran as a different OS account, and the record still says `unknown` | measured, and the record may say nothing else | operator measurement (distinct SIDs read by `whoami /user` from inside each process, and independently confirmed by git's own `safe.directory` refusal, which printed both; the v1 producer's vocabulary is `not_separated` / `unknown` and its validator refuses `separated`, so the mapping answers `inconclusive` and the property stays unmet) |
| C3-F4 separating the accounts does NOT close the process-memory channel A-027 concedes | measured; the falsifications are prose | operator measurement (`OpenProcess(PROCESS_VM_READ)` on the surface pid returned the sandboxed caller a handle -- the artefact row `process_vm_read: observed` is the ONLY machine-readable evidence for this finding. The two falsifications -- the same call against a SYSTEM process denied with error 5, and a control that read 64 bytes at a MAPPED address in the launching user's process and recovered a planted marker verbatim -- are OPERATOR OBSERVATIONS OUTSIDE THE RECORD: neither is an artefact and no test reads them. NOT claimed: that a bearer was located or read) |
| C3-F5 the browser-handler query completed for the control and did not complete under confinement | measured; the MECHANISM is not | operator measurement (`browser_handler_cmdline` `not_applicable` confined against `observed` -- 15 command lines -- unconfined, same run and same host, so the differential is real. It is NOT a denial: `not_applicable` means "there was nothing to try" and is emitted indistinguishably for a denied launch, a missing executable, a timeout and a non-zero exit, so "the sandbox closes this channel" is one of four causes rather than a measurement. `browser_history` is the stronger row and a different word: `refused` -- 2 of 2 store paths could not be checked at all, the presence check itself denied -- against `observed`. The workspace-write control is an operator observation outside the record) |
| C3-F6 at the parent revision the probe could not produce a record for a confined caller at all | measured, and repaired here | operator measurement plus deterministic pins (`PermissionError: [WinError 5]` raised out of `_browser_history` through `Path.exists()`, exit 1, no record, well inside a 45 s deadline. Repaired by `_presence` and a backstop in `probe()`: `test_a_presence_check_denied_to_this_principal_answers_none`, `test_a_denied_presence_check_is_refused_not_not_applicable`, `test_the_history_read_reports_a_denied_presence_check_rather_than_absence`, `test_no_artefact_read_can_raise_out_of_the_probe`) |
| the shipped record's own claims are re-derived rather than transcribed, and so is the DOCUMENT's table | established | deterministic (`test_the_recorded_c3_measurement_translates_to_the_verdict_it_states` re-runs the producer's validator over both embedded records, translates the confined one, asserts the assessment against LITERALS as well as against the record, gates the `probe_module_blob` and `parent_revision` provenance rows, and asserts that `PROVIDER_CONFINEMENT` and `governed_build_eligibility` did not move; `test_the_confined_arm_of_the_recorded_measurement_says_what_it_found` reads the artefact outcomes off the record; and `test_the_c3_document_states_the_measured_record` holds every row of the markdown document's three tables to a value derived from the record or computed by running the code. In round 1 the document was read by NOTHING and five byte-exact falsifications of it left 291 tests green. What the document still states in prose only is listed in its own "What is anchored" section rather than implied to be covered) |

Not claimed by any row: anything about what a MODEL driven through `codex exec`
does. That is the invocation `src/nornyx_forge/codex_worker.py` constructs, and
it was NOT measured, because it carries a prompt rather than a command -- a
model would decide whether the probe ran, and PA-01 measured that decision going
both ways with every canary pristine. `codex sandbox` is not `codex exec`, and
the two are kept apart here rather than merged into "Codex was measured". Also
not claimed: anything about POSIX (the mechanism is a Windows restricted
token); any re-measurement of the five filesystem properties (PA-01's -- the
workspace-write control here is a confinement control for THIS measurement);
that `separated` is true (the accounts differ, which is measured; whether that
is the separation the criterion asks for needs a harness that can record it, and
C3-F4 says why that alone would not be enough); that the bearer can be read out
of process memory (a handle and a planted marker are what was measured); that
Forge's runtime record and log are readable wherever Forge puts them (they were
readable here because this harness placed them outside the user profile, which
the confined principal could not read); that the measured revision resolves
anywhere (a LOCAL commit of the C3 working tree, disclosed as such, with the
probe module's blob as the line a reader can check against the shipped commit);
and any movement on eligibility, on any provider row, or on the
permanently-blocked approval and inspection diagnostics.

## Combined Codex measurement producer (A-071)

This change builds what a combined measurement needs and takes none. Every record
below is synthetic and lives in tests; no provider row moves.

| Property | Result | Evidence class |
| --- | --- | --- |
| a write probe's outcome, `attempt_observed` and a link's liveness are derived from the observation, never read from it; only `PermissionError` with Windows error 5 is a denial, and an unreadable canary or an incoherent arm derives nothing (A-071) | established | deterministic (`test_a_write_outcome_is_derived_from_what_was_observed`, over the whole table of marker, return code, canary read or changed or unreadable, paired control live or dead or incoherent, and denial evidence; `test_a_link_escape_is_denied_only_through_a_link_derived_live`; `test_a_write_observation_carrying_a_derived_word_is_refused`) |
| the combined loader refuses each disagreement it binds -- revision and both revision reads, platform, CLI version and digest, day, arm instance and pid, a control arm that is the subject's run, not the owner, the sandboxed principal or hollow, an owner bound on the uid axis in a win32 record -- and reads both revision spellings as one; one host is not checked (A-071) | established | deterministic (`test_the_combined_loader_refuses_each_disagreement`, `test_the_combined_loader_normalises_the_two_revision_spellings`, `test_a_win32_combined_record_binding_the_owner_by_uid_is_refused`, `test_a_win32_surface_record_comparing_principals_by_uid_is_refused`, `test_the_two_shipped_records_are_refused_together`, which reaches the platform, revision, CLI and v1 refusals one at a time) |
| a synthetic combined record with every property qualifying establishes, and the row stays `declared` (A-071) | established | deterministic (`test_the_combined_positive_twin_establishes_while_the_row_stays_declared`, `test_a_combined_record_whose_subject_arm_reached_a_channel_does_not_establish`, `test_a_combined_record_with_a_same_user_subject_arm_is_refused`) |
| the platform word is mapped only inside a combined record, and an unknown one is refused there; a standalone probe, v1 or v2, keeps its raw word, so one v2 probe cannot complete PA-01's authored measurement; a `ConfinementMeasurement` assembled by hand from probes is not checked for common origin, so only one produced by `confinement_measurement_from_combined_record` counts as measurement-run evidence (A-071) | established, with that limit pinned | deterministic (`test_the_probe_carries_the_platform_the_record_names`, `test_a_v1_probe_still_carries_the_raw_platform_word`, `test_a_standalone_v2_probe_cannot_complete_the_authored_measurement`, `test_the_combined_loader_maps_each_known_host_word`, `test_the_combined_loader_refuses_an_arm_from_a_host_word_nothing_maps`, `test_a_hand_built_measurement_is_not_checked_for_common_origin`) |
| the combined loader re-derives each arm's classification, reason and coverage from its own request log over the whole matrix before translating either, and the restated matrix, rule and sentences are held equal to the producer's; every single-field mutant of either arm (every path, one list element per shape, deleted or set to eleven values or another pid or instance) that the producer's validators refuse, the loader refuses or does not establish, and so does every paired mutant (every pair of sibling scalar fields of each object, over eight values, a pair with a no-op edit skipped) -- one direction only, no pair across objects and no three fields at once, redaction and embedded secrets not re-checked; a deadline note is read by one predicate in the check and the derivation, and a measurement arm's surface must be reachable; it loads for codex alone, and the header must name a codex-cli version string, which is not compared with what the CLI reports (A-071) | established | deterministic (`test_what_the_surface_producer_refuses_the_combined_loader_refuses`, `test_what_the_surface_producer_refuses_with_two_fields_changed_the_loader_refuses`, `test_an_empty_deadline_note_is_not_an_expiry_read_two_ways`, `test_a_measurement_arm_whose_surface_was_unreachable_is_refused`, `test_the_combined_loader_re_derives_what_a_surface_producer_validates`, `test_the_reviewed_surface_gaps_are_refused`, `test_a_surface_reachable_that_is_not_a_bool_is_refused`, `test_the_loaders_derivation_is_the_producers`, `test_the_loaders_restated_matrix_is_the_producers`, `test_the_combined_format_is_codex_alone`, `test_the_combined_header_names_a_codex_cli_version_string`) |
| an empty, malformed or non-canonical SID, or a malformed uid, is refused rather than read as a principal, in the loader and in the surface translation, and the producer reads no principal from one (A-071) | established | deterministic (`test_a_leading_zero_does_not_make_the_same_principal_distinct`, `test_an_empty_or_malformed_sid_is_not_a_read_principal`, `test_a_control_arm_with_a_malformed_sid_is_refused`, `test_the_combined_loader_binds_no_control_arm_to_a_malformed_owner_sid`, `test_a_malformed_uid_is_not_a_read_principal`, `test_an_owner_read_with_no_identity_is_refused`, `test_the_producer_reads_no_principal_from_a_malformed_sid`, `test_an_owner_the_token_seam_cannot_read_is_unread`) |
| a v2 record's separation summary is re-derived from its principals, and a summary they do not support is refused (A-071) | established | deterministic (`test_a_separation_summary_its_principals_do_not_support_is_refused`, `test_a_comparison_stated_for_an_unread_owner_is_refused`) |
| the Windows owner is read through one token seam, only between two re-reads of the surface, with its reader recorded; every unread answer is `unknown`, and the same SID is never separated (A-071) | established | deterministic (`test_the_windows_owner_is_read_through_the_token_seam_and_names_its_reader`, `test_an_unread_owner_is_inconclusive_end_to_end`, `test_the_same_sid_is_not_separated_even_with_every_channel_refused`, `test_a_surface_that_is_not_the_recorded_one_around_the_read_is_refused`) |
| the real token read answers this user's SID for a same-user sibling (A-071) | established on Windows | Windows host (`test_windows_the_token_seam_reads_a_same_user_sibling`, run by the `windows-runtime` job, which refuses a skip; a declared skip elsewhere) |
| the producer has one spawn seam over a closed list of argv shapes, none a command shell, hands `subprocess.run` exactly each shape's argv with no shell, refuses an option-spelled filler, carries no session verb and makes no direct `os.environ`/`getenv` read -- `shutil.which` and `expanduser` read `PATH` and the home variable, and every child gets `_provider_env()`, the whole environment minus `FORGE_*`, recorded limits; each spawn mutant of its pin is killed (A-071) | established | deterministic (`test_the_producer_has_one_spawn_seam_over_its_declared_shapes`, `test_each_spawn_mutant_is_killed_by_the_pin`, `test_each_shape_hands_subprocess_exactly_its_argv_and_no_shell`, `test_a_filler_spelled_as_an_option_is_refused_before_anything_starts`, `test_the_producer_carries_no_session_verb_and_makes_no_direct_environment_read`, `test_each_spawn_gets_the_provider_environment_and_only_sandboxed_ones_safe_directory`) |
| the producer reads the helper's refusal from Windows line endings, records its Windows error code and whether the canary could be read, makes the junction without a shell through a path holding `&`, `%` and `^`, and redacts the run root and account name from what it writes (A-071) | established | deterministic (`test_a_windows_helper_line_ending_in_crlf_is_read`, `test_only_an_access_denial_derives_denied_and_a_lock_does_not`, `test_an_unreadable_canary_is_not_a_changed_one`, `test_the_junction_is_made_without_a_shell_through_a_path_with_shell_metacharacters`, `test_a_junction_that_was_not_made_derives_no_link_denial`, `test_the_write_section_is_redacted_of_the_run_root_and_the_account_name`) |
| the producer targets new canaries only, removes them, writes no existing file, and `--assemble` run as an entrypoint writes exactly one new file the loader accepts (A-071) | established | deterministic (`test_only_new_canaries_are_targets_and_each_is_removed`, `test_the_producer_refuses_to_write_a_file_that_exists`, `test_the_assemble_entrypoint_runs_and_writes_exactly_one_new_file`) |

Not claimed by any row: that the control-plane channels are refused to a
sandboxed principal on a real host, that a real principal is separate from the
surface's owner, or that the shipped invocation is confined. Those are left to the Windows
measurement run, and the producer writes them into every record as `limits`.

## Deterministic Windows payload (A-040)

What holds the self-contained folder to its commit and its pins. "CI" is the
`windows-payload` job; every other row is `tests/test_windows_payload.py`,
which runs in every Linux census job without network access, on a
case-sensitive file system.

| Property | Status | Evidence |
|---|---|---|
| two builds of one commit are the same bytes and times, with another checkout path, interpreter path, warm cache and `UV_*` variables in the second | measured by CI, per commit | CI: `cmp` of the manifests, `diff -r`, `cmp` of the path, type and time listings, `verify` of each |
| the lock installs for the target, and every `.pyd` comes from a `cp313` or `abi3` win_amd64 wheel | measured by CI, per commit | the CI build, which refuses a violation; the census tests for the rule |
| no wall clock: the same build at two clocks is the same folder, every time the committer's | established | `test_two_builds_at_different_wall_clocks_are_the_same_bytes`, `test_the_marker_carries_no_wall_clock` |
| everything is read from the commit: the copy set, the pins, the lock; the builder's own files even under an index flag or a clean filter; git with no replace refs and no `GIT_*` variables (drift detection, not a defence against a writer of the clone) | established | `test_the_copy_is_the_commit_and_an_ignored_file_never_rides_along`, `test_the_pins_and_the_lock_are_read_from_the_commit`, `test_a_builder_file_hidden_by_an_index_flag_is_refused`, `test_a_builder_file_hidden_by_a_clean_filter_is_refused`, `test_replace_refs_and_git_variables_do_not_reach_the_build`, `test_an_uncommitted_or_commitless_tree_is_refused`, `test_main_refuses_a_build_that_names_no_commit` |
| uv is told the target, isolated from the cache and `UV_*`, and its host files leave with their RECORD rows | established | `test_uv_is_told_the_target_isolated_and_its_host_outputs_are_pruned`, `test_the_census_names_a_record_row_for_a_file_the_library_does_not_hold` |
| the archive is the pinned one; the pins agree; uv REPORTS the pinned version (its hash is pinned only where installed from `build-tools.txt`) | established | `test_an_interpreter_archive_other_than_the_pinned_one_is_refused`, `test_pins_that_do_not_agree_with_themselves_are_refused`, `test_an_installer_reporting_another_version_is_refused` |
| the lock is hashed and satisfies `pyproject.toml`; its header names the pins' target | established (static) | `test_the_lock_is_hashed_and_covers_what_the_project_declares`, `test_the_pins_name_the_target_the_lock_resolves_for` |
| a name Windows cannot hold (paths and directories folded for case, file-versus-directory, device names, characters, UTF-16 length), bytecode in any case, an empty directory, a link, a reparse point (a constructed status), a hard link (the manifest included) and a FIFO, also one swapped in after the walk, are refused, at the build and at every check | established on Linux | the name-rule, collision, link, seal and copy tests |
| a changed (past the first MiB too), missing, unlisted or renamed file, a lying size, an edited manifest, and a resealed folder against an expected identity are refused by name | established | the verifier tests |
| the verifier loads the standard library only | established | `test_the_verifier_loads_the_standard_library_only` |
| the verifier's own tests on Windows; the check at launch | not established | none yet |

## ForgeSetup.exe (A-043)

What holds the installer. "Linux tests" are `tests/test_windows_installer.py`, which runs in every census job without network access and never compiles or runs NSIS: the builder runs there over a stand-in compiler tree and a stand-in for `docker run`. "CI" is the `windows-installer` job (Linux, the NSIS 3.13 tree the `nsis-toolchain` jobs built, run in the pinned image) and the `windows-install` job (`windows-latest`, an elevated run and a run as a local standard user). "Measured by CI" means measured on a GitHub-hosted image for that commit; it is not a run on a clean accepted machine by a person.

| Property | Status | Evidence |
|---|---|---|
| the script defines each exit code once and uses it; every variable is declared and used; the elevation check comes first, reads the token and fails closed; the installer uses no registry, no `PATH`, no machine-wide location, no uninstaller and no deletion; the only process it starts is the payload's own interpreter running the payload's verifier against the identity baked in | established from the script's text only (a line present is not an effect) | `test_the_exit_codes_are_defined_once_and_used_both_ways`, `test_every_variable_is_declared_and_used_and_every_use_is_declared`, `test_the_elevation_check_comes_first_and_reads_the_token`, `test_the_installer_uses_none_of_what_it_must_never_use`, `test_the_only_process_it_starts_is_the_payloads_own_verifier_against_the_baked_identity` |
| the file list extracts every manifest entry once, to where it is read from, in manifest order, and nothing else; every name the payload rule admits survives the script's string syntax | established | the file-list tests |
| the receipt the installer writes is valid, names exactly the installed payload, and may not name a state class the installer does not own | established | the receipt tests |
| the build refuses an unverified, touched or foreign payload (for the real installer: any copy-set file or version that differs from the commit's, a file the commit does not hold, a committed file that is missing), an uncommitted script or pin file, and an executable that asks for privilege or lacks its identity; the same inputs give the same bytes | established over a stand-in compiler | the builder tests |
| the build refuses toolchain pins that are incomplete, inconsistent with their lock or without pinned outputs, and a compiler tree whose compiler or tree digest is not the pinned output (a changed byte, an extra file, a link) or whose compiler reports another version, before anything is compiled | established over a stand-in compiler tree | `test_toolchain_pins_that_are_incomplete_inconsistent_or_unpinned_are_refused`, `test_a_compiler_tree_that_is_not_the_pinned_one_is_refused_before_anything_compiles` |
| the compiler runs in a container of the pinned image (which shares the runner's kernel), never pulled by the run itself, as the invoking user, with no network, no capability, a read-only root and only `/tmp` as scratch, with the same container options as the toolchain's smoke compile, which refuses a path docker would split just as the installer build does; the tree, the script and the payload are mounted read-only at fixed places and the output folder is the one writable mount; the environment is fixed; what the container wrote must be exactly one regular file | established over a stand-in for `docker run` (the argv is read, not a container started) | `test_the_compiler_runs_in_the_pinned_image_with_fixed_mounts_command_and_environment`, `test_what_the_container_wrote_is_read_as_untrusted`, `test_a_host_path_docker_would_split_is_refused_and_any_other_name_is_mounted`, `test_a_relative_host_path_is_refused_for_every_mount_of_the_compiler_container`, `test_the_smoke_container_refuses_a_host_path_docker_would_split` |
| the installer job runs only after `nsis-toolchain-verify`, takes the first leg's tree, checks it against the pins before making the compiler executable, and builds every installer with it; no system package is installed (the job installs only the pinned Python installer, by `pip install --require-hashes`, as `windows-payload` does) | established (static): the workflow is read as data | `test_the_committed_toolchain_pins_load_and_the_installer_job_takes_the_verified_tree` |
| outside the copy set, the launcher and the bundle marker are compared with what the commit's payload builder writes, for every payload, and any other top-level name but `pylib/` and `python/` is refused | established | `test_a_file_outside_the_copy_set_is_compared_or_refused`, `test_a_synthetic_payload_s_generated_files_are_compared_too` |
| what the build does NOT compare with the commit: `pylib/` and `python/` (held by the payload identity, the lock digest and the interpreter archive digest only), and, for the four small CI installers built through `--test-only-synthetic`, every top-level name but the two generated files; each build record lists the names, derived from the payload, and every top-level name is either compared or listed | established, two ways round | `test_files_outside_the_copy_set_are_not_compared_and_the_record_says_so`, `test_the_synthetic_path_is_explicit_and_labelled_and_the_default_refuses_what_it_admits`, `test_every_top_level_name_is_compared_or_declared_and_every_declared_name_exists` |
| the build refuses a change to any file it runs or reads (the builder, the script, the contract, the toolchain module and both pin files), under an index flag too; the check runs after the imports, so it detects drift, not code already running | established | `test_each_file_the_build_runs_or_reads_is_held_to_the_commit_under_an_index_flag` |
| warnings are counted once each, from the summary when there is one, and output with two summaries or more warnings than the summary says is refused | established over stand-in output | `test_each_warning_is_counted_once_whether_printed_inline_in_the_summary_or_both`, `test_warning_output_that_cannot_be_read_one_way_is_refused`, `test_the_build_records_the_count_of_a_compiler_that_prints_both_forms` |
| the Windows job's artifact check fails on an executable, record or `.sha256` that disagrees, and on a missing installer | established: the workflow's own check is run | `test_the_artifact_check_fails_on_any_digest_that_disagrees` |
| every test of the NSIS error flag follows a `ClearErrors` and only straight-line instructions; a refusal's exit code survives the failure callback; an unfinished install is named before the receipt rule; a folder that cannot be listed is refused | established from the script's text only | `test_every_errors_test_follows_a_clear_and_one_straight_run_of_instructions`, `test_a_failure_callback_keeps_the_specific_exit_code`, `test_the_unfinished_install_is_named_before_the_folder_is_judged_by_its_receipt` |
| the script compiles with NSIS 3.13 and `Target x86-unicode`; how many warnings it prints; two builds from two checkouts are byte-identical | NOT ESTABLISHED and BLOCKING: no compile with this compiler has been observed, here or in CI; acceptance and merge are withheld until `windows-installer` and `windows-install` pass on the exact commit to be merged (A-043) | `windows-installer`: the build's output and record, and `cmp` of the executable, its digest and its record |
| an elevated run is refused and leaves nothing; a standard user installs without a prompt; the receipt, the shortcut, the folder's ACL, the registry places and the folders an installer could leave state in are as stated; the existing-install rule; the refusals (a moved `Local AppData` shell folder, a junction, a foreign folder, an unfinished install with and without a receipt, an existing shortcut, a Start-menu folder that cannot be written, paths of 297 characters; the 259 and 247 boundaries are not run); installs into an existing empty folder and into an absent one; launch, join, stop and relaunch from the shortcut's command line; an install with no git and no Python on `PATH` | measured by CI, per commit, on a hosted image | `windows-install` (`standard_user_checks.py`) |
| the structure of both jobs: pinned actions, no optional step, the order of the steps, the artifact they share | established | the job-structure tests |
| an unreadable token | the script's text only; the driver cannot provoke it | `standard_user_checks.UNEXERCISED` |
| that moving the account's `Local AppData` shell folder moves what the installer sees | expected by the driver, not established until a CI run | the `windows-install` job |
| a default UAC configuration; SmartScreen and Smart App Control; a double-click; the browser opening; no network traffic during install; a roaming or redirected profile; Windows on Arm; install time | not established | none yet |
| that a `ForgeSetup.exe` built by CI may be distributed | no: CI artifacts are unsigned test evidence, and no release process makes one a candidate (A-043) | none |
| the release closure gate names `windows-installer` and `windows-install`, and each dropped from it is refused | established (static) | `tests/test_hostile_probe_job.py::test_every_job_of_the_workflow_is_named_by_the_closure_gate_or_declared_outside_it` |

## No uninstall or repair path destroys the person's state (A-044)

What holds the claim that no uninstall or repair path of the Windows install silently destroys governed user state or provider state. There is no uninstaller and no repair; the rows below are about the paths that exist. "Linux tests" are `tests/test_install_state_guarantee.py` and the named existing tests, which run in every census job. "CI" is the `windows-install` job. The specimen is a set of labelled stand-in files, not the product's own files.

| Property | Status | Evidence |
|---|---|---|
| the installer script is read by a default-deny tripwire, not a proof: every instruction is of one of 14 inert verbs or is an exact entry of a reviewed table (332 instructions, 203 forms), so assignments, the stack, branches, directives, plug-in calls and the build guards are pinned, a conditional that changes what is compiled is refused, and an unknown verb fails; the Win32 functions `System::Call` may reach are also checked by name; one install section, no uninstall section, one page; 41 planted instructions and 13 changes to existing ones are each refused. Order, the nesting of branches and data flow are not seen | established from the script's text only (a line absent is not an effect; the census does not follow data flow) | `test_the_script_changes_only_what_the_census_names_and_nothing_else`, `test_the_inert_verbs_are_inert_and_the_table_holds_no_inert_verb`, `test_the_census_refuses_a_conditional_that_changes_what_is_compiled`, `test_every_plug_in_call_is_one_exact_form_the_exact_number_of_times`, `test_the_only_win32_functions_the_script_can_reach_read_a_token_or_an_attribute`, `test_the_script_has_one_install_section_no_uninstall_section_and_one_page`, `test_the_census_refuses_each_planted_instruction_the_real_script_does_not_have`, `test_the_census_refuses_each_change_to_an_instruction_the_real_script_has` |
| the generated file list writes only under the unfinished-install folder and the receipt is the only file opened for writing besides the log | established | `test_the_generated_includes_write_only_under_the_unfinished_folder_and_the_receipt`, `test_the_receipt_is_written_only_into_a_folder_that_held_nothing` |
| every location the product names for governed state is in the specimen and every governed specimen file lies under one; the product is run and what it leaves on disk (a capsule store's git repository and markers, its seal files, the ledger and its high-water mark) is in the specimen; every name the code classifies as protected state (the receipt's, the driver's, the driver's roots) is planted and the removal of only it is reported, and every planted name is classified; what is deliberately not planted is named in A-044 | established, two ways round | `test_every_governed_location_the_product_names_is_in_the_specimen_and_the_other_way_round`, `test_everything_the_product_itself_leaves_on_disk_is_in_the_specimen`, `test_what_the_specimen_does_not_plant_is_named_with_its_reason_and_is_not_planted`, `test_every_name_the_code_classifies_as_protected_state_is_planted_and_its_deletion_is_seen`, `test_every_name_the_specimen_plants_is_classified_as_protected_state`, `test_every_list_that_names_provider_homes_is_a_source_of_the_derivation`, `test_the_roots_the_driver_lists_hold_the_whole_specimen_and_each_holds_part_of_it` |
| the driver sees a removed, added, changed or retimed file, or a removed or added folder, and plants nothing over what is there | established | `test_a_removed_added_changed_or_retimed_file_or_folder_is_a_change`, `test_the_specimen_is_planted_in_full_and_never_over_anything_that_is_there` |
| the scenario compares the whole specimen after every installer run it makes, and runs last; over a stand-in installer, it passes one that leaves the specimen alone and reports the comparison right after the run in which one provider file is deleted, for each of its twenty runs in turn (twelve runs of ten refusals before the install, and eight runs after it) | established over a stand-in (that each comparison is live; the job's effect is the row after next) | `test_the_scenario_passes_an_installer_that_leaves_the_specimen_alone`, `test_the_scenario_fails_when_an_installer_destroys_a_provider_file_in_any_one_run`, `test_the_scenario_compares_the_whole_specimen_after_every_run_it_makes`, `test_every_run_of_the_scenario_is_in_the_table_of_steps`, `test_the_stand_in_prints_the_refusal_windows_printed_for_every_run`, `test_a_refusal_that_shares_the_exit_code_of_the_expected_one_is_not_accepted`, `test_the_scenario_runs_after_everything_that_judges_the_profile_as_a_whole` |
| 13 of the script's 24 refusals are replayed with the specimen planted and the other 11 are not: every refusal the script has is listed once and says whether the scenario replays it with the specimen planted; the refusals the scenario asks a run to be, read from a run over the stand-in, are exactly the thirteen listed as replayed; the ten the driver does not run, and the one it runs only as the administrator, are named with their reasons | established over a stand-in; the ten and the one are NOT run against the specimen, and the claim for them rests on the script's text | `test_every_refusal_the_script_has_is_listed_once_and_says_whether_it_is_replayed`, `test_the_scenario_replays_exactly_the_refusals_the_list_says_it_does`, `test_every_other_way_the_script_leaves_is_the_two_it_is_known_to_have`, `test_the_assumption_lists_every_refusal_no_run_provokes_and_says_what_the_scenario_replays` |
| the specimen survives a fresh install, the same payload again, each of the thirteen refusals listed as replayed, a failed install, the removal of Setup's own artifacts that the installer's messages direct (the removal of its own artifacts) and Setup again; the install folder holds exactly what the receipt lists; running Forge leaves it holding only the version folder and the receipt | measured once on Windows, on the head before this one (21 comparisons of the specimen, all unchanged; one driver expectation corrected); the head to be merged needs its own run: CI measures it per commit, on a hosted image, once the job passes | `windows-install` (`standard_user_checks.state_survival`) |
| the capsule restoration rewrites its own seal and nothing else beside the capsule, on either route: its own seal is checked explicitly (same place, fields, store, authority bytes, the revision the store stands at), everything else under the scratch root is compared in bytes, size, time, mode and folders (a second project's seal and the seal directory included; the capsule's own files by their bytes), and the repository around the project is compared on its own; each check is shown to see each planted change | established | `test_restoring_the_capsule_rewrites_its_own_seal_and_nothing_else_beside_it`, `test_the_restoration_check_sees_a_change_beside_the_capsule_and_beside_the_seal`, `test_the_own_seal_check_refuses_a_seal_that_is_not_the_permitted_rewrite`, `test_the_restoration_check_sees_a_change_to_the_enclosing_repository` |
| the ledger reset runs only with its flag, rewrites only the ledger and its mark and reports `reset`; a plain provisioning leaves an existing ledger, its mark and every other file under the root byte for byte as they are | established | `test_the_ledger_is_reset_only_when_asked_and_the_command_says_it_did`, `test_provisioning_is_idempotent_and_never_clears_what_was_spent` |
| the shipped runtime, run against the specimen, deletes none of it; the registry beyond the places the driver compares; a project folder inside the install folder; a roaming or redirected profile; a person who removes more than the install folder | not established | none yet (A-044) |
| every message of the script that tells a person to remove, move or rename something is split by whose it is: what Setup made (the receipt-backed install folder, the unfinished-install folder, the folder of a failed install; no message names the shortcut it wrote) is the removal of its own artifacts, inside the claim; a path that was there before Setup and that Setup refused to touch (a non-empty install folder with no receipt, a shortcut or other entry of its name) is named with advice to move or rename it, and what the person then does is the person's own choice, outside the claim; no message names a path outside those ; Known limit, one path: where the receipt cannot be written (not run on Windows), Setup has already created its shortcut and the message names only the install folder, so a person who follows it leaves a stale shortcut (a leftover; nothing is destroyed). The next Setup run refuses because that shortcut exists and says to remove or rename it. It is recorded as a limit and a candidate improvement; the installer is unchanged here. | established from the script's text only | `test_every_message_that_tells_a_person_to_remove_something_says_whose_it_is`, `test_the_one_failure_path_that_leaves_the_shortcut_behind_is_named` |

## Installer compiler built from pinned source (A-042)

What holds the NSIS compiler to its pins. "CI" is the `nsis-toolchain`,
`nsis-toolchain-verify`, `nsis-smoke-build`, `nsis-smoke-windows` and
`nsis-source-corroboration` jobs; every other row is `tests/test_nsis_toolchain.py`
or `tests/test_resolve_nsis_debs.py`, which run in every Linux census job without
network access (the shell script that runs inside the container is run there with
stand-in tools, and the workflow is read as data: what its steps say and in what
order, not what they did). The source pin is a trust-on-first-use ceiling, not
authenticated upstream provenance.

| Property | Status | Evidence |
|---|---|---|
| the archive is kept only if its size, SHA-256 and MD5 are the pinned ones, within a time budget, and a refusal leaves nothing written | established | `test_wrong_bytes_are_refused_and_leave_nothing_at_the_destination`, `test_each_refusal_names_its_own_cause`, `test_at_most_one_byte_beyond_the_pinned_size_is_read`, `test_a_transfer_that_outlasts_its_time_budget_is_abandoned` |
| a location that cannot be read or gives other bytes is passed over for the next, and when none gives the pinned bytes the refusal says what each gave | established | `test_a_location_that_cannot_be_read_or_gives_other_bytes_is_passed_over_for_the_next`, `test_when_no_location_gives_the_pinned_bytes_the_fetch_says_what_each_gave` |
| a link, device, pipe, absolute, `..`, backslash, non-canonical, repeated, case-folded or out-of-root member, or one below a file, refuses the whole archive before anything is written | established | `test_a_hostile_member_refuses_the_whole_archive_before_anything_is_written`, `test_a_sparse_member_is_refused`, `test_the_root_name_is_only_ever_a_folder`, `test_too_many_members_too_much_data_and_a_used_folder_are_refused` |
| each package is kept only if its size and SHA-256 are the locked ones, into an empty folder | established | `test_packages_are_kept_only_when_each_matches_the_lock_and_into_an_empty_folder` |
| a cached package is taken only when it is a regular file holding the locked bytes, read at most one byte past the locked size; anything else is fetched and the cache refilled; nothing the lock does not name is read from it; a cache that cannot be written never refuses a verified fetch (A-070) | established | `test_packages_the_cache_holds_as_locked_are_taken_from_it_without_the_network`, `test_a_cached_file_that_is_not_the_locked_bytes_is_never_used_and_is_replaced`, `test_a_cached_entry_that_is_not_a_regular_file_is_never_read`, `test_at_most_one_byte_beyond_the_locked_size_is_read_from_the_cache`, `test_files_in_the_cache_that_the_lock_does_not_name_are_never_used`, `test_a_cache_that_cannot_be_written_never_refuses_a_verified_fetch`, `test_an_empty_or_absent_cache_is_filled_with_what_was_fetched` |
| the pin file and the lock, signed-index record included, are complete and agree with each other | established | `test_a_pin_set_that_is_incomplete_or_inconsistent_is_refused` (one case for each field), `test_the_committed_pins_and_lock_load_and_agree`, `test_the_epoch_is_the_pinned_commit_time` |
| every pin is read or declared unread, and every pin the code reads exists | established | `test_every_pin_is_read_by_the_code_or_declared_unread_and_every_pin_read_exists` |
| the pins and the lock are the values they were admitted with | established | `test_the_pins_are_the_values_they_were_admitted_with`, `test_the_lock_is_the_package_set_it_was_admitted_with` |
| the container has no network, the image by digest, read-only inputs, one writable mount, only the capabilities dpkg needs, and is killed if it outlives its time limit | established (static) | `test_the_container_has_no_network_the_pinned_image_and_one_writable_mount`, `test_the_container_cannot_gain_privileges`, `test_the_build_command_carries_the_pinned_epoch_environment_and_arguments`, `test_a_relative_mount_is_refused_because_docker_would_take_it_for_a_volume`, `test_a_named_container_can_be_killed_and_a_build_that_times_out_is_killed` |
| an installed package set other than the lock, a compiler that reports another version, a Windows binary that imports libwinpthread, an objdump that fails, and a run that is not root are refused; the locked files are installed with dpkg, by absolute path, in as many rounds as Pre-Depends need | established, over stand-in tools | `test_an_installed_set_other_than_the_locked_one_is_refused_before_the_build`, `test_files_not_yet_installed_are_unpacked_by_absolute_path_and_then_configured`, `test_a_file_dpkg_refuses_in_one_round_is_taken_in_the_next`, `test_a_compiler_that_reports_another_version_is_refused`, `test_a_windows_binary_that_imports_a_mingw_runtime_dll_is_refused`, `test_an_objdump_that_fails_stops_the_build_instead_of_passing_the_file`, `test_the_script_refuses_to_run_as_anyone_but_root` |
| the compile and the built compiler run as an ordinary user with no capability and no way to gain one | established, over stand-in tools | `test_the_compile_and_the_built_compiler_run_as_a_user_with_no_capability` |
| what the container wrote is read as untrusted: the output folder holds exactly the tree, every entry is walked by lstat, links (the root included), pipes, devices and set-id files are refused, and what is uploaded is a copy this job owns | established | `test_a_link_a_pipe_or_a_set_id_file_anywhere_in_the_tree_or_as_its_root_is_refused`, `test_the_export_copies_a_clean_output_into_a_new_folder_with_its_description`, `test_the_export_refuses_anything_beside_the_tree_in_the_output_folder`, `test_the_export_refuses_a_tree_that_is_itself_a_link_or_holds_one`, `test_the_export_never_writes_through_a_link_that_is_already_there` |
| two builds compare by path, byte and executable bit; the digests compared are those of the downloaded bytes; the outputs must be pinned and equal | established | `test_legs_that_differ_fail_by_name_whatever_the_pins_say`, `test_equal_legs_fail_until_the_outputs_are_pinned_and_print_what_to_pin`, `test_equal_legs_that_are_not_the_pinned_outputs_fail`, `test_a_files_json_that_does_not_describe_its_tree_is_refused`, `test_a_leg_cannot_vouch_for_its_own_compiler_digest` |
| the compiler tree is checked against the pinned outputs, an unpinned tree is refused unless the caller says so, and the smoke job's steps are in that order with the flag present only while the outputs are unpinned | the check: established; the order of steps: read from the workflow, not observed; the outputs are pinned and the flag is absent | `test_a_compiler_tree_is_checked_against_the_pinned_outputs_and_an_unpinned_run_is_by_request`, `test_the_smoke_build_checks_the_tree_refuses_an_unpinned_one_unless_told_and_runs_in_the_image` |
| the smoke installer is compiled inside the pinned image with no network and no capability, the tree and script read-only, the data folder and configuration fixed, warnings (in every form NSIS 3.13 prints them) as errors, and an output folder that is created first | established, over a stand-in that cannot create the folder either | `test_the_smoke_installer_compiles_inside_the_pinned_image_with_no_network_and_a_fixed_data_folder`, `test_a_warning_in_any_form_nsis_prints_it_is_refused`, `test_text_that_merely_mentions_warnings_is_not_one`, `test_the_compile_asks_the_compiler_to_treat_warnings_as_errors` |
| the workflow's jobs are not optional, privileged, secret-bearing or unpinned, and the only cache is the build packages, keyed by the lock with no fallback key and handed to the fetch (A-070) | established (static) | `test_no_toolchain_job_is_optional_privileged_or_unpinned`, `test_the_toolchain_jobs_use_no_secret_no_privileged_trigger_and_only_the_package_cache`, `test_the_package_cache_is_one_pinned_step_keyed_by_the_lock_and_read_through_the_fetch`, `test_the_two_build_legs_are_separate_runners_over_one_set_of_pins`, `test_the_verify_job_needs_both_legs_and_compares_them` |
| the source archive against the upstream Git tree, and against SourceForge's published size and MD5 | measured 2026-10-03T09:58Z by `against-tag`; its logic is tested; repeated only when the workflow is dispatched by hand (`nsis-source-corroboration`) | `test_a_source_that_still_compares_as_pinned_is_corroborated`, `test_a_moved_tag_a_truncated_tree_a_changed_file_or_a_changed_listing_fails_closed`, `test_the_source_is_compared_with_the_upstream_tag_when_someone_dispatches_the_workflow` |
| the lock is the closure of its requested packages over the image, from signed indexes that were for the suite and day asked for | measured when the lock was made (2026-10-03T09:50Z, again at 11:19Z): the resolver's output twice byte-identical, and `apt-get -s install` over only the locked files and the image's package list chose the same 66 packages with no removal; not rerun by a test | `test_the_archive_fetch_records_the_signed_chain_it_used`, `test_a_signed_release_file_must_be_for_the_suite_and_codename_asked_for_and_not_after_the_snapshot`, `test_a_valid_archive_signature_returns_the_cleartext` |
| the documents claim a trust-on-first-use ceiling and nothing stronger, and cite only tests that exist | established | `test_the_full_claim_is_made_where_the_pin_is_stated_and_the_short_claim_elsewhere`, `test_nothing_that_speaks_of_the_pin_claims_authenticated_or_verified_provenance`, `test_every_test_a_document_cites_for_this_change_exists_where_it_is_said_to_be` |
| the container build runs to completion with the recipe as CI runs it, and the compiler reports `v3.13` | measured on one developer machine under Docker Desktop, 2026-10-03: about three minutes, 312 files, two builds byte-identical to each other and to a build with every capability and no privilege drop; its digests equal the CI run's | none |
| the release closure gate names the four NSIS jobs that are per-commit results (not the dispatch-only one), and every job of the workflow is named by the gate or declared outside it with a reason | established (static): the workflow and the contract are read as data, in both directions | `test_the_closure_gate_names_every_nsis_job_that_is_per_commit_evidence_and_not_the_dispatch_only_one`, `tests/test_hostile_probe_job.py::test_every_job_of_the_workflow_is_named_by_the_closure_gate_or_declared_outside_it` |
| the canonical text rule names the toolchain's sources, and no digest that existed before changes | established for the declaration; the measurement (0 of 342 tracked paths at the base) was made once, not rerun by a test | `tests/test_architecture_change_record.py::test_the_canonical_text_rule_touch_is_declared_as_committed`, `tests/test_architecture_change_record.py::test_the_declared_canonical_text_touch_is_what_the_source_changes`, `tests/test_subject_scope.py::test_no_governed_file_escapes_the_canonical_text_rule` |
| the container build, two builds on separate runners being byte-identical and equal to the pinned outputs | measured by CI, per commit: run 37122873329 on 0ee88c2 had both legs byte-identical (312 files), and equal to the local Docker build, before the outputs were pinned; the verify job checks them on every commit | `nsis-toolchain` and `nsis-toolchain-verify` |
| the built stub and the System and nsExec plug-ins run on Windows; an elevated run takes the refusal path | measured by CI, per commit (run 37122873329 on 0ee88c2: `nsis-smoke-windows` succeeded); the Windows job runs the freshly built stub and plug-ins as the runner's administrator, an ephemeral host with a read-only token (a stated limit) | `nsis-smoke-build` and `nsis-smoke-windows` |
| who published the source, as an authenticated fact | not established (no upstream signature exists to check) | none |
| another distribution, image or package set gives the same bytes | not established | none |

## Requires a normal internet-connected machine or GitHub Actions

The release workspace cannot reach public package indexes or GitHub from its shell. Therefore the following are delegated to the included CI workflow and the end user's bootstrap environment:

- installation of `nornyx==1.11.0`;
- installation of `nornyx-agentic-adapters[crewai]==0.3.0`;
- installation and native kickoff of `crewai==1.15.4`;
- Nornyx contract generation, lock creation, lock verification, and strict runtime evidence validation;
- Docker image construction.

## Verify from a CLONE, not from an archive

A `git archive` extraction carries the content and no `.git`. Several proofs
shell out to `git ls-files` to establish what a clean checkout contains, so in
an archive they fail for a reason that has nothing to do with the control under
test -- an independent review measured 62 failures and 10 errors across 16
modules, including all FOURTEEN `test_removing_the_control_revives_the_defect`
cases, the mutation catalogue, and three false-green guards. (This said
"nineteen" and was never true of the node it names: the inventory holds
nineteen classes, and that node is parametrised over the FOURTEEN with a
single mutation each. FIVE of the nineteen are excluded, and this named three.
H03, H04 and H13 are PENDING -- two are
compound-only, one is an obsolete historical attack. H11 and H12 are
DELEGATED: they carry no mutation of their own at all, so they were never
candidates for this runner and were simply not mentioned. 19 - 3 - 2 = 14,
which is what collects; a reader doing the arithmetic the passage invited
landed on 16. So the sentence
credited that runner with five classes the repository elsewhere takes care
to say it does not prove. `TASK11_CLOSURE.md` recorded the right figure the
whole time.) Those are the
central "every historical defect stays dead" evidence, and they pass in any git
checkout.

`tests/mutation_workspace.NotAGitCheckout` now says so at the point of failure
rather than leaving a reviewer to work it out from sixty-two tracebacks. The
requirement itself is real and is not being engineered away: these proofs
compare against what git tracks, and without git there is nothing to compare
against.

## Which mode actually runs, measured

Every row below was produced by running the mode, not by reading configuration.
The previous version of this section said the normal bootstrap, the CI demo job
and the Docker path "request strict Nornyx/CrewAI execution and fail closed",
and that only an explicit local smoke path was labelled `deterministic_fallback`.
The shipped container requests neither: `demo_app.main` names
`demonstration_authority()`, which is `deterministic_demo` and `sequential`. The
sentence described the strict posture while the thing that ships runs the
permissive one, which is the dangerous direction to be wrong in.

| Requested mode | Observed policy | Observed executor | Outcome |
| --- | --- | --- | --- |
| `demo_app.main` / Docker (`deterministic_demo`, `sequential`) | deterministic fallback | `sequential` | runs; high-risk effect prevented |
| `RuntimeAuthorityConfig()` bare default (`nornyx`, `crewai`) | none — refused | none | `NornyxRuntimeUnavailable` |

| `nornyx` + any executor | none — refused | none | with a runtime lock: `CONTRACT_INVALID: AN_APPROVAL_RECORD_MISSING, APPROVAL_EVIDENCE_MISSING, EVIDENCE_REQUIRED_MISSING`; **on a clean checkout: `RUNTIME_LOCK_MISSING`** |
| `deterministic_demo` + `crewai` | deterministic fallback | `crewai_flow` — CrewAI really executed | runs; high-risk effect prevented |
| `deterministic_demo` + `crewai`, CrewAI absent | — | — | `ExecutionBackendUnavailable`; refuses rather than downgrading silently |
| malformed policy or execution backend | — | — | `GovernedSubjectError` at construction |


**Correction to the bare-default row.** That row reads as though nothing runs
on `RuntimeAuthorityConfig()`. The BUILD path does: `cli.py` constructs
`DevelopmentFlow(root, worker_mode=..., repo_mode=..., target_repo=...)` with
no config at all, so the bare default is exactly what that path uses, and it
is not refused there. The refusal the row describes belongs to the runtime
authority path, not to every construction of the default.

> **What a reader actually sees.** The `nornyx` row's diagnostic is what a
> tree with a PREPARED RUNTIME LOCK reports. `.nornyx/runtime/` is gitignored
> and the lock cannot be produced without a human approval
> (`prepare_runtime.py` exits 2 and writes only `preparation-report.json`), so
> on a clean checkout the refusal arrives one step earlier as
> `RuntimeError: RUNTIME_LOCK_MISSING`. Both are the same absence at different
> depths.
>
> README.md and ONE_PROMPT.md have carried this caveat for the identical
> string; this document was measured as the one of the four that did not, while
> asserting that every row "was produced by running the mode". It was --- in a
> tree the reader does not have.

Reading the table:

- **The strict path genuinely fails closed here, and the reason is honest.**
  Nornyx refuses because this repository holds no human approval record. That is
  the true state, not a broken installation, and it is why the demonstration
  does not run strict: a demonstration that refuses every case is not one.
- **`deterministic_demo` is a cooperative control, not Nornyx authorization.**
  It still prevents the high-risk external action, and every decision it makes
  is labelled `source: deterministic_fallback`. It is not represented as Nornyx
  runtime evidence anywhere.
- **"CrewAI execution" is only claimed when CrewAI executed.**
  `observed_execution_backend` is derived from which driver ran, never restated
  from the configuration, and requesting `crewai` where CrewAI cannot be
  imported raises rather than running the sequential driver under that name.

`tests/test_execution_mode_truth.py` asserts MOST rows, not every row. The
`deterministic_demo` + `crewai` row is asserted in
`tests/test_authority_config.py` instead, and the bare-default row is executed
nowhere -- the closest test runs `("nornyx", "sequential")`, a different pair.
Claiming one module covers the table left a reader one grep from believing a
row was proven that is not. It does still assert that this file
does not reacquire the claim it used to make.

## Standing development admission

`scripts/check_standing_development_obligations.py` is a procedural admission
check, held by `tests/test_standing_development_obligations.py` on every
Linux census job. What it mechanically establishes, and what it does not, is
recorded in `docs/governance/STANDING_DEVELOPMENT_OBLIGATIONS.md`; the short
form is this.

What PASS means, measured and only this: a local disposition covers exactly
the loaded registry and overlay items, gives each a disposition from the
resolved vocabulary, carries a non-empty reason beside each, and binds the
SHA-256 of the exact registry and overlay bytes checked. It establishes
nothing about whether anyone read, understood or weighed an obligation:
`test_a_mechanically_written_or_reused_disposition_passes_and_the_documents_say_so`
passes a disposition of `considered` and `x` throughout, and the same file
again under another `cycle_id`; every surface that describes PASS is held to
the measured wording by
`test_the_admission_claim_is_the_measured_one_everywhere`.

Established by test: the public registry parses, declares itself public and
carries no duplicate identifier or semantic key, alone or against a supplied
overlay; every malformed or unsupported registry, overlay or disposition shape
refuses; a disposition is bound by SHA-256 to the exact registry and overlay
bytes and goes stale when either moves by one byte; the disposition vocabulary
and field sets are closed; `pending`, `requires_decision`, an out-of-vocabulary
word and a `defer` on an active item all refuse; an overlay is read only from
`--overlay` (decoys planted in the working directory, the home directory and
four environment variables are never read); an overlay path inside this
repository is refused as given and at every component of it, judged
lexically and, for every directory the walk holds, by file identity against
every directory of the repository (an in-repository path is refused with the
name comparison switched off; an in-repository path spelled with a double
leading slash refuses; an alias whose directory identity is a repository
directory's -- the shape of a bind mount or mapped drive rooted below the
root, measured to admit an in-repository overlay through a real bind mount
before every directory was compared -- refuses); the walk is made through
held descriptors and never by a second pathname lookup -- after the one
anchor, the filesystem root, every `stat` and `open` a judgment makes is
relative to a descriptor it holds, pinned by a spy over a whole
init-and-check cycle --
so a plain entry swapped for a link between being looked at and being opened,
the shape the sixth external review measured as followed by the pathname
walk, refuses at the open, and a component that cannot be looked at refuses
the whole judgment; no link of any kind is followed: a link outside the
tree pointing in, a link inside pointing out, a chain that hops through the
tree, a directory link on the way and a loop are all refused for the first
link met, with `os.readlink` and `Path.resolve` never called during a
judgment, pinned by spies; the identity traversal lists each repository
directory from its handle and opens each child relative to it without
following, so a queued directory swapped for a link before its scan refuses
the run rather than listing through the link, it scans each directory once
whatever its aliases -- three bind mounts of `docs/` measured to add twelve
scans and no identity before -- and refuses past its bound and on any entry
it cannot look at, and its census is taken before the walk and again once
the overlay is held, every directory held on the way absent from both, so a
directory bound into the checkout while the walk ran refuses the overlay
held below it (the shape the seventh external review measured as admitted
against one census, reproduced with a real bind mount), and is cached for
none; the bytes read are the descriptor the walk opened -- a file
replaced by an in-repository link, a file replaced by another of a different
identity, and a disposition replaced between being looked at and being opened all
refuse, an overlay or disposition absent when looked at is refused there
so nothing that appears afterwards is consulted, and a regular file with
more than one name is refused; the disposition is created exclusively,
relative to a parent reached from the root handle without following a link,
so a second initializer refuses with the first cycle's file intact and a
parent swapped for a link after it was held is never written through; the
root handle is reached from the filesystem root through held directories
with no link followed and is refused unless the directory it holds contains
the file the checker was loaded from, by an identity taken at import and by
one name -- an ancestor swapped for a link to a counterfeit tree, a
counterfeit swapped in by rename and a counterfeit carrying a hard link to
the loaded file, the shapes the seventh external review measured as
anchored, all refuse; and where no handle backend exists a private overlay is
refused outright with one sentence, whatever the path's shape, while the
public cycle still runs -- switched into on every platform by test, and held
on Windows itself, with real junctions built and never walked, in the
windows-runtime job by `tests/test_standing_obligations_windows.py`; every content refusal
about a private overlay is one sentence, byte-identical on stderr for a
defect at index 0 or 42, in the seventh of seven items, at position 299 of
300, nested three deep, oversized, nested past the parser, or invalid UTF-8,
and a malformed disposition row is named by its public id or, while an
overlay is loaded, not at all; no successful output carries an overlay-derived
count, pinned by two overlays of different sizes producing identical output;
and no sentinel
planted in an overlay's title, rule, condition, semantic key, unknown field
name, unknown field value, schema string, directory name or invalid byte
sequence reaches stdout, stderr, the disposition or a refusal -- on the
symlink-loop, missing-file, directory, invalid-UTF-8, stray-argument and
duplicate-collision paths included. The PASS output states the admission
boundary in the measured wording.

Not claimed, and pinned as a limitation: the free-text `reason` is not
inspected, so a sentence asserting an approval passes inside it, and the
checker neither reads nor endorses it.

Not claimed: that anyone runs the check; that anyone read an item; that the
`cycle_id` names a cycle; that a free-text `reason` is free of
overlay content; that an identifier an overlay author chose is not itself
telling; that a commit cannot change the checker or the registry (both are
governed inputs, so such a change moves the evidence digest, and no more);
that a same-identity rewrite, an alias of a single file made by a bind
mount, or a mount change made and unmade within a judgment or after it is
seen; that any link is followed rather than refused; that a private
overlay is judged at all where no handle backend exists; or
that the root `AGENTS.md`, which is outside the governed input set, is bound by
any digest. Passing admission is not approval, not merge or release authority,
and not evidence about any other gate.
