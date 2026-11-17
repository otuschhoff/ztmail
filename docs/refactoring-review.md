# Refactoring review and execution plan

**Review date:** 2026-11-13

**Baseline:** `1d08ad5c438fd940d9344fb7b061939523c2f773`, ztmail 0.3.1,
AD SDK 0.8.3, Go 1.26.9

**Method revision:** second review using `samber/cc-skills-golang`; production
baseline unchanged

**Disposition:** the original review changed no application code. Phases 0-6
are now complete; execution records below describe their approved
changes and verification. Phase 6 prepared source 0.3.2 and verified six-target
Build plus actual Windows/macOS offline native checks after authorized pushes.
No tag, published release, live/interactive pilot or production certification
was authorized. Accepted/deferred boundaries are recorded explicitly below.
Subsequent user-authorized lint adoption reopens selected quality work;
the [post-Phase-6 assessment](#post-phase-6-lint-adoption-assessment) records
the measured backlog and next execution phases without rewriting those historical
completion records.

Phase 7 is now complete under the approved per-occurrence disposition policy;
its [execution record](#phase-7-execution-record) distinguishes corrected defects
from intentionally visible warnings. Phase 8 is also complete under its approved
targeted scope; its [execution record](#phase-8-execution-record) records the
structural reductions, preserved coverage and retained orchestration debt.
Phase 9 is also complete under its approved production-wide/readability scope;
its [execution record](#phase-9-execution-record) distinguishes eliminated
initialization/readability findings from approved production and test debt.
Phase 10 is also complete under its approved measured-simplification scope;
its [execution record](#phase-10-execution-record) accounts for all 37 diagnostic
identities and the three approved fixture-only allocation dispositions.
Phase 11 is now complete under the user's explicit full-reconciliation and
per-occurrence exception approval. Its approved analysis-repair/formatting,
fixed-baseline reconciliation, test-fixture assertion, API-documentation,
naming-only, diagnostics-summary, report-cell formatter, table-classification,
JSON table-conversion, security-report construction, authentication trust-wording,
formatter result-name disposition, TLS certificate-chain, TLS-recording,
promoted curve-selector, fifty-finding test-shadow and fifty-finding fixture-return
slices and the remaining full-tree reconciliation are complete. The
[completion record](#phase-11-full-reconciliation-completion-2026-11-17)
separates code changes from accepted exceptions and records the final verification.

**Latest lint status (2026-11-17):** complete full reports and incremental
reports both contain **0/0/0 findings** on Linux/Windows/Darwin. The final
reconciliation accounts for all **337 logical original source occurrences**:
**202 resolved through code changes and 135 narrowly justified exceptions**.
These are diagnostic dispositions, not a claim of 337 application defects.
All eight remaining NilAway diagnostics are resolved through explicit,
behavior-preserving control flow, without NilAway suppression. Full configured
`make test TEST_SHUFFLE=21434`, all three platform gates, `go build ./...`,
Linux offline native smoke and six-target native-tag test linking pass.
The 37 enabled analyzers, opt-in struct enforcement, exclusions and fixed
adoption baseline are unchanged. Earlier checkpoints below describe their
pre-reconciliation state; their references to an open phase or visible backlog
are historical, not current status.
The [initial updated-policy reassessment](#updated-lint-policy-reassessment-2026-11-17)
and earlier phase counts/gates remain historical evidence under their recorded
configurations, not current clean-gate claims.

**Authorized post-refactoring logging follow-up:** after commit `bfaba43`, the
user requested instance-scoped `log/slog` integration and enabled `sloglint`.
The current configuration therefore has 38 analyzers. The 37-analyzer counts
and unchanged-policy statements in the Phase 11 execution record describe that
completed commit, not a restriction on this separately authorized follow-up.
Logging is opt-in and does not replace required CLI/report output.

## Phase 11 full-reconciliation completion (2026-11-17)

The user authorized committing the preceding fifty-finding fixture-return slice
and then completing the remaining Phase 11 work, with repeated re-evaluation
before the final commit. That preceding slice is committed as `06a71e3`.
The user explicitly selected all remaining Linux/Windows/Darwin findings and
approved real code changes first, with narrowly documented per-occurrence
exceptions for verified intentional contracts and false positives.

### Complete diagnostic accounting

| Platform | Original full findings | Code-change dispositions | Justified exceptions | Final full | Final incremental |
| --- | ---: | ---: | ---: | ---: | ---: |
| Linux | 329 | 201 | 128 | 0 | 0 |
| Windows | 325 | 199 | 126 | 0 | 0 |
| Darwin | 324 | 198 | 126 | 0 | 0 |

| Source scope | Logical original occurrences | Code-change dispositions | Justified exceptions |
| --- | ---: | ---: | ---: |
| Public library and root tests | 40 | 22 | 18 |
| CLI | 132 | 59 | 73 |
| Internal mail | 165 | 121 | 44 |
| Total | 337 | 202 | 135 |

The complete disposition ledger matches all 978 original platform occurrences
exactly, including same-line, different-column G103/G115 findings. Five
cross-platform NilAway column variations explain the difference between 342 raw
column-specific identities and 337 logical source occurrences; only those
identical-trace column variations are normalized for accounting. Raw reports
are retained. This normalization does not filter or modify lint output.

### Implemented changes and retained contracts

- Split library configuration, message preparation, authentication and reporting
  into ordered stages. Keep operation cancellation, final report handling and
  credential-release defers in their original owning function and registration
  order. Preserve partial results, mTLS's credential-free path, GSSAPI acquisition
  order and accepted-message/no-replay semantics.
- Split CLI default-sender management, credential/password selection, local
  sendmail, submission and mTLS orchestration into focused stages. Preserve
  interactive behavior, validation and output order, cancellation and credential
  ownership; add canonical-mail branch coverage.
- Simplify internal message, SMTP, TLS, credential-cache and report paths without
  hiding complexity behind new suppressions. Make cache allocation/reuse/empty
  cases explicit and make the sender-rewrite nil short-circuit explicit, resolving
  all eight NilAway diagnostics while preserving nil/empty behavior, cache
  ownership and validation precedence.
- Check meaningful fixture teardown/output failures, retain protocol-owned
  cleanup outcomes, replace avoidable shadowing and equivalent if-chains, make
  return paths explicit, and use checked conversions or proven bounded ranges.
  Keep assertions and synchronization while separating independent test concerns.
- Retain specifically justified exceptions for exact SDK/stdlib error adapters,
  report-finalization named returns, mandatory interface signatures,
  operator-selected certificate/key paths, intentional negative tests,
  deterministic fixture randomness and controlled subprocess isolation.
  DeepEqual snapshot tests contain no error values despite generic reachability
  through the configuration type. Exact `bufio.ErrBufferFull` identity remains
  deliberate: a reader error wrapping that sentinel must fail once, not replay
  input. New characterization verifies this against original production.

The 202 code-change dispositions include structural/readability improvements
and analyzer-proof improvements, not just bug fixes. The 135 exceptions are
visible, local and justified; they are not blanket package/file exemptions.
No cognitive-complexity, nesting or NilAway suppressions were introduced.

### Re-evaluation and final verification

Package-level race, coverage and three-platform analyses preceded the final
integration run. Re-evaluation identified an avoidable CLI exhaustive-switch
exception; it was replaced with explicit unsupported DNS types falling through
to the existing rejection path. Focused DNS race tests were repeated three
times and all three package reports rerun. Final accounting also preserved both
same-line conversion findings and the platform-specific NilAway coordinates.
Two DeepEqual diagnostics were retained as verified false positives rather than
weakening their full snapshot/ownership assertions.

The final integrated source passed:

1. `make test TEST_SHUFFLE=21434`: formatting, Linux lint gate, release-note
   extraction tests, the complete shuffled race suite and `go vet ./...`.
2. Serial Windows and Darwin fixed-baseline gates, followed by direct checks that
   all six authoritative full/incremental reports contain zero findings.
   The enabled/disabled analyzer inventories match their pre-change inventories.
3. `go build ./...` and Linux
   `go test -race -tags=native_smoke -run NativeSmoke -count=1 ./...`.
4. Compilation and linking of all three packages' native-tag test binaries for
   Linux/Windows/Darwin on amd64 and arm64: 18 successful binaries, without
   executing foreign binaries.
5. Root and internal-mail current tests against archived original production via
   Go overlays. Root coverage is 94.8% after extraction (93.1% before);
   internal-mail coverage remains 95.4%. Baseline profiles were rendered against
   original source and final profiles against matching final source, never by
   attributing an overlay profile to a changed AST.
6. Exact final source fingerprints, complete original-occurrence disposition
   matching, unchanged protected policy/dependency/entrypoint hashes, and
   `git diff --check`.

The fixed adoption baseline remains
`10f974b02c984122789c558e1ee594b49d1297cd`; no baseline retirement,
analyzer/threshold/exclusion changes, SDK/toolchain changes or CI/Make entrypoint
changes were used to reach zero. Session evidence retains source snapshots,
raw reports, complete dispositions, matching coverage profiles and validation
logs. Unrelated user changes remain excluded from the commit.

This completion is scoped to the configured Phase 11 reports and preserved
behavior, not every possible defect or editor advisory. Existing Markdown and
dependency-editor advisories and canonical-path workspace-alias diagnostics are
not clean-lint claims. Runtime validation in this reconciliation was Linux-only:
no new Windows/macOS native execution, performance claim, live corporate
DNS/AD/delivery pilot, push, tag or release is asserted.

### Historical commit checkpoints

**Report-refactoring commit checkpoint (2026-11-17):** the user authorized
committing the six completed report slices together after their separate
validation. Their execution records retain the pre-checkpoint uncommitted state
as historical evidence. This checkpoint accounts for **12 corrected findings and
one approved named-result exception**, reducing full findings from
**445/441/440 to 432/428/427** without changing the fixed adoption baseline.
Phase 11 remains open; this checkpoint does not authorize a push, tag or release.

**TLS and test-shadow commit checkpoint (2026-11-17):** the user authorized
committing the three completed TLS slices and the fifty-finding test-shadow
slice together after validation. Their execution records retain the
pre-checkpoint uncommitted state as historical evidence. This checkpoint
accounts for **53 corrected findings**: two TLS complexity reductions, one
promoted-selector correction and 50 test-local shadow corrections. Full findings
fall from **432/428/427 to 379/375/374**, with all three fixed-baseline gates
remaining clean and no policy changes. Full configured `make test` passed before
and after the naming batch; validated source/protected hashes were rechecked
before staging. Unrelated user changes are excluded. Phase 11 remains open;
this checkpoint does not authorize a push, tag or release.

The executive assessment and finding evidence describe the review baseline,
not an assertion that already resolved defects remain in current code.

**Fixture-return commit checkpoint (2026-11-17):** the user authorized
committing the completed fifty-finding fixture-return slice after its final
validation. Its execution record retains the pre-checkpoint uncommitted state
as historical evidence. This checkpoint corrects **50 distinct findings**
and reduces full findings from **379/375/374 to 329/325/324**, with zero
fixed-baseline findings. All validated source/protected hashes were rechecked
before staging; unrelated user changes are excluded. The next phase's scope
must respect the remaining contracts and historical dispositions. No push,
tag or release is authorized by this checkpoint.

## Executive assessment

The codebase is small, substantially tested, and has sound ownership and
delivery-safety foundations. It does not need a rewrite. The strongest areas are
explicit AD ownership, shared CLI/library transport, defensive certificate
configuration, no automatic SMTP replay, and precise distinction between
authentication, DATA acceptance, and mailbox delivery.

The main maintenance risk is behavioral complexity concentrated in CLI
orchestration and diagnostic generation. High statement coverage does not fully
cover those boundaries. Several specific correctness gaps should be fixed
before structural or performance refactoring:

1. Envelope addresses are decoded by the standard parser but are not consistently
   serialized back into valid SMTP mailbox syntax.
2. Header field-name validation is weaker than the stated RFC 5322 contract.
3. Socket closure on cancellation can lose context-error identity.
4. EXTERNAL authentication time and changing DC address inventories can be
   misreported.
5. Arbitrary report writers are called under the report-state mutex, allowing
   a callback into report state to deadlock, not just slow rendering.
6. A typed-nil certificate signer can panic during construction, and a malformed
   PEM entry can be skipped when a later certificate block is valid.

Resource concerns are real in structure, but their production significance has
not been measured: complete-message copies, repeated folded-header concatenation,
quadratic runtime aggregation, repeated TLS preparation, and report rendering
under a mutex. Benchmark and profile the performance work before changing
behavior or adding caches/concurrency. Writer reentry and retained-input
ownership are correctness work and must not wait for a performance threshold.

**Recommended strategy:** small, independently testable changes; correctness
first, orchestration tests second, measurement third, selective optimization
last. Preserve the existing public API and operational contracts unless an
explicit decision below authorizes otherwise.

## Scope, method, and evidence

The review covers all 34 tracked production Go files, the associated test
inventory, the Makefile, release-note scripts, GitHub build/release workflow,
and current user/developer documentation. Detailed independent reviews covered
the public library/transport/TLS/message path and the diagnostics/rendering path;
CLI configuration, credentials, input, storage, fallback, and CI were reviewed
directly. Third-party SDK internals were not audited.

For the plugin-guided second pass, those implementation paths and their
relevant tests were read again, not merely relabeled with skill names. Two
bounded independent reviews covered transport/library and reporting; the CLI,
OS adapters, test isolation, build gates, and execution plan were reassessed
directly. The plugin's coverage-adaptive safety net and staged-refactoring
workflow informed the task gates below. This is a quality/refactoring review,
not a comprehensive vulnerability or dependency audit.

The repository contains 5,675 production Go lines and 9,141 test Go lines across
43 test files. These are physical line counts, not complexity or quality scores.
Existing unrelated local changes to the ignore file and editor configuration
were excluded and left unchanged. Generated binaries and local credential/key
material were not inspected.

### Validation performed

| Check | Result / interpretation |
| --- | --- |
| `go test -race -shuffle=on -count=2 -coverprofile=<temporary-file> ./...` | Passed in the second review; no races detected in executed tests |
| Public library statement coverage | 93.2% |
| CLI statement coverage | 70.0% |
| Internal mail statement coverage | 92.6% |
| Combined statement coverage | 85.1%, weighted by statements, not the mean of package percentages |
| `go vet ./...` | Passed |
| `gofmt -l` on tracked Go files | No output |
| Release-note extraction tests | Passed |
| Windows amd64 CGO-free build and vet | Passed; cross-validation, not native execution |
| Darwin arm64 CGO-free build and vet | Passed; cross-validation, not native execution |
| Focused CLI credential/password/fallback/version/storage tests, repeated three times | Passed in the first review; not repeated as that exact selector in the second review |
| Focused shuffled CLI flag/report/input/SIGINT tests | Passed in the second review; recorded shuffle seed `1794593178716668121` |
| Full JSON test run | First-review evidence: 571 passing test/subtest events and three skipped events; not 571 independent top-level tests |
| Benchmarks and fuzz targets | No `Benchmark...` or `Fuzz...` functions found |
| New targeted probes | Typed-nil signer panic, skipped malformed PEM, retained inventory alias, and both writer-reentry deadlocks reproduced; temporary probes removed |

Coverage, vet, formatting, release-note tests, and the two cross-platform
build/vet checks were refreshed in the second review and agree with the first
baseline. The focused mTLS end-to-end test was also rerun: the library/protocol
cases passed, including concurrent calls, while its real-CLI subtest skipped
again because isolated loopback DNS port 53 was unavailable.

The writer-reentry probes intentionally timed out separate test processes at
two seconds; their stacks showed `Write` calling `Value` blocked on the already
held report mutex. Those expected reproduction failures are not failures of
the existing baseline suite. The typed-nil probe captured the panic explicitly,
and the mixed PEM probe observed one accepted certificate with no error.
These probes establish the mechanisms, not production incident frequency.
Temporary test files and working directories were deleted after execution;
only this review document is a lasting task change.

The skipped real-CLI mTLS subtest is significant:
[the fixture](../mtls_test.go#L213) only runs on Linux and skips when binding
`127.0.0.2:53` is denied. It skipped in this environment. The two subprocess
helper tests skip intentionally outside their child processes and are not
missing coverage by themselves.

Coverage measures executed statements, not protocol correctness, race freedom
under arbitrary schedules, branch coverage, native platform behavior, throughput,
or peak memory. No live AD/LDAP/SMTP pilot, production load profile, or native
Windows/macOS execution was performed. Passing tests are not evidence that the
performance hypotheses below are already operational problems.

Neither `gopls`, `golangci-lint`, nor `staticcheck` was installed in this
environment. The editor reference query also returned no Go reference provider.
Source reads/searches, the compiler, vet, and tests supplied the evidence;
there is no claim of semantic call-hierarchy or additional linter analysis.
No new tools or dependencies were installed for this documentation-only task.
Before a rename or extraction, obtain semantic references for the actual
target/build tags, or stop and explicitly review a compiler-backed reference
inventory rather than treating a text search as equivalent.

### How the Go skills affected the review

| Loaded skills | Applied review criteria | Result in this plan |
| --- | --- | --- |
| `golang-how-to`, `golang-refactoring`, `golang-gopls` | Map callers and public contracts; gate transforms on touched-path coverage; separate structure from behavior | Coverage tiers, per-task inventory, approval and stop gates |
| `golang-code-style`, `golang-naming`, `golang-structs-interfaces` | Readable control flow, consistent vocabulary, consumer-owned seams, copy safety | Small CLI stages and per-command dependencies, not package proliferation |
| `golang-error-handling`, `golang-safety` | Preserve `errors.Is`/`As`; retain independent failures; do not hide output errors or mutable aliasing | R01-R04, R06, R10; outcome-aware error assertions |
| `golang-concurrency`, `golang-context` | Goroutine ownership and exit/join paths, cancellation propagation, lock scope, deliberate cleanup detachment | R03/R10/R14 and lifecycle acceptance matrix |
| `golang-testing` | Behavioral assertions, test isolation, characterization before extraction, fuzz invariants and deterministic synchronization | R08 and explicit red/green versus characterization workflow |
| `golang-cli`, `golang-spf13-cobra` | Fresh command per test, `RunE`, injected writers, validation before effects, signal/exit compatibility | Preserve existing good Cobra structure; R04/R07/R08 |
| `golang-benchmark`, `golang-performance` | Profile first; repeated controlled comparisons; distinguish allocations from retained memory | R09/R11-R13 and serial measurement protocol |
| `golang-documentation`, `golang-lint`, `golang-continuous-integration` | Accurate API/examples, actionable repository-owned gates, honest native-test evidence | R04/R14/R15; incremental gates without replacing release tooling |

Generic plugin recommendations are not automatic requirements for this
repository. In particular:

- Keep the existing Cobra flag-only design; do not add Viper, a DI framework,
  structured-logging dependencies, containers, or GoReleaser merely to match a
  template.
- Keep useful existing names and package layout. Mandatory boolean prefixes,
  blanket acronym lowercasing, receiver renaming, and file-size rules are not
  reasons for an API break or a style-only rewrite.
- Nil reports are deliberately supported; nil versus empty slices can affect
  JSON. Do not normalize all nil values or add serialization tags to public
  structs without an established wire contract.
- A borrowed signer need not be copied, but must be immutable/concurrency-safe.
  Keep that documented ownership condition rather than promising impossible
  deep copies of arbitrary signers.
- Detached, bounded cleanup is intentional. Do not replace every background
  context or create abandon-on-timeout goroutines to satisfy a generic rule.
- Use `testing/synctest` only for suitable in-memory time/concurrency tests.
  Real sockets, subprocesses, console reads, and OS signal delivery still need
  explicit fixtures and watchdogs.
- Keep offline protocol fixtures in the ordinary safety net; a loopback socket
  alone does not make a test a live-service integration test.
- Do not upload private source, coverage, profiles, or credentials to a new
  external service as part of quality-gate adoption.

### Changes from the first review

- R01-R03 and R05-R14 remain evidence-backed findings/trade-offs, with their
  scope qualifications retained.
- R10 is now a correctness-first item: executable writer callbacks reproduced
  self-deadlocks in both verbose events and nonverbose final output.
- R06 now explicitly separates historical-address loss from demonstrated
  retained-input aliasing; snapshot aliasing under a held lock is not
  mislabeled as an existing race.
- New R16/R17 capture reproduced typed-nil construction and mixed malformed
  PEM behavior. New R15 makes the missing quality gates actionable without
  claiming hypothetical linter findings.
- R04 adds the GSSAPI-only ownership-comment correction; R13 distinguishes
  repeated material validation from per-operation root-pool construction.
- The execution plan now distinguishes characterization from defect tests,
  gates extraction on actual touched-path coverage, separates S/B/M changes,
  and specifies controlled serial benchmark comparisons.

## Current architecture and quality

| Area | State | Main maintenance concern |
| --- | --- | --- |
| [Public library](../ztmail.go) | Validated options, immutable configuration intent, borrowed AD owner, operation-local results | Warning/timeout contracts need alignment with actual behavior; message preparation crosses several transformations |
| [CLI](../cmd/ztmail/) | Good early checks for many flag conflicts; explicit password opt-in and source policy | One options struct combines flags, derived configuration, secrets/material, and execution/report state |
| [Credential selection](../cmd/ztmail/kerberos.go) | Explicit candidate/source attempts, failure retention, cleanup before fallback | Nested error construction and operation orchestration are harder to test than the selection helpers |
| [Message handling](../internal/mail/message.go) | Strong Bcc stripping, Resent handling, body preservation, sender rewriting tests | Mailbox serialization and field-name validation gaps; whole-message buffering/copying |
| [SMTP transport](../internal/mail/smtp.go) | Explicit TLS/authentication/acceptance states and no DATA replay | Context identity, sequential connection latency, and a large stateful delivery function |
| [TLS implementation](../internal/mail/tls_policy.go) | Strong copying, chain selection, scoped exceptions, and evidence | Repeated preparation deserves measurement; native verifier limitations must remain explicit |
| [Diagnostics](../internal/mail/diagnostics.go) | Shared tables and conservative evidence; error-aware output | Mutable report collection, string-based operation classification, and rendering under locks |
| [Build/release](../.github/workflows/build.yml) | Six cross-build targets, metadata checks, curated release notes, publication after uploads | Linux-only runtime tests; no performance/fuzz evidence or automated formatting gate |

### Style, type design, and documentation assessment

Formatting is clean, ordinary Go names and concrete configuration/result types
are generally clear, and there is no reason to split the three-package layout.
The existing [command constructor](../cmd/ztmail/main.go#L71) uses `RunE`,
silences duplicate framework errors, and allocates fresh flag state.
[Tests](../cmd/ztmail/main_test.go#L29) normally construct a fresh command.
The [terminal interface](../cmd/ztmail/password.go#L17) is a useful existing
consumer seam; keep its concrete OS implementations rather than inventing a
general application service container.

The most valuable readability work is separating raw options from operation
state (R07) and making long policy predicates readable without changing their
truth tables. For example,
[fallback eligibility](../cmd/ztmail/local_sendmail.go#L21) encodes important
delivery-safety exclusions; do not simplify it to a short broad retry check.
Table-driven tests must pin every exclusion before any helper extraction.
Compatibility aliases in [the CLI adapter](../cmd/ztmail/shared.go) and
type-erased formatting at an actual display boundary are not, by themselves,
design defects.

The README, library guide, implementation notes, and compiled examples provide
substantial onboarding. The warning and timeout wording still need the precise
corrections in R04/R14; the library guide already describes the borrowed signer
and multiple warning kinds more accurately than some API comments.
There is no tracked license or standalone contributor guide. License selection
is an owner/legal decision, not something an LLM should infer from the plugin's
license; clarify intended reuse terms if distribution requires it. A short
contributor section in the existing build guide is preferable to duplicating
documentation solely to satisfy a template.

### Foundations to preserve

- CLI-owned versus library-borrowed AD lifetime, independent per-call credential
  leases, and owner-managed SDK DNS/KDC/LDAP routing.
- Liberal IPv4-first host resolution from the SDK. Do not reinstate strict
  dual-family failure or introduce an application resolver bypass.
- Complete canonical LDAP lookup, bounded candidate racing, negative-result
  election, naming-context confinement, and loser cleanup.
- No plaintext/mechanism/native fallback from certificate modes; no automatic
  password retries; no fallback after uncertain DATA or failed cleanup.
- Caller input immutability, blind-header removal, null-envelope semantics, and
  configured sender versus canonical own-recipient distinctions.
- Strict default TLS verification and explicit reporting of configured and used
  exceptions. Do not simplify custom verification into a global bypass.
- Confirmed DATA acceptance remains accepted after QUIT/cleanup warnings.
  Generated testmail remains a pre-DATA snapshot and cannot prove its own delivery.
- JSON schema v2, stable table IDs, escaping/styling isolation, UTC validity
  boundaries, and conservative unavailable/not-applicable evidence.

### Ownership and cancellation checklist for execution

| Resource/work | Current ownership and limitation | Verification before changing it |
| --- | --- | --- |
| Application AD owner | Borrowed by library; owned/closed by CLI attempts | Library closes no caller owner; every failed CLI attempt closes exactly once |
| GSSAPI lease/context | Operation-local borrowing and protocol context | Release/close counts on success, setup errors, AUTH errors, and cancellation; mTLS acquires neither |
| LDAP race view | Lookup-local children, bounded detached cleanup | All winners/losers close; independent cleanup allowance is reported, not treated as an unlimited leak |
| SMTP connection | Operation-owned; canceled work closes transport | Canceled greeting/TLS/AUTH/envelope/DATA; no surviving loser connections or replay |
| Message-read goroutine | Private one-shot CLI isolation, buffered result; arbitrary reader may outlive cancellation | Caller returns; owned test pipes close and workers terminate; do not expose this as reusable generic cancellable I/O |
| Terminal/password input | Synchronous OS adapter; context checked around reads | Characterize actual signal/terminal behavior; do not claim `ctx.Err` interrupts a blocked read |
| TLS signer | Borrowed immutable/concurrency-safe implementation | Reject typed nil; valid custom signers remain supported; blocking signer methods are outside generic cancellation guarantees |
| Report state/output | Synchronized state; arbitrary synchronous writer | Independently owned retained inputs/snapshots; no writer call under the state mutex; preserve output error identity and ordering |

## Findings

Priorities denote remediation order, not vulnerability severity.
**P1** means correctness/contract work before refactoring; **P2** means important
maintenance or operational work; **P3** means conditional optimization.
Confidence applies to the observed mechanism, not to unmeasured impact.

| ID | Priority | Classification | Finding |
| --- | --- | --- | --- |
| R01 | P1 | Resolved in Phase 1 | Quoted mailbox local-parts lose required envelope quoting |
| R02 | P1 | Resolved in Phase 1 | Invalid header field names pass local preparation |
| R03 | P1 | Resolved in Phase 1 | SMTP cancellation can lose context sentinel identity |
| R04 | P2 | Resolved in Phase 2 | Warning/output handling differs across CLI, library, and fallback |
| R05 | P2 | Resolved in Phase 2 | EXTERNAL auth duration is categorized as handshake time |
| R06 | P2 | Resolved in Phase 2 | DC inventory updates replace historical address evidence |
| R07 | P2 | Resolved in Phase 3 | CLI orchestration mixes state and performs some configuration checks after input |
| R08 | P2 | Offline boundaries/fuzz and selected native smoke resolved; live/interactive limitations accepted | Real orchestration and native paths are less covered than helper contracts |
| R09 | P2 | Measured optimization resolved in Phase 4; unrestricted admission policy documented in Phase 5 | Message buffering, copying, and folded-header accumulation |
| R10 | P1 | Reentry resolved in Phase 2; owned snapshot/resource work resolved in Phase 4 | Arbitrary report output under the state mutex can self-deadlock |
| R11 | P2 | Measured sweep/formatting optimization resolved in Phase 4 | Quadratic runtime aggregation and repeated formatting work |
| R12 | P2 | Controlled latency/ownership gates resolved in Phase 5 | Sequential address dialing delays later reachable addresses |
| R13 | P3 | Measured immutable CA reuse resolved in Phase 4; further signer caching not justified | Immutable TLS material is prepared repeatedly |
| R14 | P2 | Resolved in Phase 2 | Complete-call timeout wording exceeds enforceable guarantees |
| R15 | P2 | Selected formatting/shuffled-test gates resolved in Phase 5 | Local review checks and test-isolation expectations are not enforced in CI |
| R16 | P1 | Resolved in Phase 1 | A typed-nil certificate signer can panic instead of returning an error |
| R17 | P2 | Resolved in Phase 1 | Strict CA-bundle loading can silently skip a malformed PEM block |

### R01. Envelope mailbox canonicalization

**Evidence:** [EnvelopeAddress](../internal/mail/message.go#L23) returns
`net/mail.Address.Address`, a decoded mailbox.
[Header recipient extraction](../internal/mail/message.go#L165) does the same.
[SMTP envelope commands](../internal/mail/smtp.go#L294) consume these strings.

For example, `"a b"@example.com` parses into `a b@example.com`. Explicit
recipients can reach an invalid `RCPT TO:<a b@example.com>` command; header
recipients can instead fail reparsing. An explicit sender may fail a later
rewrite after credential acquisition. These are inconsistent treatment of the
same valid mailbox syntax.

**Remediation:** centralize the supported envelope representation. Decide
whether to support quoted local-parts correctly or reject them explicitly at
initial validation. Do not strip quotes and assume the decoded value is
wire-ready. Do not use display-name serialization as an SMTP envelope.

**Acceptance:** table tests for spaces, escaped quotes, consecutive dots, simple
quoted local-parts, normal addresses, and null senders across argument/header
recipients and senders. Accepted cases produce exact valid envelope commands.
Rejected cases acquire zero credentials and open zero SMTP connections.
Existing From/Sender preservation and rewriting tests remain unchanged.

### R02. Header field-name validation

**Evidence:** [header scanning](../internal/mail/message.go#L111) verifies a
colon and nonempty name but not RFC 5322 `ftext`.
[Subsequent parsing](../internal/mail/message.go#L126) delegates to the
deliberately permissive standard mail parser. `Bad Header: value` and
`Bcc : value` can therefore pass the local validation layer; the latter does
not match the exact blind-header classification.

**Impact:** malformed headers are accepted despite the advertised RFC contract.
Differing downstream interpretation of noncanonical blind headers is a risk,
not a demonstrated disclosure in this review.

**Remediation:** validate each field name as ASCII bytes 33-57 or 59-126 before
classifying/copying it. Reject whitespace/control-character variants rather
than inventing normalization rules.

**Acceptance:** spaces, tabs, controls, non-ASCII names, empty names, and
whitespace before `:` fail locally before AD/SMTP work. Valid mixed-case
Bcc/Resent-Bcc and continuations remain completely removed. Preserve opaque body
bytes and existing latest-Resent-block behavior.

### R03. Cancellation identity at SMTP I/O boundaries

**Evidence:** [connection cancellation](../internal/mail/smtp.go#L155) closes
the socket. Subsequent errors, including
[EXTERNAL authentication failure](../internal/mail/smtp.go#L266), wrap the
resulting I/O error without consistently retaining `ctx.Err()`.
[Existing cancellation coverage](../internal/mail/smtp_mtls_lifecycle_test.go#L50)
checks interruption/evidence, not context identity.

**Remediation:** preserve the original socket/protocol cause and the applicable
context cause on failed operations terminated by cancellation/deadline.
Do not turn acknowledged acceptance into an error or classify every protocol
rejection as cancellation merely because cancellation happens later.

**Acceptance:** deterministic canceled/expired tests at greeting, AUTH, RCPT,
and DATA boundaries assert `errors.Is`. DATA uncertainty remains detectable
alongside cancellation when acceptance is unconfirmed; known acceptance remains
true with only subsequent warnings. Fallback eligibility tests must stay green.
Include canceled implicit TLS and STARTTLS fixtures, but do not assume that
every `HandshakeContext` error loses the sentinel; assert the actual boundary
behavior and retain the original TLS cause.

### R04. Warning and output semantics

**Evidence:** normal CLI cleanup/status output in
[the GSSAPI path](../cmd/ztmail/main.go#L365),
[submission status](../cmd/ztmail/main.go#L414), and
[certificate cleanup](../cmd/ztmail/mtls.go#L139) ignores writer errors.
[Native fallback](../cmd/ztmail/local_sendmail.go#L128) checks them and gives
post-submission output failure a no-retry classification.
[Result documentation](../ztmail.go#L110) and
[the compiled example](../example_test.go#L28) describe warnings too narrowly
as cleanup events, although TLS policy and certificate-only authorization
warnings can exist before acceptance and in tests/failed operations.
The [Mailer comment](../ztmail.go#L115) also says every call acquires a
lease/GSSAPI context, although certificate modes explicitly bypass them.

**Remediation:** first define and test a common outcome policy: operational
failure, confirmed acceptance with warnings, and successful submission with
failed status output. Then use a small shared CLI output helper rather than
silently dropping output errors. Update API comments/examples to distinguish
policy/authentication warnings from post-acceptance cleanup warnings, and
qualify lease/context ownership as applying to GSSAPI operations.

**Acceptance:** injected writers fail before and after acceptance in GSSAPI,
certificate, diagnostic, and native paths. Required pre-submission notifications
must not fail silently. Post-acceptance output failure never enables retry or
native fallback. Library warnings must not be interpreted as acceptance proof.
Do not add a general logging framework.

### R05. EXTERNAL authentication runtime attribution

**Evidence:** [runtime category matching](../internal/mail/debug_report.go#L280)
recognizes GSSAPI authentication specially, but other SMTP-prefixed operations
become handshake work. The transport records
[SMTP EXTERNAL authentication](../internal/mail/smtp.go#L265).

**Remediation:** explicitly classify both authentication operations. Keep
classification narrow rather than using a broad substring such as `auth`.

**Acceptance:** fixed-duration fixtures attribute GSSAPI and EXTERNAL solely to
SMTP auth, with empty and SMTP protocol labels. Terminal, plain, HTML, and JSON
representations agree. TLS-only mode must not invent an SMTP AUTH interval.

### R06. DC inventory address-history retention

**Evidence:** [inventory updates](../internal/mail/debug_report.go#L83) replace
same-endpoint entries when the new entry contains addresses.
[IP-based observation matching](../internal/mail/debug_report.go#L196) then
uses only the retained list. Sequential address A/B updates can lose previously
observed IP-only replies or distort their average.
For replies A=10 ms and B=30 ms, processing inventories A then B can report
one reply averaging 30 ms rather than two averaging 20 ms; reversing inventory
order can retain only A.

[Inventory ingestion](../internal/mail/debug_report.go#L45) also retains the
event shallowly. Endpoint/address slices therefore alias producer input.
Mutating an input slice can change later evidence without the report mutex;
this proves an ownership gap, not that current SDK producers actually perform
such mutations. It is separate from address-history replacement.

**Remediation:** merge/deduplicate independently owned address histories. Define
how current/retired metadata is selected; do not blindly let processing order
decide. Keep evidence history separate from claims about current availability.
Copy retained endpoint/address collections at ingestion, not only when rendering
a snapshot; a state mutex cannot protect external aliases.

**Acceptance:** sequential and reversed A/B inventory events, including
current/retired groups, produce one endpoint row containing both qualifying
replies and their correct average. Input slices remain unchanged. Canceled and
connection-only activity remains excluded from completed-response rows.
After ingestion, caller mutation must not alter retained results. Exercise
concurrent ingestion/rendering under the race detector, with independently
owned inputs rather than unsynchronized mutation of an input still in use.

### R07. CLI orchestration and validation ordering

**Evidence:** [options](../cmd/ztmail/main.go#L18) combines raw flags, derived
values, report state, credential material, and mode decisions.
[run](../cmd/ztmail/main.go#L227) handles configuration, input, credentials,
recipient policy, cleanup, delivery, and fallback in approximately 200 lines.
[Certificate submission](../cmd/ztmail/mtls.go#L103) duplicates parts of the
delivery lifecycle. Numeric DNS-server validation occurs in
[AD configuration](../cmd/ztmail/kerberos.go#L124), after normal message input.

A local probe using `--dns-server not-an-IP` and malformed message input produced
the message-structure error first, confirming this validation ordering without
contacting a gateway.

**Remediation:** extract a few cohesive stages: pure flag/config validation,
resolved target configuration, prepared message/envelope, and authenticated
submission. Keep execution-only fields separate from the flag configuration.
Move numeric DNS syntax checks ahead of stdin while reusing the same parser.
Do not move message reading before local fallback recipient handling or alter
the documented timeout exclusions.

**Acceptance:** invalid DNS syntax causes zero stdin reads, terminal prompts,
AD acquisitions, and network attempts. Existing explicit-default mTLS conflict
tests, saved sender precedence, no-input management modes, and fallback behavior
remain intact. Helpers should reduce duplication, not become a configurable
pipeline or introduce many tiny interfaces.

### R08. Coverage at orchestration and platform boundaries

**Evidence:** measured CLI coverage is 70.0%, compared with 93.2% and 92.6% in
the library and internal mail package. Key CLI function coverage:

| Function | Coverage |
| --- | --- |
| `run` | 51.7% |
| `openADAttempt` | 38.6% |
| `runCertificateSubmission` | 32.1% |
| `openADPassword` | 0.0% |
| `lookupDefaultSender` | 0.0% |
| Unix `platformDomain` and real terminal adapters | 0.0% |

Selection helpers and fake password reads are strongly covered, but they do
not exercise the complete real assembly. The
[CI test step](../.github/workflows/build.yml#L116) executes tests only on Linux
amd64; the other five targets are cross-builds.

**Remediation:** introduce narrow, per-command dependencies only at OS/AD/terminal
boundaries needed for deterministic orchestration tests. Avoid adding more
package-global mutable function hooks. Reuse existing protocol/AD fixtures.
Add pure resolver-configuration parsing tests and opt-in native smoke tests.

**Acceptance:** successful and failing full password-stage assembly, default-AD
sender lookup, GSSAPI/certificate cleanup, and pre-input validation are covered.
Tests assert call order, zero forbidden side effects, and exact cleanup counts,
not only error text. Native Windows/macOS validation is reported independently
of cross-compilation. The privileged CLI DNS fixture must either run in an
appropriate isolated environment or remain an explicitly documented skip.

**Plugin-guided safety-net assessment:** the percentages above are statement
coverage within functions, not branch coverage. Treat `run` as medium coverage,
`openADAttempt` and `runCertificateSubmission` as low coverage, and the zero
paths as characterization-first. A 92.6% transport package does not make the
CLI extraction safe. Before editing, list the specific branches touched and
prove the new tests execute them.

The existing [report-factory override test](../cmd/ztmail/diagnostics_test.go#L212)
restores its package-global hook with `t.Cleanup`; the
[signal helper](../cmd/ztmail/input_linux_test.go#L50) overrides parsing only
inside a terminating subprocess. These are not observed leaks or races.
They do constrain safe parallelism: do not add `t.Parallel` to tests mutating
globals or process environment, nor to tests sharing their consumers.
Prefer per-command function fields only where new coverage needs a seam.
The shuffled race rerun is evidence of the executed schedules, not a proof
that adding parallelism would be safe.

### R09. Message resource use and parsing work

**Evidence:** [input buffering](../internal/mail/message.go#L64),
[body copying](../internal/mail/message.go#L100), and
[sender rewriting](../internal/mail/message.go#L231) create complete-message
intermediates even when the library already owns input as `[]byte`.
[Folded-header accumulation](../internal/mail/message.go#L109) repeatedly
concatenates strings, giving quadratic copying as one folded value grows.
The reviewed paths do not enforce total-message, header, or recipient-count
limits before buffering/collection; callers or external infrastructure may
provide their own bounds.

**Impact:** large concurrent messages multiply memory pressure. Actual peak RSS
and CPU costs have not been measured; line counts and allocation sites are not
performance profiles.

**Remediation:** benchmark byte-slice and reader paths before changing them.
Consider an internal byte-slice preparation path, builder-based continuation
accumulation, and one final pass for privacy stripping plus sender rewrite.
Establish explicit message/header/recipient resource policies before claiming
bounded memory. Limits and their defaults are a product compatibility decision.

**Acceptance:** benchmark 1 KiB, 1 MiB, and 10 MiB messages; doubled folded-header
lengths; recipient lists; and multiple concurrent library calls. Record `ns/op`,
`B/op`, `allocs/op`, plus peak memory for concurrent runs. Preserve exact body
bytes, input immutability, and identical envelope/privacy semantics.
Any new limit fails explicitly before credentials and is documented/tested at
limit-minus-one, exactly-limit, and limit-plus-one.

### R10. Report snapshot ownership and locking

**Evidence:** [TestMessage](../internal/mail/testmail.go#L28) holds the report
mutex until it returns. Its [snapshot](../internal/mail/testmail.go#L52) aliases
mutable collections; that snapshot is currently protected against report-method
mutations by the held lock, so it is not itself a demonstrated race. Unlocking
prematurely without independent ownership would introduce one.
JSON, rendered bodies, multipart alternatives, and the final message use
[overlapping buffers](../internal/mail/testmail.go#L58).
Verbose [event output](../internal/mail/diagnostics.go#L70) and
[final output](../internal/mail/diagnostics.go#L234) also execute writer calls
under the report mutex. A blocking writer can stall observer callbacks.

There is also an unconditional reentry problem:
[Value](../internal/mail/debug_report.go#L20) acquires the same nonrecursive
mutex. If a supplied writer's `Write` records a `Value`, the call chain is
`Line` (verbose) or `Finish` (even nonverbose) -> lock -> `Write` -> `Value` ->
lock again. The callback cannot return to unlock the outer call, and context
cancellation cannot break the mutex cycle. This is a correctness defect,
independent of message size or measured contention.

Completed traces and inventory are retained without explicit collection caps
in [debug collection](../internal/mail/debug_report.go#L35); issue collections
are also uncapped. This is not evidence of a leak: normal CLI SDK trace/inventory
registration is debug-gated, reports are generally one-shot, and exchanges are
counted rather than retained as event objects. Large or unusually long
diagnostic invocations still need measurement and an explicit retention policy
before claiming bounded memory.

**Remediation:** first separate state synchronization from arbitrary output:
never call the supplied writer under the report-state mutex. Preserve output
ordering and retained writer errors. A separate output mutex alone does not
solve callbacks that recursively produce more output; define that reentry
contract explicitly instead of adding another undocumented lock cycle.
Then, as a separate measured optimization, capture an independently owned
snapshot under the state lock, render outside it, and reuse derived tables.
Do not replace the mutex with an asynchronous queue that loses events or
silently drops writer failures.

**Acceptance:** concurrent event recording and snapshot generation passes race
tests and preserves coherent pre-DATA snapshots. Original data cannot mutate a
captured snapshot. Decoded MIME bodies, JSON tables, and escaping remain
equivalent. A slow renderer must not unnecessarily serialize unrelated observer
updates after snapshot capture.
Callback-writer tests record `Value` from verbose `Line` and nonverbose `Finish`
and must complete under a bounded test-process timeout. Writer failures still
match via `errors.Is`, and output remains ordered. Keep deliberate-deadlock
reproductions in a timed subprocess rather than leaking an abandoned test
goroutine into the suite.

### R11. Diagnostic aggregation and formatting complexity

**Evidence:** [runtime aggregation](../internal/mail/debug_report.go#L301)
builds approximately two boundaries per span and scans all spans between
boundaries: O(N squared). Testmail computes overlapping table work for multiple
representations. [Domain formatting](../internal/mail/report_table.go#L349)
compiles a regular expression repeatedly, including technical-value fragments.

**Remediation:** benchmark first. If material, use sorted start/end events with
active category counts, retaining precedence and overlap accounting. Compile
domain formatting once per render context, not in an unbounded global cache.
Build shared snapshot tables once and adapt them to each output format.

**Acceptance:** 1,000/2,000/4,000-span benchmarks establish scaling and allocation.
An event-sweep implementation should approach O(N log N); a proposed target is
less than 3x runtime when doubling N, measured repeatedly rather than enforced
as a noisy CI wall-clock assertion. Nested/overlapping category totals, threshold
filtering, prompt exclusion, zero-duration observations, and HTML/text/JSON
selection remain equivalent.

These are primarily diagnostic/testmail costs; normal-send throughput impact
has not been established.

### R12. Sequential relay-address dialing

**Evidence:** [relay dialing](../internal/mail/smtp.go#L390) tries addresses
serially and gives each a share of the remaining deadline. Two candidates with
a 60-second remaining budget can let the first stalled address use roughly
30 seconds before the second is tried. This is a mechanism-based estimate,
not a measured production incident.

**Remediation:** first add a stalled-first/reachable-second fixture and measure
latency. Decide whether a per-attempt cap is sufficient or whether a bounded,
staggered connection race is justified. Preserve SDK-approved numeric endpoints.

**Acceptance:** an agreed latency target is met under the fixture, total deadline
is honored, concurrency is bounded, and every losing connection closes.
Failover stays strictly before authentication and DATA. No connection-racing
change may introduce SMTP replay or extra authenticated submissions.

### R13. Repeated TLS preparation

**Evidence:** [library construction](../ztmail.go#L214) prepares authentication;
[delivery configuration](../internal/mail/config.go#L43) prepares it again.
Certificate copying/parsing and [custom-root preparation](../internal/mail/tls_policy.go#L129)
repeat work for individual operations.
Distinguish DER/selector cloning and validation from root-pool assembly:
[TLS delivery setup](../internal/mail/tls_auth.go#L77) constructs server roots
during an operation, not during `New`. The review does not claim that
construction itself builds a reusable root pool.

**Remediation:** only if benchmark profiles show material cost, retain immutable
prepared material in the constructed mailer. Keep operation-local TLS configs,
callbacks, hostname/actual-time verification, and authentication evidence.
Do not cache acceptance, exceptions, certificate validity, or mutable signers.

**Acceptance:** repeated mTLS operation benchmarks demonstrate meaningful CPU or
allocation improvement. Existing configuration-copy isolation, alternate-chain,
expiration, and concurrent-call race tests remain unchanged.

### R14. Timeout and blocking-I/O contracts

**Evidence:** [Options.Timeout](../ztmail.go#L79) promises a complete-call bound.
[LDAP racing cleanup](../internal/mail/ad.go#L96) uses a separate,
cancellation-detached five-second allowance. Message preparation is synchronous,
and report output goes to an arbitrary writer.
An arbitrary borrowed signer's `Sign` implementation can also block; closing
the transport cannot interrupt arbitrary code executing inside that method.
[CLI input isolation](../cmd/ztmail/input.go#L23) intentionally returns on
cancellation without being able to stop arbitrary reader work.

**Remediation:** state the actual network/operation deadline, separate cleanup
allowance, synchronous CPU work, and arbitrary-reader/writer limitations.
Do not claim general cancellation of blocking Go interfaces. Keep CLI input
isolation private; repeated canceled calls with uninterruptible readers are not
a suitable reusable library service primitive.

**Acceptance:** delayed-cleanup fixtures demonstrate the documented allowance;
writer/input cancellation behavior is specified. If strict total latency is
required, agree on a context-aware I/O/ownership contract before implementing
it. Do not detach or abandon owned AD/racing sessions to make a timeout test pass.

The [CLI timeout help](../cmd/ztmail/main.go#L160) already correctly excludes
message/credential input and distinguishes per-stage password mode.
[Password reading](../cmd/ztmail/password.go#L147) calls a synchronous terminal
method; checking the context before/after it cannot interrupt that call.
The normal [SIGINT context](../cmd/ztmail/main.go#L48) and message-reader
isolation are separate mechanisms. Document and characterize principal/password
input and DATA/cleanup interruption before changing signal handling. SIGTERM
and distinct exit codes are policy decisions, not currently promised behavior.

### R15. Reproducible quality gates and maintainer workflow

**Evidence:** [make test](../Makefile) runs race tests, vet, and release-note
tests; [CI](../.github/workflows/build.yml#L116) reuses that target. Neither
enforces formatting, shuffled order, coverage reporting, or module tidiness.
There is no tracked repository-owned linter configuration. The
[build guide](build.md#L54) documents today's checks correctly, but not a
targeted-refactor safety net or benchmark comparison protocol.

**Impact:** the clean review baseline can drift without CI noticing formatting
or test-order dependence. This is an enforcement gap, not evidence that the
current code is misformatted, dependencies are untidy, or a missing linter
would necessarily find bugs.

**Remediation:** add a non-mutating formatting gate and reproducible shuffled
tests first. Emit local coverage/function reports where maintainers can inspect
them; do not gate on a blanket package percentage. If module-tidiness checks are
adopted, run them in an isolated clean checkout with the pinned toolchain and
private-dependency access, and fail on a changed manifest rather than silently
committing generated updates. Consider a pinned, minimal `golangci-lint` or
`staticcheck` baseline only after choosing actionable checks and measuring the
existing warning set. Keep current release machinery.

**Acceptance:** intentionally misformatted code fails the formatting gate
without modifying files; a captured shuffle seed can reproduce a failing run;
offline protocol tests remain ordinary CI tests; new linter suppressions are
specific and justified. Update the existing build guide with commands, native
versus cross-build limits, and the new maintainer workflow. Do not introduce
coverage-upload services or choose licensing terms without approval.

### R16. Typed-nil certificate signer safety

**Evidence:** [certificate preparation](../internal/mail/tls_credentials.go#L54)
checks whether `PrivateKey == nil` and whether it satisfies `crypto.Signer`.
A typed-nil `*ecdsa.PrivateKey` satisfies that interface and is not an empty
interface. Calling [signer.Public](../internal/mail/tls_credentials.go#L73)
then dereferences nil. [Public construction](../ztmail.go#L214) reaches this
preparation path, so invalid caller configuration can panic instead of returning
an error.

**Remediation:** reject nil underlying signer values before invoking their
methods, with a clear configuration error. Keep support for valid custom
signers and the documented borrowed-key contract. Do not recover arbitrary
panics to hide implementation defects, and do not hardcode support only for
two standard-library key types.

**Acceptance:** valid certificate DER paired with typed-nil RSA, ECDSA, and
custom pointer signers returns an error without panic or network I/O.
Valid custom signers, mismatched-key rejection, configuration-copy isolation,
and concurrent certificate operations remain supported.

### R17. Strict CA-bundle PEM parsing

**Evidence:** [CA-bundle decoding](../internal/mail/tls_credentials.go#L142)
checks the starting marker, then calls `pem.Decode`. That decoder can search
onward for a decodable block. A malformed certificate block followed by a valid
certificate can therefore be skipped rather than rejected, contrary to the
loader's explicit malformed-PEM policy. Existing invalid-input tests cover
standalone failures, not malformed blocks preceding valid ones.

**Remediation:** validate each successive PEM block without silently skipping
non-whitespace input or an undecodable block. Reuse the standard DER/x509 checks;
do not implement certificate parsing or relax trust policy.

**Acceptance:** invalid-base64 first/valid second, valid/malformed/valid,
unmatched end markers, unexpected block types, and malformed trailing material
fail explicitly. Whitespace-separated valid CA bundles continue to work.
Failures occur during local configuration, before credentials or SMTP work.

## Phased remediation plan for an LLM

Each task below is a bounded change, normally one commit. Run it against current
source, not blindly against the line numbers in this review. Do not implement
all phases as one large patch.

### Execution rules and approval gates

This document authorizes no production refactoring. Before starting a selected
task, present a short inventory containing the exact symbols/files/callers,
public contract impact, risk, verification commands, and whether each change
is **S** (structure-preserving), **B** (behavioral correction/policy), or
**M** (measurement/tests/docs/tooling, no production behavior change).
Obtain sign-off on that scope. Package
moves, exported API changes, deletion, new dependencies, resource defaults,
output/exit policies, and untested native paths require an explicit decision.
Do not manufacture a license or remove exported code based only on in-module
reachability.

One task/patch carries one change category. A bug fix and a helper extraction
are separate steps even when touching the same function. Correctness-first
means fixing a demonstrated defect before optional broad refactoring, not
using a bug fix as permission for an untested structural rewrite. A tiny seam
needed to reproduce a defect must be justified as part of its test harness.

| Coverage of actual touched functions/lines | Safety net before a structural change |
| --- | --- |
| High, roughly at least 80% | Read uncovered branches and contract assertions; semantic rename/extract where available; focused build/vet/tests after each step |
| Medium, roughly 40-80% | Add targeted tests first; confirm green on unchanged behavior and that coverage reaches the intended paths; then transform |
| Low, below 40%, or touched lines unexecuted | Characterize current behavior and side effects first using the smallest consumer-owned seam; no substantial extraction/package move until the net exists |

These are review tiers, not CI acceptance percentages. Contract assertions,
cleanup counts, and branch-specific fixtures take precedence over the number.
For a correctness fix, add a regression that fails for the known defect, then
fix it and return to green in that same bounded task. Do not commit a failing
baseline as if it were a completed safety-net phase. For a structural refactor,
characterization tests must pass on the old implementation before it changes.

Record dependencies per task, not just phase number. Shared files impose
serialization even on logically independent tasks; a tree-wide rename runs
alone. Independent, file-disjoint tasks may use separate worktrees only after
ownership and dependencies are agreed. Stop if current code invalidates a
finding, a compatibility decision is missing, or checks cannot reach the
claimed behavior; update the finding instead of forcing the planned patch.

### Phase 0: establish a reproducible baseline and decisions

**Dependencies:** none. **No production behavior changes.**

1. Re-run race tests, vet, formatting, and release-note tests; capture package
   coverage and explicit skips outside the repository.
2. Inventory regression cases for R01/R02/R03/R05/R06/R10/R16/R17 and the current
   orchestration characterization gaps. Reproduce defects locally; their
   failing tests belong with the corresponding correction task, not in a
   permanently red baseline commit.
3. Confirm the product decisions: quoted local-part support versus early
   rejection; message/header/recipient limits; output failure after acceptance;
   dial-latency target; timeout/cleanup guarantees.
4. Add benchmark fixtures for messages, folded headers, TLS preparation,
   runtime spans, domain formatting, and report assembly. Use synthetic
   fixtures without real credentials or network dependencies.

**Exit gate:** baseline reproducible; failures correspond to specific findings;
choices are recorded in related documentation/tests. Performance tasks remain
pending until measurements justify them.

#### Phase 0 execution record

**Scope authorized:** tests, synthetic benchmarks, and the existing review/build
documentation only. No production behavior, API, dependency, version, release,
or CI changes. The input baseline is review commit `293a326`; application source
remains the reviewed `1d08ad5` baseline. The user requested Phase 0 execution and
a detailed commit, not implementation of all open findings.

**Approved policy decisions (2026-11-13):**

| Decision | Approved later-phase contract | Verification needed when implemented |
| --- | --- | --- |
| Quoted mailboxes | Support valid quoted SMTP local-parts consistently; do not silently decode into invalid wire syntax | Exact `MAIL FROM`/`RCPT TO` for quoted spaces, escaped quotes, ordinary quoted text and dot cases, across explicit/header/canonical/saved sender paths; null-envelope semantics unchanged |
| Message/header/recipient bounds | Preserve existing unrestricted behavior; document caller-side size/concurrency/admission bounds | No new implicit default cap or rejection; fixtures include representative large messages, folded headers and recipient lists |
| Required output before acceptance | Return writer failures explicitly; do not proceed when a required notification fails | Inject failures before credentials/submission; assert no forbidden downstream effects |
| Status output after confirmed acceptance | Preserve known acceptance and return a detectable no-retry output error; never replay or fall back | Acceptance remains distinguishable from uncertain DATA; retain writer cause via `errors.Is`; exact CLI exit/report behavior covered across GSSAPI, mTLS, testmail and native fallback |
| Relay connection latency | In the deterministic stalled-first/reachable-second fixture, start the second attempt within one second, subject to the total deadline | Use a controlled admitted-address/dial fixture; choose the smallest sufficient cap or staggered policy in Phase 5; bound concurrency and close every loser before AUTH/DATA |
| Deadline and cleanup | Keep operation/network deadlines and the separate bounded five-second cleanup allowance; exclude arbitrary blocking reader/writer/signer code | Assert applicable context identities and owned cleanup counts; document the allowance and exclusions rather than promising strict complete-call wall-clock latency |

These decisions authorize later behavior corrections only within their selected
task. They do not introduce a new public error type, schema version, SIGTERM
policy, SMTP retry, or implementation-level dial algorithm during Phase 0.
The one-second dialing target refers to starting an attempt in the fixture,
not completing TLS/authentication or guaranteeing real-network delivery time.
Do not label a known accepted message as having uncertain DATA solely because
its status writer failed; preserve both outcome and no-retry classification.

**Regression inventory:** the correction task must first reproduce its defect
with a failing behavioral assertion, then fix it and return to green. Phase 0
retains an inventory and successful fixture tests, not a permanently failing
suite or tests that enshrine bugs as correct.

| Finding / target | Regression input and observed gap | Desired assertion / later task |
| --- | --- | --- |
| R01, shared mailbox preparation | `"a b"@example.test` decodes into an unquoted local-part; explicit/header recipient and later sender reparse differ | Supported mailbox produces valid exact envelope syntax at every surface; invalid syntax rejects before AD/SMTP (P1-A) |
| R02, header classification | `Bad Header: value`, `Bcc : hidden@example.test`, tabs/control/non-ASCII names | Reject invalid `ftext` before blind-header classification; valid mixed-case/folded Bcc and latest Resent behavior preserved (P1-B) |
| R03, transport errors | Cancellation closes a live socket; greeting/AUTH/envelope/DATA errors can wrap I/O without the context sentinel | Canceled/expired greeting, implicit TLS, STARTTLS, GSSAPI/EXTERNAL, RCPT and DATA assert `errors.Is`; DATA uncertainty and acknowledged acceptance stay independent (P1-C) |
| R05, runtime category | Exact operation `"SMTP EXTERNAL authentication"` with empty or SMTP protocol | Attribute only to SMTP auth, not handshake; TLS-only must create no AUTH interval; all output representations agree (P2-A) |
| R06, retained inventory | Same endpoint receives address A then B (and reversed); IP-only successful replies A=10 ms, B=30 ms; caller later mutates input | Both replies count, average is 20 ms, retained evidence owns its inputs; current/retired metadata policy is explicit; failed/canceled/connection-only observations excluded (P2-B) |
| R10, writer reentry | Writer `Write` calls `report.Value`; verbose `Line` or nonverbose `Finish` holds the same report mutex | Timed subprocess completes without deadlock; ordering and writer error identity remain; no dropped observer updates (P2-D) |
| R16, constructor | Valid certificate DER with typed-nil ECDSA/RSA/custom pointer signer | Constructor returns configuration error, never panics; valid custom signers and borrowed-key isolation remain (P1-D) |
| R17, CA loader | Invalid-base64 certificate block followed by a valid PEM certificate; valid/malformed/valid and malformed suffix variants | Reject every malformed/skipped block during configuration; valid whitespace-separated bundles succeed (P1-E) |
| R04, outcome/output policy | Inject required pre-submission and post-acceptance writer failures in every submission mode | Preserve writer cause and known acceptance, prohibit replay/fallback, and align warning/API/example wording (P2-C/P2-E) |
| R07, DNS validation order | `--dns-server=not-an-IP` with malformed message stdin | Fail numeric DNS syntax with zero stdin reads/prompts/AD/network; intentional order change isolated from structural extraction (P3-C) |

The current CLI DNS-order probe used an isolated saved-sender directory,
explicit `--domain`, disabled native fallback, and malformed input. It observed
two stdin reads and a local message-structure error before DNS validation, with
no submission. Its temporary test file was removed. This establishes order,
not a current credential or network side effect.

**Orchestration characterization backlog (R08):**

| Boundary / baseline function coverage | Existing safety net to preserve | Additional characterization before Phase 3 extraction |
| --- | --- | --- |
| `run`, 51.7% | Flag conflicts, test-mode no-input behavior, saved sender precedence and SIGINT message input | Stage order and output failures on successful GSSAPI/mTLS/testmail and every failed stage; exactly one owner close; zero forbidden fallback/replay |
| `openADAttempt`, 38.6% | Credential/source/principal helper behavior and protected LDAP/transport fixtures | Owner creation/acquire/identity/ticket/mail failure order, exact lease release/owner close counts, cleanup failures retained |
| `runCertificateSubmission`, 32.1% | Sender/recipient rejection and explicit credential-flag conflicts; mTLS protocol/library cases | DNS-only owner lifetime and cleanup success/failure, no Kerberos/LDAP/native work, post-acceptance output policy |
| `openADPassword`, 0.0% | Fake terminal read/write/cancellation and source-fallback selection tests | Full source configuration -> terminal -> prompt -> close/clear -> timed AD acquisition assembly, explicit principal pinning and exactly one terminal close |
| `lookupDefaultSender`, 0.0% | Injected lookup management/storage tests and precedence | Real adapter assembly without live AD: bounded owner cleanup, host-no-mail rejection and no save on lookup/cleanup/output failure |
| Native host/console adapters | Cross-compilation; real-CLI message SIGINT fixture on Linux | Opt-in native Windows/macOS host/config/terminal checks; do not claim platform coverage from a cross-build |

Use per-command consumer seams only when a fixture needs them. Existing tests
restore the global report-factory override with `t.Cleanup`; the parser override
is subprocess-local. Do not parallelize environment/global-mutating tests or
introduce a global hook merely to avoid constructing a local dependency.
The additional characterization belongs to Phase 3's safety-net step, not
untested production extraction during Phase 0.

**Fresh defect reproduction results:** temporary, explicitly labeled probes
were executed against the unchanged production source and removed afterward.
They observed defects rather than asserting that these behaviors are correct.

- R01: the explicit quoted recipient produced `a b@example.test` without an
  error; the equivalent `To` header failed reparsing with `mail: no angle-addr`.
  Explicit and canonical sender rewrite paths failed with
  `sender rewrite requires a single bare mailbox`.
- R02: `Bad Name`, `Bcc ` and `Bcc` followed by a tab were accepted and copied,
  including their continuation, when explicit recipients were supplied.
- R03: cancellation after a loopback connection opened but before its greeting
  returned `SMTP greeting: ... use of closed network connection`.
  `ctx.Err()` was `context.Canceled` and the error matched `net.ErrClosed`,
  but neither context sentinel matched; zero security contexts were created.
  The later regression must use the original socket error and context identity,
  not a fabricated successful result.
- R05: a 100 ms `"SMTP EXTERNAL authentication"` interval in a 200 ms snapshot
  was counted as 100 ms handshake plus 100 ms other, not authentication.
- R06: A/B inventory updates followed by 10/30 ms IP replies retained one reply
  averaging 30 ms. Mutating the producer's retained address slice also removed
  a previously matching 10 ms observation.
- R10: verbose `Line` and nonverbose `Finish` with a writer callback to `Value`
  each independently hit a two-second test-process watchdog. Stacks showed
  `Value` waiting on the outer call's already held state mutex. Both subprocesses
  terminated; no blocked probe goroutine remains in the ordinary suite.
- R16: a typed-nil RSA signer passed interface/nil checks and panicked in
  `Public`, reached from `cloneClientCertificate`. The probe explicitly
  recovered the panic to record it; no production recovery was added.
- R17: a `CERTIFICATE` PEM block containing `not-base64!`, followed by a valid
  synthetic CA, returned one accepted root and no error.

**Persistent offline benchmark fixtures:**

| Files / benchmark family | Dimensions | Ordinary fixture verification |
| --- | --- | --- |
| [Message fixtures](../internal/mail/message_bench_test.go): `PrepareMessage`, `PrepareLocalMessage`, `ApplySender` | Each: 1 KiB/1 MiB/10 MiB complete messages; 1/2/4/8/16 KiB folded continuation payload; 1/10/100/1000 recipient dimensions (36 variants total) | Body preservation, blind-header stripping, recipients/deduplication, sender rewriting, immutable inputs; valid bounded-length body lines |
| [TLS fixtures](../internal/mail/tls_credentials_bench_test.go): `PrepareAuthentication`, `ServerRoots` | Chain dimensions 0/1/2/4/8 crossed with bundle dimensions 0/1/8/32/128 (25); replacement pools 1/8/32/128 (4) | Deterministic synthetic Ed25519 keys/certificates, issuer signatures and distinct roots, selectors, input copy isolation |
| [Runtime fixtures](../internal/mail/debug_report_bench_test.go): `RuntimeBreakdown` | 1000/2000/4000 spans with nested/overlapping categories, varying timeline lengths and untracked gaps (3) | Category precedence, accounted totals and prompt/untracked separation on synthetic timestamps |
| [Formatting fixtures](../internal/mail/report_table_bench_test.go): `FormatDomain`, `ReportTableRender` | Plain, terminal-color, HTML crossed with 10/100/1000 fragments (18) | Shortening/render output, literal values and appropriate escaping/format behavior |
| [Report fixtures](../internal/mail/testmail_bench_test.go): `TestMessage` | Small/medium/debug-rich: 10/100/1000 warning observations; rich case includes 1000 spans and one DC (3) | MIME structure, independently readable JSON schema v2, coherent pre-DATA snapshot and output content |

All 89 variants use `b.Loop`, exclude fixture generation from timed work, check
errors/output shapes, and report allocation. Message benchmarks report byte
throughput. Sender rewrite uses pre-cleaned input rather than implicitly
measuring a second preparation pass. Recipient dimensions also contain a
deduplicated explicit argument and two blind recipients. Folded labels describe
continuation payload, not total header bytes. Plain domain formatting is an
identity path, not evidence that colored/HTML formatting has negligible cost.

TLS fixtures deliberately use replacement roots to avoid native/system-store
variability. They measure DER validation/cloning and root-pool preparation, not
PEM loading, TLS handshakes, or AD operations. Synthetic key material must not
be used as real credentials. `TestMessage` itself still creates current-time
snapshots, random MIME boundaries/message IDs and preparation timings; fixture
tests check structural/coherent output rather than byte identity. Preparation
trace accumulation is reset outside timing so repeated iterations do not
silently increase the measured workload.

**Baseline and verification evidence (2026-11-13):**

- Input baseline: `293a326`, Go 1.26.9, Linux amd64, QEMU Virtual CPU 2.5+,
  16 exposed virtual CPUs, Linux `6.12.113+deb13-amd64`. Measurements ran with
  `GOMAXPROCS=1`; this is a shared VM, not an isolated performance laboratory.
- Initial JSON race/coverage run used shuffle seed `1794593178716668121` and
  `-count=1`; 571 passing test/subtest events and three intentional/environment
  skips. Coverage: library 93.2%, CLI 70.0%, internal mail 92.6%, weighted
  combined 85.1%.
- Fixture validation (`-run='^TestBenchmark' -count=1`) passed 60 test/subtest
  events. Every benchmark variant passed a `-benchtime=1x` smoke run.
- After both implementation/probe tasks finished, all 89 variants were measured
  serially with `-run='^$' -bench='.' -benchmem -count=10 -benchtime=200ms`.
  All 890 samples completed; the variant inventory exactly matched the smoke
  run. No benchmark, profile, build, or race suite was run concurrently with
  this capture by this task.
- Final JSON race suite repeated the fixed seed twice (`-count=2`), passed
  1262 test/subtest events, and retained the same coverage. The two intentional
  subprocess helpers and privileged CLI DNS subtest each skipped once per
  repetition. There were no failed test events or observed races.
- Vet, native build, non-mutating formatting, release-note tests, Windows amd64
  and Darwin arm64 CGO-free build/vet passed. Cross-builds are not native tests.
  No live AD/KDC/LDAP/SMTP pilot was performed.
- Raw JSON, coverage/function reports, fixture validation and 890 benchmark
  samples were captured outside the checkout in the session evidence directory.
  Reproduction files were removed; no generated test binary, profile, or
  credential material is included in the commit.

Representative medians below are **baseline observations, not improvement
claims or CI thresholds**. Times are rounded; allocation can vary with
production-generated report metadata. See the
[build guide](build.md#refactoring-baseline-and-offline-benchmarks) for commands
to recapture every variant and for longer controlled comparison/profile runs.

| Target | Median time | Median B/op | Median allocs/op |
| --- | --- | --- | --- |
| Reader message, 1 KiB | 14.4 us | 15,712 | 117 |
| Reader message, 1 MiB | 1.99 ms | 4,261,068 | 13,910 |
| Reader message, 10 MiB | 27.4 ms | 55,089,418 | 138,088 |
| Reader folded payload, 4 KiB | 83.6 us | 221,320 | 324 |
| Reader folded payload, 8 KiB | 217 us | about 714,889 | 520 |
| Reader folded payload, 16 KiB | 635 us | 2,552,464 | 909 |
| Runtime, 1000 spans | 15.3 ms | 289,338 | 461 |
| Runtime, 2000 spans | 58.6 ms | 715,146 | 865 |
| Runtime, 4000 spans | 230 ms | 1,509,488 | 1671 |
| TLS preparation, chain=2/bundle=8 | 73.0 us | 34,632 | 366 |
| Replacement root pool, 32 CAs | 264 us | 102,848 | 1145 |
| Small report, 10 observations | 1.34 ms | about 495,556 | 3746 |
| Medium report, 100 observations | 7.88 ms | 3,489,444 | 25,661 |
| Rich report, 1000 observations/spans | 213 ms | 73,229,676 | 550,541 |

Runtime span doubling took about 3.83x and 3.92x in this bounded capture,
consistent with R11's structural quadratic concern. Folded-header allocations
also grow superlinearly. This prioritizes later controlled profiling, not an
optimization in Phase 0 or certification of normal-send throughput/peak memory.
There is no before/after candidate or `benchstat` significance claim, and no
tool/dependency installation was needed. Performance tasks remain pending
until representative materiality and functional-equivalence gates are met.

**Phase 0 completion re-evaluation:**

| Exit criterion | Evidence / disposition |
| --- | --- |
| Reproducible current baseline and explicit skips | Fixed-seed before/after JSON, function coverage, build/vet/format/release checks; outside-checkout evidence |
| Regression inventory and local reproductions | R01/R02/R03/R05/R06/R10/R16/R17 reproduced; R04/R07/R08 boundary cases and characterization backlog recorded; temporary probes removed |
| Product decisions confirmed | Quoted-mailbox support, unrestricted resource behavior, outcome-aware output errors, fixture dial target, and deadline/cleanup policy explicitly approved |
| All requested synthetic benchmark families present | Five fixture files, nine families, 89 variants; ordinary fixture assertions plus complete smoke and ten-sample serial capture |
| No premature production fixes or optimizations | No production source/API/dependency/CI/version changes; no red regression suite, silent policy assumptions, throughput claims or blanket linter additions |
| Persistent execution guidance | Approved decisions, inventory, dimensions, baseline results and recapture commands committed in existing documentation with the fixtures |

No Phase 0 exit criterion remains unresolved. At that phase's completion,
R01-R17 remained **open**, **pending
their selected correction**, or **pending measurement/accepted resource policy**
as described above; completing the baseline phase did not close those
production findings. In particular, R10/R16 were correctness-first later
tasks, not optional optimizations. The next task required a selected, independently
approved Phase 1 correction or Phase 2 diagnostic correction; do not infer
authorization to run the remaining phases from the Phase 0 commit.

### Phase 1: correct message and cancellation contracts

**Dependencies:** baseline and task-specific regressions. Only P1-A needs the
mailbox policy decision; P1-B and P1-C do not depend on that choice.

| Task | Findings | Allowed scope | Required verification |
| --- | --- | --- | --- |
| P1-A | R01 | Shared mailbox parsing/serialization and envelope tests | Exact SMTP command fixtures; no credentials/network for rejected input |
| P1-B | R02 | Header scanning/classification and message tests | Malformed-name rejection; Bcc/Resent/body preservation |
| P1-C | R03 | SMTP error boundaries and lifecycle tests | Context sentinels plus DATA uncertainty/known acceptance |
| P1-D | R16 | Certificate signer validation and constructor tests | Typed-nil errors; valid custom signers; zero network effects |
| P1-E | R17 | Strict local CA-bundle parser and loader tests | Malformed/valid mixed bundles rejected; valid bundles unchanged |

P1-A and P1-B touch shared parsing code: execute serially unless file ownership
is explicitly coordinated. P1-C can be independent. P1-D and P1-E share
certificate-loading code and run serially; neither needs the mailbox decision.

**Exit gate:** focused tests pass, then `go test -race ./...` and `go vet ./...`.
No sender, recipient, authentication, acceptance, or fallback changes outside
the explicitly tested corrections.

#### Phase 1 execution record (2026-11-13, completed)

**Starting commit:** `a5c3c09`; application 0.3.1, AD SDK 0.8.3 and Go 1.26.9
unchanged. The five-task inventory, including directly coupled canonical AD
mail, CLI/native/saved-sender and public-library surfaces, was explicitly
approved. No Phase 2 correction, exported signature, dependency, CI, version,
release or push change was made.

Each correction began with a failing regression against its original
implementation. The tests reproduced decoded quoted-mailbox output, accepted
invalid header names, lost SMTP context identity, a typed-nil signer panic and
malformed PEM blocks skipped before valid ones. Re-evaluation found two
additional coupled gaps: SDK 0.8.3 rejected quoted canonical AD mail entirely,
and EOF/timeout-shaped errors from local GSSAPI token callbacks could acquire
false cancellation identity. Both were corrected and covered before the final
phase check; they were not left as deferred findings.

| Exit criterion | Verified behavior and evidence |
| --- | --- |
| P1-A / R01, coherent mailbox representation | Shared bare-mailbox serialization preserves necessary local-part quoting/escaping and normalizes unnecessary quotes. Explicit/header recipients, sender rewrites, canonical/self-recipient fallback and saved/native paths agree. Exact library MAIL/RCPT commands cover spaces, quotes, backslashes, consecutive dots and quoted atoms; shared tests also cover edge dots, quoted `@`, IPv4 domain literals and existing UTF-8 local addresses. Null envelopes, aliases, input/body isolation and recipient deduplication retain existing tests. |
| Canonical AD coupling | Ordinary validation still uses SDK `directory.CanonicalMail`; an invalid-mail-only local extension handles supported quoted local-parts because SDK 0.8.3 cannot. Tests preserve primary/fallback selection, non-substitution of aliases, validation of all SMTP aliases and fallback values, complete/unique attributes, stored ASCII/length restrictions and untouched directory entries. SDK search/routing/ownership remain unchanged. |
| P1-B / R02, strict header names and privacy | Byte-oriented `ftext` validation precedes classification/copying in preparation and sender rewriting. Exhaustive non-CR/LF/colon byte tests distinguish allowed ASCII from controls/non-ASCII; separate cases cover empty names, embedded CR, whitespace before the colon and orphan continuations. Mixed-case/folded blind fields, quoted recipients in the latest Resent block and opaque bodies are preserved/stripped as intended. Public GSSAPI/mTLS/mTLS-EXTERNAL invalid-mailbox tests abort before acquisition or resolution; malformed CLI headers never invoke the fake native MTA. |
| P1-C / R03, stage-specific cancellation | Canceled/expired fixtures cover greeting, EHLO, implicit TLS, STARTTLS command/handshake/post-TLS EHLO, GSSAPI/EXTERNAL, MAIL/RCPT, DATA command/write/response and QUIT. Failed network boundaries retain original I/O causes plus applicable context identity. Deadline-timer lag is inferred only for a network timeout at an elapsed context deadline. Protocol/security/token errors remain independent of late cancellation, including EOF/timeout-shaped local token failures. Unconfirmed DATA remains uncertain; confirmed DATA remains successful with context-bearing QUIT warnings. |
| P1-D / R16, signer safety and ownership | Guarded reflection rejects underlying nil values before calling signer methods. Four signer shapes (RSA, ECDSA, Ed25519 slice, custom pointer) fail both preparation and public construction. Two valid-custom-signer cases and existing key-match/copy/concurrent certificate tests remain green. No panic recovery, type whitelist or key ownership change. |
| P1-E / R17, non-skipping PEM | Isolate each certificate entry and reject interior/nested markers before standard decoding. Eighty malformed-entry combinations cover prefix/interior/suffix placement, base64/DER failures, headers, mismatched/unmatched markers and trailing material; six valid LF/CRLF/whitespace/no-final-newline bundles succeed. Existing trust and file-permission/FIFO policies remain unchanged. |
| Integration, ownership and delivery safety | Combined focused corrections pass twice with race detection; the broader SMTP/GSSAPI/certificate lifecycle selector passes three repetitions after token-error re-evaluation. Full shuffled race/coverage suite passes twice, including existing acceptance/no-replay/fallback, lease/context cleanup, copy isolation, native fake-MTA and benchmark-fixture tests. |
| Build and documentation | Native build/vet/CLI link, CGO-free Windows amd64 and Darwin arm64 cross-build/vet/CLI links, Go formatting, diff whitespace and release-note extraction tests pass. Direct library/usage/implementation contracts and Unreleased changelog are updated. Cross-builds are not native Windows/macOS or live AD validation. |

The final full-suite command was:

```sh
go test -json -race -shuffle=1794593178716668121 -count=2 \
  -coverprofile="$EVIDENCE_DIR/coverage.out" ./... > "$EVIDENCE_DIR/tests.json"
go tool cover -func="$EVIDENCE_DIR/coverage.out" > "$EVIDENCE_DIR/functions.txt"
```

It recorded **2,428 passing test/subtest events**, zero failures and six skip
events (three distinct tests, each repeated twice): the intentional
`TestSMTPTestTLSHelper` and `TestSIGINTMessageHelper` subprocess helpers, and
`TestLibraryMTLSEndToEnd/cli` because isolated port 53 is unavailable.
Statement coverage is public library **93.2%**, CLI **70.0%**, internal mail
**93.4%**, weighted total **85.9%** (Phase 0: 85.1%). Function-level coverage and
the exact behavior matrix above were checked; aggregate coverage alone is not
the exit criterion. Raw JSON/coverage evidence is retained outside the checkout.

**Completion decision:** no Phase 1 exit criterion remains unresolved.
R01/R02/R03/R16/R17 are closed; R04-R15, including the correctness-first R10
writer reentry defect, retain their existing findings/policies and later-phase
gates. This phase makes no throughput, general blocking-callback cancellation,
live AD or native-platform certification claim.

### Phase 2: repair diagnostic fidelity and public wording

**Dependencies:** Phase 0 fixtures; independent of Phase 1 except shared tests.

1. P2-A: fix R05 with exact operation classification.
2. P2-B: fix R06 with address-history ownership and explicit metadata policy.
3. P2-C: align warning/timeout comments, compiled examples, and user docs
   (R04/R14). Keep the outcome policy explicit before changing CLI output errors.
4. P2-D: fix arbitrary-writer reentry under the report-state mutex (R10)
   independently of performance work; preserve output ordering and failure
   identity. This correctness task may precede Phase 1's unrelated parsing
   tasks and requires no benchmark threshold.
5. P2-E: implement the approved CLI output/outcome policy (R04) with injected
   pre-/post-acceptance writer failures. Keep it separate from P2-C's wording
   and Phase 3's structural consolidation.

**Exit gate:** terminal/plain/HTML/JSON tests agree; concurrent inventory tests
pass under race detection; no schema bump unless a deliberate schema change is
separately authorized.
P2-A/P2-B share diagnostic aggregation code and run serially. P2-D precedes
the snapshot-lock optimization P4-C; P2-B's input ownership also precedes that
optimization. P2-E requires the Phase 0 output-policy decision and P2-C's
matching contract wording.

#### Phase 2 execution record

**Approved scope:** P2-A through P2-E only. Writer callbacks may update report
state and enqueue finite recursive `Line` calls in synchronous FIFO order.
They must not finalize, flush or call the output barrier from inside `Write`.
No schema, dependency, timeout-budget, credential-selection, native-fallback
eligibility or later-phase orchestration/performance redesign was authorized.
The output policy intentionally changes previously swallowed failures into
explicit errors.

| Task | Implemented behavior and exact evidence |
| --- | --- |
| P2-A / R05 | Exact GSSAPI/EXTERNAL operation matching with empty/SMTP protocol labels; unrelated authentication-like names remain excluded. `TestRuntimeSMTPAuthenticationClassification` and `TestRuntimeSMTPAuthenticationRepresentations` cover terminal/plain/HTML/JSON and TLS-only absence. |
| P2-B / R06 | Ingestion copies advertised/current-candidate/retired endpoint collections and every nested address slice. Raw generation/health metadata is preserved. Aggregates use identity plus independently owned, deduplicated historical addresses, not arrival-selected health. `TestDCInventoryHistoryAcrossGroupsAndGenerationOrder` preserves A=10ms/B=30ms as two replies averaging 20ms in either order. Ownership, concurrent ingestion/rendering and immutable DNS unions have dedicated race regressions. |
| P2-C / R04/R14 | Public comments, compiled example and user/maintainer docs distinguish policy/authentication/cleanup warnings from acceptance and GSSAPI leases from DNS-only certificate ownership. Deadline wording excludes arbitrary blocking code and synchronous CPU work, describes awaited detached cleanup, and does not promise strict total-call latency. |
| P2-D / R10 correctness | State mutation/enqueueing occurs under the report mutex; one synchronous FIFO drainer writes outside it. The first writer/short-write error is sticky, subsequent writes stop, and independent operation errors survive. Timed subprocesses cover `Value` and finite recursive `Line` callbacks from verbose `Line` and concise `Finish`, plus a slow writer. Concurrent state/output ordering and the output barrier are race-tested. |
| P2-E / R04 | Shared tracked-output/check/join helpers enforce stage boundaries and retain distinct causes without repeating a shared writer failure. Known acceptance plus failed required output has an internal accepted/do-not-retry marker; output alone never creates uncertain DATA or permits replay/native fallback. Tests cover GSSAPI/mTLS/EXTERNAL, no-email test/testmail, configured/used TLS notices, QUIT/security/credential/DNS cleanup, direct short writers and native exit-zero/copy-error outcomes. |

**Re-evaluation and coupled corrections:**

- Confirmed both original writer deadlocks in bounded child processes before
  changing synchronization. No production output worker or abandoned goroutine
  was introduced. Render/testmail CPU work remains under the state mutex:
  P4-C snapshot optimization and retention/resource policy are still open.
  Final re-evaluation also reproduced reentry through writer/operation
  `error.Error` callbacks: wrapping/rendering those errors now happens outside
  the state mutex. Three additional timed subprocess cases retain error
  identity and prove callback state updates finish.
- Concise reports emit at finalization, not when initial checks are recorded.
  An initial hypothesis that a broken concise writer must prevent acquisition
  was rejected. No zero-byte probe writes or forced verbosity were added.
  Only a failure of actually emitted required output gates subsequent work.
  `TestLibraryConciseReportOutputFailurePreservesOutcome` retains both the
  already-performed operation failure and final writer failure in all modes.
- Followed the output policy through credential source/principal fallback,
  configuration, acquisition, tickets, LDAP and cleanup. New red/green
  credential fixtures prove failed setup output prevents acquisition, preserves
  independent source errors and stops further source/principal/password
  fallback. Direct skipped-identity warnings and every password prompt write
  detect short writes; a failed trailing newline clears the acquired password.
- Native `Wait` can return a stdout/stderr copy error despite process exit
  zero. That is known acceptance, unlike nonzero/unknown process outcomes.
  Regression tests assert DATA/native submission once, no replay/fallback,
  preserved genuine uncertainty, original writer causes and cleanup causes.
- Repeated checkpoints initially duplicated already-retained writer errors.
  Shared-cause and distinct-cause regressions now enforce one rendering of each
  failure without losing its `errors.Is` identity or accepted classification.
  Concise DNS credential summaries also leave output-classified failures
  intact, so DNS wording cannot hide a required-output failure or no-retry
  classification.
- `TestLibraryWarningsDoNotImplyAcceptance` covers both certificate modes,
  Send/Test, controlled resolver failure and `Accepted=false`.
  Deterministic fixtures prove a blocking final writer and synchronous lease
  cleanup are awaited past the operation deadline. DNS-owner cleanup receives
  a live detached five-second context after parent cancellation/expiry.
  An initial full run found a test-fixture scheduling ambiguity from equal
  parent/child deadlines, not a production failure. The cleanup fixture now
  deliberately uses a shorter parent deadline and passed 20 race repetitions.

**Final verification:**

- Focused diagnostic/history/writer and output/cleanup matrices passed repeated
  race runs; the integrated selectors passed twice after parent integration.
- Full `go test -json -race -shuffle=1794593178716668121 -count=2
  -coverprofile=<outside-checkout> ./...`: **2,688 passing test/subtest events**,
  zero failures and six existing helper/CLI-fixture skip events. These are
  events across two repetitions, not independent top-level test counts.
- Statement coverage: public library **93.1%**, CLI **70.2%**, internal mail
  **93.2%**, weighted total **85.8%**. Covered statements increased from
  2,609/3,037 in Phase 1 to 2,788/3,251; new guarded error/cleanup and CLI/AD
  branches change the denominator. The 0.1-point weighted decrease is not
  treated as proof of a missed phase gate or hidden by removing code/tests.
  Inventory cloning, runtime classification, report draining/barriers, output
  check/join helpers and accepted/DNS cleanup helpers have 100% function
  coverage. Real credential/native orchestration coverage remains Phase 3 work.
- Native build/vet/link and version smoke, Windows amd64 and Darwin arm64
  CGO-free build/vet/link, Go formatting, whitespace and release-note checks
  passed. Cross-builds are not native-platform/live-AD certification.
- Raw JSON, coverage/function reports and red evidence remain outside the
  checkout. Dependencies, public signatures, JSON schema v2, normal concise
  report timing and application version remain unchanged.

**Completion decision:** no approved Phase 2 exit criterion remains unresolved.
R04/R05/R06/R14 and R10's writer-reentry correctness defect are resolved.
R07-R09/R11-R13/R15 and R10's measured snapshot/resource work remain open.
Later phases are not implicitly implemented or authorized.

### Phase 3: simplify CLI orchestration with boundary tests

**Dependencies:** agreed output/timeout policy from Phases 0/2.

1. P3-A (**S**, after an **M** characterization step): create minimal per-command OS/terminal/AD seams and characterize
   currently weak orchestration branches (R08).
2. P3-B (**S**, requires P3-A coverage of affected paths): extract pure
   target/config validation, reusing existing endpoint parsing without changing
   error/side-effect order.
3. P3-C (**B**, requires P3-B and pre-input regression): move numeric DNS
   validation before stdin (R07). Test the intentional error-order/UX change.
4. P3-D (**S**, requires P3-A and agreed R04 policy): separate raw options from
   operation state and extract a few cohesive stages. Consolidate duplicated
   cleanup/status policy only after the corresponding behavioral task is green.

Avoid a wholesale rewrite of `run`, new global hooks, or a separate abstraction
for every branch. Maintain direct, readable ownership and control flow.

**Exit gate:** full success/failure stage-order tests, exact owner/lease/terminal
cleanup counts, and unchanged password timeout/fallback policy. Package coverage
should not regress without explaining moved or removed statements; prioritize
assertions on actual effects over a blanket coverage percentage.

#### Phase 3 execution record (2026-11-13, completed)

**Starting commit:** `570d8bb`. The P3-A through P3-D inventory, narrow
per-command dependency boundaries, intentional DNS-validation order change
and separate structural/behavioral commits on the current branch were
explicitly approved. Application 0.3.1, AD SDK 0.8.3, Go 1.26.9, public library
signatures and JSON schema v2 are unchanged. No push, tag, release, CI change
or later-phase optimization is part of this phase.

| Step | Persisted implementation and verification |
| --- | --- |
| P3-A, `08c4991` | Add a private per-command dependency value for host discovery, current user, controlling terminal, AD acquisition, DNS-only owner, shared delivery and native fallback. Keep real source/password/default-sender/certificate assembly on the exercised path. Bind lease release and owner close callbacks when resources are acquired so tests execute the production `Close` path and count each resource exactly. |
| P3-B, `c78b0af` | Extract pure target normalization and numeric endpoint parsing without changing the existing validation/effect order. Preserve defaults, normalization, error wording and endpoint order; reject partial endpoint success. |
| P3-C, `ba4dd6d` | Move numeric DNS validation to pre-effect command/runtime/default-AD-lookup entry points. Red regressions reproduced stdin reads and host discovery before invalid-DNS errors. The green matrix covers send/test/testmail/default-AD/mTLS/EXTERNAL and hostname, unspecified, multicast and zero-port endpoints, with zero stdin reads and zero boundary calls. Local show/set/unset actions still ignore unused AD DNS. |
| P3-D, `112be25` | Separate raw `commandFlags` from fresh `operationOptions` containing execution-only report/own-mail/management state and prepared certificate/trust. Use a syntax-tree migration for private callers and fixtures. Extract `preparedSubmission`, target/message preparation and GSSAPI submission; retain direct control flow and the distinct AD/DNS-only cleanup policies rather than adding a generic pipeline. |

The gopls CLI was unavailable. Editor symbol references mapped the existing
`options` callers before migration; compiler, repeated characterizations,
native vet/build and cross-vet/build checked the resulting private type change.
No new dependency or editor/project instruction file was needed.

**Re-evaluation against the exit gate:**

- Complete Cobra executions cover GSSAPI, mTLS and EXTERNAL send/test/testmail,
  source/owner/delivery failures, known acceptance and genuine DATA uncertainty,
  cleanup errors/warnings, eligible relay and host-discovery fallback, and
  cleanup failure prohibiting native fallback. Tests assert ordered effects
  and exact lease release, AD owner, DNS owner and terminal close counts.
- Password tests run real configuration/principal/secret assembly with injected
  user/terminal/acquisition boundaries. Cases include ordinary send, successful
  default-AD persistence, user/terminal-open/prompt/password/terminal-close/
  owner-close failures and cancellation during credential input. Read password
  bytes are cleared; failed lookups do not persist a sender. Windows source
  ordering includes SSPI before password without claiming native SSPI execution.
- Deterministic `testing/synctest` tests verify the exact one-second operation
  budget after three seconds of message input, and a fresh password-acquisition
  budget after expired source attempts plus two seconds of prompt time.
  Existing native fallback eligibility and parent-context behavior remain
  covered; no deadline is moved across the input boundary.
- Additional final regressions distinguish independent delivery and cleanup
  errors in all authentication modes, preserving both `errors.Is` causes and
  prohibiting replay after cleanup failure. Required-output failures before/
  after host discovery, before/after AD acquisition, before delivery, at test
  cleanup and after known acceptance assert exact remaining effects/cleanup.
  The original output cause appears once; accepted output is not uncertain DATA.
- Saved sender versus explicit/null sender, authenticated own-recipient policy,
  host accounts without canonical mail, host testmail recipient fallback and
  rejected host-default persistence are exercised through the complete command.
  Existing explicit-default certificate conflicts and local no-input management
  tests remain green.
- Two independent commands execute concurrently under the race detector, each
  with its own dependencies/domain/report/trust; each reuses its parsed flags
  for another execution and receives a fresh report and prepared trust state.
  The test preserves Cobra's repeatable-flag semantics: reparsing a StringArray
  flag appends by design, so the second execution reuses the already parsed
  inputs instead of treating intentional append behavior as state leakage.
- Final assertion re-evaluation also confirmed that accepted-output and
  pre-acceptance output use distinct markers. The new tests assert that existing
  contract rather than incorrectly requiring both markers for accepted output.
  These fixture corrections required no production behavior change.

**Final verification:**

```sh
go test -json -race -shuffle=1794593178716668121 -count=2 \
  -coverprofile="$EVIDENCE_DIR/phase3-final.cover" ./... \
  > "$EVIDENCE_DIR/phase3-tests.json"
go tool cover -func="$EVIDENCE_DIR/phase3-final.cover"
```

- **2,934 passing test/subtest events**, zero failures, six skip events across
  the two repetitions. The three distinct skipped tests are unchanged:
  `TestSIGINTMessageHelper` and `TestSMTPTestTLSHelper` are subprocess helpers;
  `TestLibraryMTLSEndToEnd/cli` requires unavailable isolated DNS port 53.
- Statement coverage: public library **93.1%** (148/159), CLI **83.6%**
  (910/1,088), internal mail **93.2%** (1,906/2,045), weighted total **90.0%**
  (2,964/3,292). Phase 2 reported CLI 70.2% and weighted total 85.8%.
  The new seams/stages change statement totals; this is not branch coverage.
- Actual dependency-backed function coverage is orchestration `run` **91.4%**,
  `prepareSubmission` **87.9%**, `runGSSAPISubmission` **91.5%**,
  `openADPassword` **90.6%**, `lookupDefaultSender` **76.2%**,
  `runCertificateSubmission` **91.2%** and `loadAuthenticationOptions` **82.6%**.
  Thin system-backed wrappers are separate functions and some remain uncovered;
  wrapper percentages are not presented as coverage of the real assembly.
  `openADAttempt` is **47.5%**: injected acquisition boundaries do not certify
  real KDC/ticket/LDAP exchange or native terminal/domain adapters.
- Full CLI shuffled race tests passed twice before the structural extraction
  commit. Additional ownership/output/sender/isolation selectors passed twice;
  the final repository suite above includes them. Native vet/build/CGO-free CLI
  link and linked `--version`, Windows amd64 and Darwin arm64 CGO-free
  cross-vet/build/link, formatting, whitespace and release-note checks passed.
- JSON/coverage/function reports and DNS red evidence are retained outside the
  checkout. Temporary linked binaries and the one-off syntax-tree actuator
  are removed at closeout; unrelated ignore/editor changes are preserved.

**Completion decision:** all approved Phase 3 exit criteria are satisfied.
R07 is resolved; R08's CLI boundary characterization is complete, while its
native-platform/real-terminal/live-AD validation remains explicitly Phase 5
work. R09/R11-R13/R15 and R10's measured snapshot/resource work remain open.
No scalability/performance improvement or live-environment certification is
claimed, and Phase 4 or later work is not implicitly authorized.

### Phase 4: implement only measured resource improvements

**Dependencies:** Phase 0 benchmarks; stable Phase 1 message semantics.

| Task | Findings | Trigger | Scope / stop condition |
| --- | --- | --- | --- |
| P4-A | R09 | Material message allocation or folded-header cost | Byte-slice path/builder; preserve public input and body semantics |
| P4-B | R11 | Superlinear runtime rendering confirmed | Event sweep and render-scoped domain formatter; no global cache |
| P4-C | R10/R11 | Lock time or overlapping buffers material, after P2-B/P2-D correctness | Owned snapshot and table reuse; no dropped observations |
| P4-D | R13 | TLS preparation material in repeated-operation profiles | Immutable prepared material only; per-call verification unchanged |

Use `-benchmem`, repeated runs, and CPU/heap profiles when appropriate.
Record actual before/after results, environment, and message/trace sizes.
Do not merge an optimization merely because it allocates fewer objects on one
tiny fixture. Avoid `sync.Pool` for secrets or messages without a demonstrated
need and explicit ownership/clearing rules.

#### Measurement protocol

1. Introduce deterministic synthetic benchmarks using `b.Loop` on the pinned
   Go toolchain. Construct fixtures outside timing, check error/results, and
   ensure outputs are consumed. Keep parsing/report benchmarks separate from
   network/TLS handshake fixtures.
2. Capture baseline and candidate serially on the same otherwise idle host,
   CPU/toolchain, `GOMAXPROCS`, build flags, and fixture sizes. Do not compare
   numbers from parallel agents, race-enabled binaries, or different Go
   versions. On a shared/busy host, report the limitation and rerun rather than
   declaring a marginal improvement.
3. For selected targets use, for example,
   `go test -run='^$' -bench='<target>' -benchmem -count=10 -benchtime=1s <package>`.
   Compare distributions with `benchstat` when the measurement task provides
   that tool; ten samples are a starting point, not proof of significance.
   Record uncertainty and both relative and absolute changes.
4. Profile CPU/allocation hotspots before changing algorithms or adding
   caching. Distinguish `alloc_space` from retained `inuse_space`; `B/op` is
   not peak RSS. Measure concurrent-message retained memory/peak RSS and
   operation latency separately at agreed concurrency and SDK capacity.
5. For locks, measure representative observer latency and use mutex/block
   profiles where applicable; a long noncontended render may not appear in
   a contention profile. Preserve arbitrary-writer correctness independent of
   whether a latency optimization is warranted.
6. Define materiality before optimization: representative sizes, scaling
   target, acceptable small-input regression, memory ceiling, and required
   functional output. R11's suggested doubling ratio is a repeated benchmark
   assessment, not a flaky CI timer assertion. If there is no stable/material
   benefit, keep the existing simpler implementation and close with evidence.

**Exit gate:** agreed improvement on representative workloads, no substantial
regression on small messages, byte/decoded-MIME equivalence, and full race suite.
If profiles show negligible cost, close the task with evidence and keep the
simpler existing implementation.

#### Phase 4 execution record (2026-11-14, completed)

The user authorized all four Phase 4 targets and confirmed **four concurrent
calls**. Application 0.3.1, AD SDK 0.8.3, public options/APIs, JSON schema v2,
delivery semantics and unrestricted input/observation limits remain unchanged.
This phase does not authorize a release, push/tag, Phase 5 connection policy or
new resource limits.

**Approved gates and measurement conditions**

- At least **20% representative time** or **25% allocated-byte improvement**;
  no statistically supported **greater than 10% small-input slowdown**.
- Four-call peak-RSS increase at most **10%**. RSS and retained heap are separate
  measurements, not inferred from allocated bytes or added across processes.
- Runtime doubling below **3x** in repeated measurements, not a CI timer
  assertion. If rendering contention is material, observer wait falls at least
  **75%**.
- Linux amd64, QEMU Virtual CPU 2.5+, kernel 6.12.113+deb13-amd64, Go **1.26.9**,
  `GOMAXPROCS=1`. Benchmarks/profiles/builds were run serially on a shared VM;
  external load was not controllable. Four goroutines do not establish
  four-core throughput. Repeated comparisons use ten samples and `benchstat`.
- Fresh baseline binaries and profiles were captured before editing. Each
  target is compared with its isolated preceding implementation, not credited
  with another target's gain. Memory samples use five isolated processes per
  case and Linux `wait4` maximum RSS in KiB. Original-source overlays use the
  canonical checkout path; distinct build IDs were checked. An alias-path
  overlay that silently selected candidate source was rejected.
- Public message benchmarks execute actual `Client.Send` preparation and stop
  at an explicit offline resolver failure before relay I/O. Report fixtures
  generate actual MIME/JSON and retain returned messages at a four-call barrier.
  TLS fixtures execute complete loopback mTLS submissions, optional EXTERNAL,
  exact received message, one DATA and QUIT. Their server allocations/crypto
  are included; they do not certify corporate DNS/AD or production SMTP latency.

**Implemented changes and measured results**

| Target / isolated workload | Before -> after | Interpretation |
| --- | --- | --- |
| P4-A reader, 10 MiB | 24.81 -> 16.20 ms; 52.54 -> 42.01 MiB/op | Time -34.71%; 138,096 -> 122 allocations |
| P4-A folded value, 16 KiB | 594.3 -> 130.1 us; 2,492.9 -> 341.8 KiB/op | Time -78.11%, bytes -86.29%; linear accumulation |
| P4-A public preparation, 1 KiB / 1 MiB / 10 MiB | 18.82 -> 13.91 us / 2.576 -> 0.573 ms / 25.364 -> 7.003 ms | Time -26.07 / -77.76 / -72.39%; 10 MiB bytes -60.40% |
| P4-A reader, 1 KiB | 15.42 -> 14.38 us | No small-input regression |
| P4-B runtime, 1,000 / 2,000 / 4,000 spans | 15.337 -> 0.536 ms / 59.951 -> 1.107 ms / 230.832 -> 2.281 ms | Time -96.50 / -98.15 / -99.01%; bytes -65.75 / -72.42 / -73.93% |
| P4-B runtime doubling | Ten paired maximum ratios 2.185 and 2.096 | Every measured doubling below 3x |
| P4-B runtime, 0 / 5 / 10 / 100 spans | Time -69.31 / -11.82 / -24.35 / -77.03% | Empty/untracked fast path avoids event storage |
| P4-B formatting, small / medium / rich MIME | 1.241 -> 0.785 ms / 7.651 -> 4.361 ms / 156.75 -> 87.48 ms | Time -36.78 / -43.00 / -44.20%; bytes -48.18 / -52.98 / -51.15% |
| P4-C observer mean / maximum wait | 45,152.39 -> 27.10 us / 45,190.5 -> 106.8 us | -99.94 / -99.76%, exceeding the contention gate |
| P4-C owned snapshot, small / medium / rich Finish | Time +7.01 / +2.68 / +2.78% | Required ownership has a measured cost, below 10% |
| P4-C owned snapshot, small / medium MIME | Time +2.61 / +5.64% | No substantial small-input regression |
| P4-C table/buffer reuse, small / medium / rich MIME | 253.1 -> 188.0 KiB/op / 1.571 -> 1.397 MiB/op / 34.08 -> 27.06 MiB/op | Bytes -25.71 / -11.05 / -20.61%; rich saves about 7 MiB/call |
| P4-C table/buffer reuse, small / medium / rich MIME | Time -6.93 / -9.10 / -4.36% | Savings are not merely an allocation-count change on a tiny input |
| P4-D repeated TLS, 32 roots, 1 KiB, mTLS / EXTERNAL | 2.836 -> 2.376 ms / 2.870 -> 2.426 ms | Time -16.24 / -15.45%; time alone is not the materiality proof |
| P4-D same complete operations | 372.7 -> 184.7 KiB/op / 372.8 -> 184.7 KiB/op | Bytes -50.46 / -50.45%; material repeated-operation benefit |
| P4-D one root, 1 KiB | No supported time change; bytes about -4% | Client-certificate-only cost does not justify additional caching |
| P4-D 32 roots, 1 MiB | Allocated bytes -5.17%; time changes -3.72 / +2.30% | No claim of a comparable large-message or network speedup |

Material rows above are supported by repeated distributions, not one-shot
smoke timings. `benchstat` reports `p=0.000` for the key message, runtime,
formatter, observer, table-allocation and TLS-allocation gains (`p<0.001` at
its display precision). The small standalone formatting paths were sampled
longer when noise made the first comparison inconclusive: coloured ten-fragment
formatting had no supported change (`p=0.853`), HTML was +1.14%, and the other
small/no-op helpers did not show a supported slowdown greater than 10%.

**Four-call maximum-RSS evidence**

| Case | Before -> after median KiB | Change |
| --- | --- | --- |
| Public preparation, 1 MiB | 31,912 -> 28,708 | -10.04% |
| Public preparation, 10 MiB | 222,940 -> 126,192 | -43.40% |
| Snapshot rendering, separate reports | 60,784 -> 61,488 | +1.16% |
| Snapshot rendering, shared report | 51,496 -> 54,656 | +6.14% |
| Final table/buffer reuse, separate reports, versus original locking | 60,784 -> 61,752 | +1.59% |
| Final table/buffer reuse, shared report, versus original locking | 51,496 -> 52,420 | +1.79% |
| TLS, one root, 1 KiB | 17,684 -> 17,740 | +0.32% |
| TLS, one root, 1 MiB | 36,456 -> 36,444 | -0.03% |
| TLS, 32 roots, 1 KiB | 20,272 -> 19,848 | -2.09% |
| TLS, 32 roots, 1 MiB | 38,692 -> 40,876 | +5.64% |

Every case meets the agreed RSS gate. These are distributions on synthetic
inputs, not production memory ceilings. Returned/retained data still scales
with message and observation sizes; this phase introduces no truncation,
collection caps, asynchronous drops or pools for secret/message buffers.

**Correctness and repeated re-evaluation**

1. Reader and byte preparation share parsing/validation/privacy logic.
   Long buffered fragments cannot turn a line's final dot into an unintended
   terminator; byte input retains dots and independent output ownership.
   Data-plus-EOF/error, no-progress readers, dot handling, folded values,
   bidirectional ownership and actual public preparation regressions pass.
   A proposed bulk `io.Copy` lost the former no-progress failure and was
   rejected. Buffer-growth hints without material benefit were removed.
2. Runtime categories are classified once; sorted tied endpoint groups update
   fixed active-category counts. An independent former-scan oracle compares
   exact durations for irregular timestamps, overlaps, future/past endpoints
   and empty/reversed spans. Existing precedence and unusual boundary semantics
   remain intact. Re-evaluation caught and fixed a 22% empty-report slowdown;
   an intermediate double-classification allocation regression was discarded.
3. Domain matching is lazy and local to a table/render, never client/global.
   Goldens, literal-domain/suffix boundaries, escaping, empty tables and
   cross-mode helpers remain unchanged. A standalone no-op helper regression
   was corrected before committing.
4. Snapshot capture clones maps, issue/trace/end-time slices, every nested
   advertised/current/retired inventory/address group, both TLS-row levels,
   validity and client-certificate metadata. Ticket metadata is detached scalar
   data. Output workers/errors/queues/writers/mutexes are not copied.
   Per-report `renderMu` preserves same-report serialization; observers use the
   separate state mutex. Controlled render gates prove live Value/Trace/
   Inventory/ticket updates proceed and do not change captured output.
5. Output failure arriving during MIME generation returns no usable bytes.
   A loopback SMTP regression proves it stops before MAIL/RCPT/DATA, matches
   its cause once, and is neither accepted nor uncertain. Existing `JoinOutput`
   supplies classification without redundant transport error wrapping.
   All controlled-gate/output workers are released and awaited on failure.
6. The typed snapshot table bundle is passed explicitly to JSON/plain/HTML.
   Plain header/cryptography adaptations do not mutate it; repeated cross-format
   tests preserve columns, rows, ordering and notes for all authentication modes.
   Alternatives stream through the outer body part; quoted-printable framing
   uses chunks. An extra nested-builder-sharing layer had negligible benefit
   and was removed. An observer experiment that completed before arrival
   failed explicitly and was replaced, not relabeled as successful evidence.
7. Private TLS material owns CA DER independently of returned mutable trust
   bytes. Exact current bytes/order/count authorize parsing reuse; changed
   inputs revalidate. Replacement pools are immutable, and root-mode changes
   never mutate shared material. System/append pools are requested per operation,
   preserving the standard library's platform/runtime trust-loading behavior.
   Mutation, malformed/non-CA input, reorder/count/replacement, mode/selector
   changes and concurrent calls pass. Changed signer keys and deterministic
   post-expiry client/server checks prove decisions are not cached. CA-policy
   denial after earlier acceptance fails closed with fresh evidence.

CPU/allocation and mutex/block profiles corroborate the chosen targets.
Post-snapshot contention profiles no longer attribute observer blocking to
report-state rendering. Complete TLS allocation attribution drops repeated
CA/root parsing after reuse; TLS cryptography, socket work and server fixture
parsing remain real costs. Do not add overlapping cumulative profile percentages
as if they were disjoint work.

**Final validation**

```bash
go test -race -shuffle=733420 -count=2 -coverprofile="$EVIDENCE_DIR/final.cover" \
  -json ./... > "$EVIDENCE_DIR/final-tests.json"
go tool cover -func="$EVIDENCE_DIR/final.cover"
GOMAXPROCS=1 go test -run='^$' -bench=. -benchmem -benchtime=1x -count=1 ./...
```

- **3,014 passing test/subtest events**, zero failures, six existing skip
  events across two runs. The three distinct skips remain the two subprocess
  helpers and the isolated-DNS-port-dependent real-CLI library subtest.
- Coverage: public library **93.1%** (148/159), CLI **83.7%** (911/1,089),
  internal mail **93.7%** (2,057/2,195), statement-weighted total **90.5%**
  (3,116/3,443). This is not branch coverage or platform certification.
- All **118 benchmark variants** passed a final fixture smoke; those one-shot
  timings are not used for materiality. Focused new ownership/runtime/MIME/
  cache/TLS/output suites were run twice under shuffled race before commits.
- Native vet/build, CGO-free linked CLI `--version`, Windows amd64 and Darwin
  arm64 CGO-free cross-vet/build/link, tracked-Go formatting, whitespace and
  existing release-note extraction tests pass. Cross-builds do not establish
  native terminal/OS trust behavior.
- Raw benchmark distributions, RSS samples, profiles, JSON and coverage remain
  session-local, outside the checkout. Temporary binaries/overlay source are
  removed after verification; unrelated ignore/editor changes are not staged.

**Execution commits:** `be40aa7` (public preparation/memory fixtures),
`0acb6f2` (message path), `b53bc78` (runtime sweep), `849f4a1` (formatter),
`f3e8b1d` (observer/report fixtures), `8fd72be` (owned snapshots),
`fa8eaa5` (table/buffer reuse), `e79d824` (repeated TLS evidence/CA reuse).
Each optimization commit records its own measurements, re-evaluation and
verification; this execution record is the phase closeout.

**Completion decision:** all approved P4-A/B/C/D gates are satisfied. R09's
measured preparation work, R10's snapshot/resource optimization, R11 and R13
are complete. R09/R10's resource-policy questions remain intentionally coupled
to R15 and Phase 5: memory/observation caps were not authorized. R12 dialing,
native platform/real terminal/live AD checks and operational-limit decisions
remain Phase 5 work. Further certificate/signer caching is not justified by
the one-root operation measurements and is not included.

### Phase 5: connection policy, platform checks, and operational bounds

**Dependencies:** timeout decision and R12 latency fixture; resource-limit
decision for any new bounds.

1. P5-A: implement the smallest validated connection-policy change, if needed
   (R12). Explicitly test losing connection closure and bounded concurrency.
2. P5-B: add native Windows/macOS smoke checks for host/console/config and TLS
   limitations, with live AD pilots separate from offline CI (R08).
3. P5-C: implement approved message/header/recipient bounds, or document
   unrestricted behavior and caller-side admission control (R09).
4. P5-D: add focused fuzz targets for header/mailbox parsing and formatting
   invariants. Run ordinary seed tests in CI and bounded fuzz campaigns
   separately. Seeds include quoted local-parts, invalid field names, folded
   blind headers, binary bodies, HTML escapes, and schema fixtures. Assert
   panic freedom, preserved body/input, and privacy/round-trip invariants,
   not merely that random input returns some error.
5. P5-E (R15, independent of connection/native/resource tasks): add formatting
   and shuffled-test gates; introduce other linters only for agreed,
   actionable rules rather than generating a style-only cleanup wave.

**Exit gate:** native versus cross-build evidence recorded honestly, no new
unbounded connection workers, no SMTP replay, and explicit limit/cancellation
errors. Document caller concurrency/admission guidance for service use.

#### Phase 5 execution record (2026-11-14)

**Input:** Phase 4 closeout `562f963`, application 0.3.1, AD SDK 0.8.3 and
Go 1.26.9. The user authorized implementing the next phase, iterative
re-evaluation and a detailed commit. Existing Phase 0 admission/deadline/relay
decisions apply. No new input cap, dependency, public option/error type, schema,
version, release, tag, push, SMTP pooling/replay or live AD pilot was authorized.
Unrelated ignore/editor changes and the attached reference file remain untouched.

**Native execution decision:** this host is Linux. The user explicitly selected
"Implement native CI checks and document execution as pending; commit locally
without pushing." P5-B therefore closes the implemented smoke infrastructure,
not Windows/macOS execution, interactive-terminal certification, domain-joined
SSPI or live KDC/LDAP/SMTP validation. Those results must be collected separately
after authorization; cross-builds cannot substitute for them.

| Task / finding | Implemented outcome | Verification and limitations |
| --- | --- | --- |
| P5-A / R12 | Private per-call dialer seam; nonfinal sequential TCP attempts capped at 750 ms or their smaller remaining-budget share; single/final attempt keeps the remaining operation budget | Controlled regression was RED at 30 s with two addresses/60 s; GREEN second start is 750 ms, below the approved 1 s target. Numeric endpoint order, short/absent deadlines, final budget, cancellation, ended attempt contexts and output-rejected connection closure are tested. No racing workers or post-TCP fallback |
| P5-B / R08 | Opt-in `native_smoke` tests and separate Windows/macOS native CI for host/suffix, isolated atomic sender storage, headless console availability, native TLS-root/grace limitations and binary version | Linux native run and six-target cross-vet/build/test links passed. Windows/macOS actual execution is pending by approval. Tests do not read passwords or change echo/terminal modes, DNS or system trust. Live AD and interactive/domain-joined pilots remain separate |
| P5-C / R09 | Preserved unrestricted message/header/recipient behavior; documented finite byte admission before allocation, overflow rejection instead of truncation, bounded queues/concurrency, retained observation/report costs and borrowed-owner/signer lifetime | Existing large message/folded-header/recipient fixtures pass. No implicit resource cap or throughput/RAM certification. Operation deadlines cannot preempt arbitrary blocking readers/writers/signers or synchronous CPU/cleanup; detached owned cleanup retains its five-second allowance |
| P5-D / R08 | Four focused fuzz targets with ordinary seeds and separately bounded mutation campaigns | Reader/byte equivalence, unmodified/independently owned input, body bytes/dots, blind-header privacy, mailbox/bare round trips, domain HTML escaping and exact JSON v2 wire fields/table shapes/content are asserted. Invalid preparation returns no usable data |
| P5-E / R15 | Non-mutating formatting gate and shuffled race tests in shared `make test`; captured seeds replay with `TEST_SHUFFLE`; serial two-worker `make fuzz` | Deliberately misformatted isolated tracked fixture fails without changing its hash; formatted fixture passes. Native workflow YAML, shell syntax, runner/selector and read-only permission configuration validated locally. Existing release/tag/historical-rebuild machinery unchanged; no linter/dependency/suppression wave |

**Re-evaluation and corrections:** the sequential policy is the smallest
sufficient change; no connection race was justified. Earlier-attempt contexts
are canceled before another attempt begins, and a failed `DialContext` retains
the standard dialer's ownership of unsuccessful sockets. A successful socket
rejected by required TCP-result output is explicitly closed before return.
Tests with real `net.Pipe` endpoints prove that closure, including a close-error
wrapper. Re-evaluation found that an early output-return path could discard an
independent dial/close cause; the implementation now joins output, current/prior
TCP and rejected-connection cleanup errors. Cancellation stops candidate
iteration and preserves the parent identity plus the original dial cause.
Known accepted/uncertain DATA and no-replay classifications remain unchanged.

The one-second target measures the **start** of a second admitted TCP attempt
in the controlled fixture, not DNS, actual TLS/authentication completion or
delivery. The cap bounds nonfinal dial work only; arbitrary report writers are
still subject to the documented blocking exclusion. The final/single candidate
may use its full remaining operation deadline; without a deadline it acquires
no new implicit timeout.

**Fuzz evidence:** Go 1.26.9, `GOMAXPROCS=2`, serial campaigns, two workers and
`-fuzztime=20s` per target. No failing corpus input was found:

| Target | Mutation executions |
| --- | ---: |
| `FuzzMessagePreparation` | 193,273 |
| `FuzzEnvelopeAddressRoundTrip` | 138,866 |
| `FuzzDomainFormatting` | 168,284 |
| `FuzzReportJSONSchema` | 56,669 |

These initial 557,092 executions are bounded sampling, not exhaustive safety proof.
After strengthening independent literal wire-key/column assertions (rather than
relying only on a shared typed encoder/decoder), the JSON target ran another
20-second two-worker campaign: 30,068 more executions, no failures. Total
mutation executions are 587,160; the full twice-shuffled race suite and
Windows/Darwin mail-test links were repeated after that re-evaluation.
Ordinary seeds also run in the full race suite; no network, AD account,
production submission, external coverage service or privileged topology
modification is part of a fuzz campaign.

**Final verification:** the full fixed-seed shuffled race suite ran twice with
`-shuffle=562963 -count=2`: 3,110 passing test/subtest result events, zero failures
and six existing skip events (two each for the helper-only SIGINT/TLS tests and
the real-CLI mTLS fixture requiring unavailable isolated DNS port 53). Weighted
coverage is 3,144/3,462 statements, **90.8%**; coverage locates gaps, not a new
blanket percentage gate. Native Linux headless smoke passed. CGO-free vet,
package builds, CLI links and native-tagged command/mail test links passed for
Linux, Windows and Darwin on both amd64/arm64; only the native Linux amd64
binary was executed, with deterministic injected metadata/version checked.
Formatting, whitespace and release-note checks passed. Raw JSON/coverage,
fuzz distributions, native-smoke output and format RED evidence are retained
outside the checkout; temporary linked binaries and the isolated format fixture
are removed at closeout.

**Completion decision:** approved P5-A/C/D/E and P5-B implementation gates are
satisfied, with Windows/macOS actual execution and live/interactive pilots
explicitly pending by the user's selected boundary. R12 and R15's selected
quality gates are resolved. R09's input policy is resolved as intentionally
unrestricted with caller admission guidance; no resource ceiling is claimed.
R08's offline fuzz/native infrastructure is complete, not a declaration that
unexecuted native/live combinations are certified. No further in-scope finding
remains after re-evaluation. Phase 6 release/pilots require their own authorization.

### Phase 6: release and closeout

**Dependencies:** only the remediation tasks actually selected for release.

1. Run the repository's release checks and six-target build workflow.
2. Exercise authorized no-email AD/TLS/SMTP tests; perform a small explicitly
   authorized submission pilot if required. Never infer production readiness
   solely from synthetic tests.
3. Summarize resolved findings, deferred measurements, unsupported/native
   combinations, compatibility changes, and rollback instructions.
4. Update the changelog and version only under release authorization. Do not
   rewrite a published release tag to ship refactoring.

#### Phase 6 execution record (2026-11-14)

**Input:** Phase 5 `30ea103`, source 0.3.1, AD SDK 0.8.3 and Go 1.26.9.
The user explicitly authorized preparing patch **0.3.2**, a dated changelog,
main pushes to execute/fix the six-target Build and Windows/macOS Native smoke
workflows, and a committed/pushed closeout. **No version tag, published release
or live AD/SMTP pilot is authorized.** Native CI is offline and does not
certify interactive terminal echo/cancellation or domain-joined SSPI.

The version constant, exact metadata/CLI assertions, build examples and curated
0.3.2 notes are updated. Published 0.3.1 notes/tags/assets remain untouched.
Current finding classifications now reflect completed Phases 1-5, rather than
leaving measured fixes marked as baseline hypotheses. The build guide records
non-destructive rollback to the verified immutable `v0.3.1` source
`1d08ad5c438fd940d9344fb7b061939523c2f773`, with no replay of accepted/uncertain
messages and explicit notice that rollback reintroduces corrected defects.

Local `make test TEST_SHUFFLE=301032026`, independent JSON race/coverage capture,
twice-shuffled exact version/side-effect tests and curated
`v0.3.2`/`0.3.2` extraction passed before the validation push. The candidate's
six-target builds and both remote workflows must finish before closeout can be
declared; older green GitHub builds at the pre-refactoring source do not qualify.

**Native CI regression and remediation:** Build passed for candidate `bc36d1b`
(run `43630913351`) and the macOS native job passed, but the Windows native
job failed in run `43630913319`: the noninteractive runner successfully opened
its native console, contradicting the workflow's assumed `absent` expectation.
The application adapter was correct; no production password behavior changes.
The workflow now requires Windows `present` and macOS `absent`, plus an awaited,
30-second-bounded Windows child that independently requires an explicit
console-open error. The initial creation-flag-only child still opened a console
on the native runner (`43631382376`); the fixture now explicitly detaches the
child with `FreeConsole` and verifies unavailable console state before calling
the product adapter. Its successful helper PASS marker is required, so an
unmatched/skipped helper cannot produce a false green. Both availability/error paths are
tested without reading a secret, changing parent console state or weakening
the native gate. Native revalidation then passed on `7dbb7af`, including actual
detached Windows child execution, system/append grace rejection, replace-mode
support and platform-specific console outcomes.

**Verified release-preparation gates:**

| Gate | Actual evidence |
| --- | --- |
| Patch metadata and curated notes | Candidate `bc36d1b` prepares 0.3.2; exact full-version/CLI assertions pass twice under race, `v0.3.2`/`0.3.2` extraction selects one dated nonempty entry, published 0.3.1/older sections are byte-for-byte preserved |
| Shared local checks | `make test TEST_SHUFFLE=301032026` passes formatting, existing release-note tests, shuffled race packages and vet, repeated after native fixes |
| Independent race/coverage capture | 1,555 passing test/subtest events, zero failures, three existing skip events; 3,144/3,462 covered statements (90.8%). Helper-only SIGINT/TLS tests and unavailable isolated port-53 real-CLI fixture remain explicit skips |
| Local six-target builds | Repository `make build-one`, CGO-free native-tagged vet and linked CLI for Linux/Windows/Darwin amd64/arm64; all six metadata records contain `CGO_ENABLED=0`, and native Linux amd64 version matches 0.3.2 plus one shared UTC stamp/candidate SHA |
| Remote six-target workflow | [Build run 43631826895](https://github.com/otuschhoff/ztmail/actions/runs/43631826895), exact `7dbb7afa039682dffb0245bf2f2b027cfd47922f`: metadata and all six target jobs succeed; Linux tests/version pass and release job is **skipped** |
| Actual native Windows | [Native run 43631826830](https://github.com/otuschhoff/ztmail/actions/runs/43631826830), same exact SHA, Windows amd64/Go 1.26.9 (`windows-2025-vs2026`): host/suffix, isolated atomic sender, available console and verified missing-console child, native TLS-root/grace scopes, vet/link/version all pass |
| Actual native macOS | Same run/SHA, Darwin arm64/Go 1.26.9 (`macos-26-arm64`): host/suffix, isolated sender, absent controlling terminal and TLS-root/grace scopes, vet/link/version all pass. Capacity annotation is informational, not a failed/skipped test |
| Final history/scope | All 17 findings have evidence or explicit accepted/deferred boundaries; rollback tag resolves to reviewed `1d08ad5`, release assets/checksum names exist, published notes are unchanged and no `v0.3.2` tag/release is created |

**Repeated re-evaluation:** earlier green Build runs did not hide native failures.
The two Windows native precondition regressions were recorded and corrected,
then the actual detached state and helper execution were verified before
accepting the native result. No product prompt change or skip was used to make
the test green. Public exported options/methods and JSON v2 remain unchanged;
borrowed-owner/signer lifetime, input/body/privacy, accepted/uncertain results
and SMTP no-replay contracts remain covered. No dependency, new resource cap,
new linter/shutdown policy or authentication fallback was added.

Raw local race/coverage/curated-note/build metadata, failed and passing native
logs, exact-SHA job JSON and workflow watch evidence are retained outside the
checkout. Temporary six-target CLI and Windows test executables are removed
at closeout; unrelated ignore/editor changes and the attached reference file
remain untouched.

**Completion decision:** all selected Phase 6 preparation/validation/closeout
gates pass; no in-scope finding remains. Source **0.3.2** is prepared and main
pushes are authorized, but a version tag/publication is deliberately excluded.
The consolidated ledger records accepted unsupported/native/live/resource
boundaries rather than claiming they were tested or repaired. The final
closeout commit is pushed and its exact-SHA Build/Native checks are revalidated
before reporting completion. Publishing or live pilots require new authorization.

#### Consolidated finding dispositions

The following ledger describes the selected remediation, not blanket
production or platform certification. Baseline evidence above remains historical;
phase execution records retain exact regression/measurement and commit details.

| Finding | Final selected disposition | Evidence / retained boundary |
| --- | --- | --- |
| R01 | Resolved with evidence, Phase 1 `fd28841` | Quoted mailbox wire/round-trip behavior across explicit/header/canonical/saved/native paths; [mailbox fuzz invariants](../internal/mail/message_fuzz_test.go). Null envelopes and local aliases preserved |
| R02 | Resolved with evidence, Phase 1 `fd28841` | Strict printable-ASCII field names; malformed/disguised blind headers reject locally. Folded Bcc/Resent privacy and binary-body preservation remain covered |
| R03 | Resolved with evidence, Phase 1 `fd28841` | [SMTP cancellation regressions](../internal/mail/smtp_cancellation_test.go) preserve original I/O and applicable context causes at protocol stages; known acceptance and uncertain DATA stay distinct |
| R04 | Resolved with evidence, Phase 2 `570d8bb` | Writer/short-write and warning failures across CLI/library/certificate/native paths; accepted-output failure does not become uncertain or trigger replay. [Credential barriers](../cmd/ztmail/kerberos_output_test.go) prevent downstream acquisition/fallback |
| R05 | Resolved with evidence, Phase 2 `570d8bb` | EXTERNAL exchange attributed to authentication rather than TLS; [runtime attribution](../internal/mail/runtime_report_test.go) separates nested work and cleanup |
| R06 | Resolved with evidence, Phase 2 `570d8bb` | [Owned DC history](../internal/mail/debug_report_history_test.go) retains changed/retired address observations without aliasing callback slices |
| R07 | Resolved with evidence, Phase 3 through `733d420` | Per-command dependencies, raw/per-operation state and preparation/submission boundaries; invalid numeric DNS rejects before input/discovery/credentials, with local-only sender behavior preserved |
| R08 | Offline boundaries/fuzz and selected actual native smoke resolved; live/interactive pilots accepted as unperformed | Command ownership/side-effect tests, [message/mailbox fuzz targets](../internal/mail/message_fuzz_test.go), [format/schema fuzz targets](../internal/mail/report_table_fuzz_test.go), actual Windows amd64/macOS arm64 [native workflow](../.github/workflows/native-smoke.yml) success. Do not treat ordinary injection, no-console tests or cross-builds as joined-host/interactive/live AD certification |
| R09 | Measured optimization resolved, Phase 4; unrestricted resource policy accepted/documented, Phase 5 | 10 MiB public preparation time 25.364 -> 7.003 ms and bytes -60.40%; folded-header accumulation linear. No implicit message/header/recipient cap; [caller admission](library.md#caller-admission-and-resource-bounds) remains required |
| R10 | Correctness resolved, Phase 2; measured snapshot/resource work resolved, Phase 4 | [Owned snapshots and observer progress](../internal/mail/report_snapshot_test.go), reentrant writer/error identity and mid-render output barriers. Mean observer wait -99.94%; small snapshot Finish cost +7.01% is retained and below the approved gate |
| R11 | Measured optimization resolved, Phase 4 | Sweep/reference agreement, lazy render-local domain formatting and unchanged schema/output. Ten paired runtime doubling samples stay below 3x (maxima 2.185/2.096); no claim of arbitrary workload linear wall-clock latency |
| R12 | Resolved with exact controlled latency/ownership evidence, Phase 5 `30ea103` | [Relay regressions](../internal/mail/smtp_dial_test.go): 30 s -> 750 ms second-attempt start, under the 1 s target; total/final deadlines, context/socket closure, output/dial/close causes and no connection racing/replay |
| R13 | Measured immutable-CA reuse resolved, Phase 4; further caching not justified | `e79d824` complete repeated loopback mTLS/EXTERNAL operations: about 50.45% allocation reduction for 32 roots/1 KiB. [Ownership and operation-local verification](../internal/mail/tls_policy_test.go) retained; one-root signer/client-certificate caching is not justified |
| R14 | Resolved contract wording and cancellation evidence, Phase 2 | Network/operation deadline, separate awaited cancellation-detached five-second LDAP cleanup, synchronous CPU/reader/writer/signer/cleanup exclusions. No strict total-call wall-clock promise |
| R15 | Original gates resolved, Phase 5; lint follow-up now authorized | Shared non-mutating [format check](../.github/scripts/check-format.sh), shuffled race/vet/seed tests and reproducible seed replay. Subsequent [lint adoption](#post-phase-6-lint-adoption-assessment) adds 23 analyzers, full reports and an approved fixed-baseline gate; backlog remediation remains open |
| R16 | Resolved with evidence, Phase 1 `fd28841` | [Typed-nil and valid custom signer regressions](../internal/mail/tls_credentials_validation_test.go); no panic or unnecessary restriction on valid providers |
| R17 | Resolved with evidence, Phase 1 `fd28841` | Strict CA-bundle malformed-entry rejection and valid LF/CRLF/whitespace behavior; [CA PEM regressions](../internal/mail/tls_credentials_validation_test.go) |

**Deferred/accepted boundaries, not silently claimed fixes:**

- Actual interactive password echo/signal/cancellation and domain-joined
  Windows SSPI require authorized manual/native pilots. Live corporate
  DNS/KDC/LDAP/SMTP and end-user delivery were not exercised; no pilot or
  production-readiness claim is authorized by this phase.
- Windows/macOS system/append expiry grace remains explicitly unsupported;
  replace mode supports the scoped exception. Normal trust/hostname/path/time
  verification and authentication evidence remain operation-local.
  Native smoke verifies capability boundaries, not every production chain.
- Input/observation history remains uncapped. Service consumers must choose
  finite ingestion/admission/concurrency bounds and responsive providers.
  No arbitrary concurrency, peak-RAM or throughput ceiling is certified.
- System trust requests retain the standard library's loading/cache behavior.
  Additional signer/root/credential caches, pooling, new shutdown policy,
  address races and automatic SMTP replay are not introduced.
- Optional linters were not selected during Phase 6; the subsequent explicit
  request now authorizes the 23-analyzer adoption below. Coverage uploads/percentage gates, module-tidiness rewriting,
  new dependency versions and distribution signing/notarization were not
  selected. Their absence is not a claim of an unmeasured defect being fixed.
- Publication is deliberately deferred: source 0.3.2 is prepared; immutable
  published `v0.3.1` remains the rollback reference. [Rollback guidance](build.md#rollback-without-message-replay)
  preserves no-retry decisions and warns that older defects return.

## Post-Phase-6 lint adoption assessment

**Assessment date:** 2026-11-16. **Source baseline:** `10f974b` (prepared 0.3.2).
This section records the original adoption policy. The later
[2026-11-17 reassessment](#updated-lint-policy-reassessment-2026-11-17)
supersedes its configuration and current-backlog descriptions, not its
historical execution evidence.
The user explicitly selected a fixed-baseline gate for new findings, with full
existing-backlog reporting and remediation phases. This supersedes the earlier
decision not to add optional linters; it does not authorize an indiscriminate
auto-fix, suppression wave, dependency upgrade or application-behavior change.

### Tooling, scope and measured results

At adoption, [configuration](../.golangci.yml) enabled exactly the 23 requested names.
[Custom build configuration](../.custom-gcl.yml) pinned golangci-lint **v2.15.0**
and NilAway **v0.0.0-20261112030514-ccd005690d1e**, importing
`go.uber.org/nilaway/cmd/gclplugin`. `exhaustruct_v5` is the actual built-in
v5 analyzer, not the older `exhaustruct` or an alias. NilAway is a compiled-in
module plugin, not a declaration in an otherwise stock binary.

The pinned custom binary was built with Go **1.26.9**. Full analysis and the
fixed-baseline gate were executed serially for Linux, Windows and Darwin
**amd64**, with CGO disabled, tests and `native_smoke` build tags enabled.
All three actual enabled-analyzer inventories matched the configuration.
All three new-finding gates passed with zero findings, **not** zero total debt.
A temporary new, untracked production fixture containing a nil dereference
made the gate fail with exit 1 and both `nilaway` and `unused` diagnostics;
an extended probe also verified rejection of `exhaustruct_v5` and `exhaustive`
findings through the actual `make lint` target. The fixtures were removed and
the clean gate rerun.

End-to-end `make test` passed with the lint prerequisite, format gate,
release-note tests, shuffled full race suite and vet. `make lint-report` also
passed independently. Invalid runner input and a missing baseline failed
explicitly; host-tool bootstrapping with `GOOS=windows` still produced a runnable
Linux tool. Shell/YAML syntax and patch whitespace checks passed. The updated
GitHub workflow is wired but has not been pushed or remotely executed for this
adoption change.

NilAway is scoped to this module; dependency internals are not audited.
Experimental struct-initialization and anonymous-function support are not
enabled. `gochecksumtype` checks applicable annotated sum/sealed interfaces,
not arbitrary Go interface implementations. No applicable finding is evidence
of a current missing case; zero findings does not prove that the model covers
every interface or runtime path. Cross-analysis loads target-specific source
but does not run native tests or certify OS behavior. Arm64-specific analysis
is not included in this initial lint matrix.

| Analyzer | Linux | Windows | Darwin |
| --- | ---: | ---: | ---: |
| exhaustive | 7 | 7 | 7 |
| gochecksumtype | 0 | 0 | 0 |
| exhaustruct_v5 | 868 | 868 | 868 |
| nilaway | 6 | 6 | 6 |
| cyclop | 176 | 176 | 176 |
| errcheck | 73 | 71 | 72 |
| funlen | 67 | 67 | 67 |
| funcorder | 7 | 7 | 7 |
| exptostd | 0 | 0 | 0 |
| goconst | 702 | 699 | 700 |
| gocognit | 67 | 67 | 67 |
| gosec | 58 | 60 | 56 |
| lll | 426 | 424 | 426 |
| mnd | 51 | 52 | 51 |
| modernize | 24 | 23 | 24 |
| nilnil | 9 | 9 | 9 |
| perfsprint | 10 | 10 | 10 |
| prealloc | 3 | 3 | 3 |
| unparam | 0 | 0 | 0 |
| unused | 6 | 6 | 6 |
| usestdlibvars | 0 | 0 | 0 |
| sloglint | 0 | 0 | 0 |
| interfacebloat | 0 | 0 | 0 |
| **Total diagnostic occurrences** | **2,560** | **2,555** | **2,555** |

These are complete emitted diagnostics, without per-linter/same-message limits
or same-line deduplication. They are **not independent bugs**: one construct can
trigger several analyzers, and common source repeats across platforms.
Linux has **449 production** and **2,111 test/benchmark/native-test**
diagnostics by the `_test.go` filename boundary. In particular,
`exhaustruct_v5` contributes 78 production/790 test findings and `goconst`
55/647. The backlog is predominantly explicitness/style/test-maintenance debt,
not evidence that the earlier correctness fixes failed.

The source-of-truth full JSON/text and actual analyzer inventories are generated
under `dist/lint/reports/<GOOS>/`; the automatic Build workflow retains separate
`lint-linux`, `lint-windows`, and `lint-darwin` artifacts. These reports are not
release binaries. `make lint-report` regenerates the informational full report;
`make lint` additionally enforces the fixed baseline. Analyzer/loading/config
errors fail both modes. See [running and interpreting lint](build.md#pinned-lint-tool-and-fixed-baseline-adoption).

### Interpretation and prioritized findings

| ID | Priority / classification | Evidence and remediation direction |
| --- | --- | --- |
| L01 | First: nil-flow triage, not six confirmed panics | Three production and three test NilAway diagnostics. Two production flows end at the guarded `message[first-1]` access in [RewriteSender](../internal/mail/message.go); another groups `prepared` accesses in [prepareServerTrust](../internal/mail/tls_policy.go). The former requires `bytes.IndexByte > 0`; the latter allocates for a nonempty certificate inventory and rejects empty append/replace input first. These appear to require path-sensitive reasoning beyond the diagnostic; reproduce before changing working ownership logic. Test diagnostics concern asserted error/nonempty-result paths in [local sendmail tests](../cmd/ztmail/local_sendmail_test.go), [message tests](../internal/mail/message_test.go) and [output tests](../internal/mail/output_test.go); prefer explicit fatal guards where assertions currently rely on fixture expectations |
| L02 | First: error/cleanup and security-rule triage | Linux has nine production `errcheck` diagnostics: host-file Close, diagnostic writer calls, and SMTP connection/client Close paths. These overlap some of the eight production `gosec` reports; other gosec diagnostics are variable-path key/certificate/config reads. Review [SMTP ownership](../internal/mail/smtp.go), [command output](../cmd/ztmail/submission.go), [credential loading](../internal/mail/tls_credentials.go) and [sender configuration](../cmd/ztmail/default_sender.go). Caller-selected paths and test helper subprocesses are not automatically injection vulnerabilities. Establish reachable inputs and error ownership before fixing or narrowly documenting accepted behavior |
| L03 | Next: exhaustiveness policy | Seven enum-switch diagnostics include credential-source selection, DNS outcome reporting, reflected signer kinds, certificate signature algorithms and DNS test responders. Defaults that deliberately reject/ignore a broad external enum range need an explicit policy; do not make unsupported algorithms valid or add nonsensical successful cases just to silence a check. `default-signifies-exhaustive` is false for both enum and sum-type analyzers |
| L04 | Next: structural complexity remains | 176 cyclop, 67 funlen and 67 gocognit findings, including tests. Production examples include [openADAttempt](../cmd/ztmail/kerberos.go), [runGSSAPISubmission](../cmd/ztmail/submission.go), [prepareMessageBytes](../internal/mail/message.go), [report rendering](../internal/mail/report_table.go) and [deliver](../internal/mail/smtp.go). Representative cognitive scores are 34, 49, 76 and 100 for openADAttempt, runGSSAPISubmission, prepareMessageBytes and deliver respectively. Thresholds are cyclop 10, gocognit 30 and funlen 60 lines/40 statements. Preserve state-transition visibility; helper count is not an improvement metric |
| L05 | Staged explicitness/readability debt | Full struct initialization, repeated strings, long lines, magic numbers and declaration order dominate volume. Small test fixtures intentionally relying on zero values still trigger strict full-field initialization. Keep `exhaustruct_v5` strict, and introduce focused fixture constructors only where they remove real repetition and expose meaningful inputs; do not create a generic options/builder framework. Constants must name a domain concept rather than merely hide the literal |
| L06 | Dead-code/contract review | Six `unused` diagnostics name legacy command wrappers (`lookupDefaultSender`, `openADSource`, `run`, `openADPassword`) and report wrappers (`renderAuthentication`, `renderCrypto`). Confirm semantic/test/build-tag callers before deleting. Nine Linux `nilnil` reports are test doubles; some deliberately model invalid dependency returns and must retain that test meaning |
| L07 | Last: measured simplification opportunities | 24 modernize, ten perfsprint and three prealloc findings on Linux; exptostd reports none. Apply only behavior-preserving transformations, preserving exact error/report formatting. A preallocation suggestion is not proof of a workload bottleneck or a reason to increase retained capacity. Use existing benchmarks before claiming CPU/RAM improvement |

No lint result here is being presented as a verified exploitable vulnerability.
No application code was auto-fixed, no analyzer was disabled, no exclusion
preset was enabled, and no existing finding was hidden with a blanket nolint.
Upstream defaults otherwise apply, including each analyzer's own applicability
rules; this is not a claim that every possible lint option is enabled.

### Follow-up phases executable by an LLM

Historical Phases 0-6 remain complete. Phases 7-10 are complete as recorded below;
Phase 11 remains open and requires its own approved disposition/gate change:

1. **Phase 7 - correctness-oriented triage (L01-L03): complete.**
   Regenerate all three reports and make a per-diagnostic disposition ledger.
   Read the exact ownership/branch invariant before editing. Add a failing
   regression for every confirmed defect, implement the smallest correction,
   then run focused shuffled race tests and the affected platform's analysis.
   For a false positive, preserve a focused invariant test and propose only a
   narrowly scoped, explained annotation if the analyzer cannot express it;
   do not add blanket exclusions. Writer/Close fixes must retain primary causes,
   known DATA acceptance, uncertain-delivery classification and no replay.
   Enum handling must explicitly preserve unsupported/default behavior.
   **Exit:** every nil-flow, errcheck, gosec and exhaustive occurrence has a
   reviewed disposition; confirmed defects have regressions and fixes; no
   silently accepted analyzer failure or new gated finding.
2. **Phase 8 - complexity and dead wrappers (L04/L06): complete.**
   Revalidate callers including native tags and OS adapters. Characterize one
   high-complexity production boundary at a time using existing deterministic
   seams, then extract behavior-named helpers or remove proven-unused wrappers.
   Keep acquisition/cleanup, output barriers, cancellation, certificate
   ownership and report schema visible. Handle test-only nilnil models
   separately from real APIs; do not break deliberately invalid return fixtures.
   **Exit:** targeted diagnostic reductions are recorded by function; changed
   paths retain or improve coverage; full race/vet, native smoke where applicable
   and all three lint gates pass. Do not promise zero complexity findings through
   arbitrary function splitting.
3. **Phase 9 - explicit initialization and readability (L05): complete.**
   Work package-by-package, production and tests separately. Initialize required
   fields explicitly with intentional zero values, use existing fixture helpers
   where suitable, name repeated domain values, and wrap declarations/lines
   without changing golden text. Group each change by one shared concept, not
   thousands of unrelated replacements.
   **Exit:** scoped exhaustruct/goconst/lll/mnd/funcorder counts decline without
   weaker settings, lost cases, changed output or new abstraction frameworks;
   run focused tests, format check and full three-platform lint reports.
4. **Phase 10 - standard-library/format/allocation cleanup (L07): complete.**
   Inspect suggestions individually; reuse existing helpers. Measure affected
   hot paths with paired existing benchmarks and allocation counts before/after;
   retain only verified improvements or clear behavior-preserving simplification.
   **Exit:** exact output/error identity remains tested; claimed CPU/RAM gains
   have measurements; full race/vet and three-platform lint gates pass.
5. **Phase 11 - retire the adoption baseline.**
   The approved analysis-repair/formatting preparatory slice is complete,
   as [recorded below](#approved-analysis-repair-and-formatting-slice-2026-11-17);
   baseline retirement and semantic-disposition work remain open.
   Reconcile the full report against every disposition. Once the full tree is
   clean or individually justified under an approved narrow policy, replace the
   diff-line gate with a strict full-report gate. Do not periodically move the
   fixed revision forward; that would silently admit new debt.
   **Exit:** complete reports are retained, injected nil-flow/struct/enum probes
   are rejected, and automatic Make/CI entrypoints demonstrably enforce the same
   tool, configuration, tags and platform scope.

For every follow-up phase, use the reusable prompt below and revalidate counts
against the current source. A green incremental gate is an adoption control,
not permission to declare this measured backlog resolved.

### Phase 7 execution record

**Reviewed source:** `dd8ecae` (the committed lint-adoption baseline).
**Scope:** L01-L03 only, approved scoped correctness fixes and explicit enum
policies, with intentional warnings retained visibly. Public API, report schema,
authentication policy, module dependencies and source version are unchanged.
No new lint exclusions, disabled analyzers or baseline advancement were used.
The automatic gate still compares against `10f974b`.

The [per-diagnostic ledger](phase7-lint-dispositions.csv) records **149 distinct
baseline diagnostics** with source revision, analyzer, path, line, column,
platform membership, disposition, rationale and evidence. The preliminary
line-only grouping counted 147; preserving columns distinguishes two additional
same-line findings. The exact inventory is 73 errcheck, 63 gosec, seven
exhaustive and six NilAway identities across the three platforms.
There were no applicable gochecksumtype diagnostics.

All 149 have reviewed dispositions: **13 resolved with evidence** and
**136 accepted limitations**. These are diagnostic identities, not 149 bugs or
13 independent defects. Final reconciliation maps every accepted baseline
identity into the current source, verifies that resolved diagnostics no longer
appear, and accounts for all **391 remaining platform occurrences**. There is
no unreviewed Phase 7 finding in the final reports.

#### Corrected behavior and regression evidence

- **SMTP transport ownership and error propagation.** The original cancellation,
  net/smtp and deferred cleanup paths could close the transport two or three
  times and discard independent close failures. Failing regressions reproduced
  lost close causes after greeting rejection, cancellation and accepted delivery.
  The private [connection owner](../internal/mail/smtp_connection.go) now closes
  the underlying connection once; concurrent callers await the same result.
  [Protocol regressions](../internal/mail/smtp_cleanup_test.go) cover those
  failures, no-email checks, uncertain DATA, implicit TLS and STARTTLS.
  [Owner/error-merge tests](../internal/mail/smtp_connection_test.go) verify
  awaited concurrent cleanup and independent, wrapped, joined and shared causes.
  Only TLS's bare repeated-close `net.ErrClosed` sentinel is ignored; wrapped
  or joined independent failures remain visible.
- **Delivery classification is preserved.** Before acceptance, cleanup failures
  join the primary error. After confirmed acceptance, cleanup remains a warning
  and does not authorize replay. Required warning-output failure preserves
  both causes and `ErrAcceptedOutput`; unconfirmed DATA retains
  `ErrDeliveryUncertain` and cancellation identity. No-email checks still return
  cleanup errors without acquiring either delivery classification. A private
  per-operation dial seam reuses existing numeric-dial admission; no public
  configurability or global hook was introduced.
- **Unix resolver-file cleanup.** Red tests showed that a valid suffix plus a
  close failure returned success, and a scanner failure lost an independent
  close cause. The [reader](../cmd/ztmail/host_unix.go) now joins contextual close
  errors and clears the suffix on failure.
  [Characterization and regressions](../cmd/ztmail/host_unix_test.go) retain
  last-directive/search-list/comment behavior and assert exactly one close.
- **Nil-flow evidence, not speculative rewrites.** Three test diagnostics were
  resolved with explicit fatal error/nonempty-result guards. Remaining production
  flows retain focused [sender-boundary tests](../internal/mail/message_nil_test.go)
  and [trust-allocation invariants](../internal/mail/tls_policy_test.go).
  Nil/empty sender input and leading newline boundaries do not reach the
  guarded negative index; nonempty trust inventories allocate before use and
  invalid empty append/replace input is rejected.
- **Explicit enum policies.** Current non-file credential sources explicitly
  clear file paths; failed/canceled/deadline DNS outcomes explicitly remain
  FAIL; unsupported signature algorithms explicitly retain strength zero.
  [Credential-source tests](../cmd/ztmail/credential_report_test.go),
  [DNS tests](../internal/mail/diagnostics_test.go) and
  [signature tests](../internal/mail/tls_report_test.go) also cover unknown future
  values without changing default behavior.

#### Accepted limitations remain emitted

Each occurrence has its own ledger row; the following is a summary, not a
blanket suppression:

- Three production NilAway reports depend on the guarded rewrite index and
  trust-allocation invariants above. Four exhaustive reports are intentional
  partial predicates: the nil-able reflect-kind check must not call `IsNil`
  on other kinds, and three DNS fixture responders reject unexpected question
  types instead of pretending to implement every DNS record.
- Five remaining production errcheck warnings concern writes whose failures
  are latched by `TrackOutput` and surfaced by the existing output barriers.
  Fixture-finalization closes, owned-worker watchdog drains and local
  buffer-only report calls retain their explicit test-only limitations;
  they are not represented as checked operational cleanup.
- Caller-selected certificate/key/CA paths are intentional local-user inputs,
  not remotely supplied sandbox-relative paths. Unix key validation retains
  regular-file/owner-private checks and independent read/close errors.
  This is not a Windows ACL audit.
- Flagged test subprocesses have explicit provenance and separate arguments;
  temporary paths, executable test scripts and intentionally insecure fixture
  permissions have scoped purposes. Deterministic PRNG use generates synthetic
  durations, not credentials. The ledger records the bounds/provenance of each
  conversion, spare-capacity poisoning test and synchronous Windows syscall
  pointer. None is silently declared safe solely because it is test code.

#### Final measured reports

The original post-Phase-6 table above remains historical evidence.

| Analyzer / scope | Linux amd64 | Windows amd64 | Darwin amd64 |
| --- | ---: | ---: | ---: |
| nilaway | 3 | 3 | 3 |
| errcheck | 69 | 68 | 68 |
| gosec | 55 | 57 | 53 |
| exhaustive | 4 | 4 | 4 |
| gochecksumtype | 0 | 0 | 0 |
| **Remaining Phase 7 occurrences** | **131** | **132** | **128** |
| **All 23 analyzers, full backlog** | **2,546** | **2,542** | **2,541** |
| **New gated findings** | **0** | **0** | **0** |

These are complete overlapping analyzer occurrences, not confirmed
vulnerabilities. A green gate and accepted ledger entries do not mean zero
warnings, zero remaining maintenance debt or proof of every runtime path.

#### Validation and completeness reassessment

- Automatic `make test` passed: pinned full lint/gate, formatting,
  release-note tests, shuffled full race suite and vet.
- Final `go test -timeout=3m -race -shuffle=on -count=2 -coverprofile=... -json
  ./...` passed, with **3,244 passing test/subtest events** across two iterations
  and six expected helper/environment skip events. Statement coverage is
  **91.4%** overall. The new connection owner/error merge, resolver reader,
  credential-source reporting, DNS summary, signature policy and RewriteSender
  each have 100% statement coverage; SMTP delivery has 94.4% and trust
  preparation 93.5%. These figures locate tested paths, not proof of correctness.
- Focused shuffled/race regressions, complete three-platform reports/gates,
  and exact ledger reconciliation passed after the fixes. A final watchdog
  hardening also drains its owned delivery worker before a timeout failure.
- CGO-free `go vet -tags=native_smoke ./...` and CLI linking passed for
  Linux/Windows/Darwin on amd64 and arm64. Windows amd64 and Darwin arm64
  native-tagged CLI tests also linked. Temporary executables were removed.
- Actual offline Linux native host/configuration/console and system/append/
  replace trust smoke tests passed. Console absence returned an explicit error
  without prompting. This phase did **not** execute new native Windows/macOS
  tests, live AD/SMTP, interactive password or domain-joined SSPI pilots.

Reassessment added explicit no-email and unconfirmed-DATA cleanup regressions
rather than relying on accepted-delivery tests as a proxy. All confirmed
Phase 7 defects have red/green evidence; all remaining selected diagnostics
have visible reviewed dispositions. No further in-scope unreviewed finding
remains. **Phase 7 is complete under the approved policy; Phase 8 was next at
that closeout.** The broader historical accepted/deferred boundaries remained
unchanged. No push, tag, release or production certification was part of that
closeout.

### Phase 8 execution record

**Status: complete under the explicitly approved targeted scope.** The comparison
baseline is the completed Phase 7 source, `7cd8d6d`, not the original review or
lint-adoption snapshot. L04 is reduced, not eliminated across the repository.
L06's six dead wrappers are removed; its nine test-only nilnil occurrences have
individual accepted dispositions below. No new behavior, public API, dependency,
report schema, lint exemption or baseline movement was authorized or introduced.

#### Scope, ownership and structural changes

The approved inventory was structural (S), with characterization and measurement
(M); no behavioral (B) change was required. Five named production boundaries were
in scope. Low coverage of SDK-dependent AD acquisition limited that extraction
to characterized cleanup. Other complexity findings remain visible rather than
being split mechanically to satisfy a threshold.

- [AD attempts](../cmd/ztmail/kerberos.go) retain credential acquisition, identity,
  ticket and mailbox orchestration. `closeFailedAttempt` names the existing
  failed-owner cleanup: preserve the primary error, latched output failure,
  detached cleanup, cleanup marker and independent close cause. The new
  regression checks both owner-present and no-client paths without contacting
  AD or invoking methods on the ownership-presence marker.
- [GSSAPI submission](../cmd/ztmail/submission.go) separates normal/testmail
  preparation and AD cleanup policy. Acquisition, output barriers, deferred
  ownership and explicit close-before-fallback remain in the orchestrator.
- [Message parsing](../internal/mail/message.go) names folding, field validation,
  first resent-block selection, recipient collection and normalization.
  Header scanning and slice growth remain local to the parser. Blind-header
  stripping, validation order, exact errors, input ownership and body bytes are
  unchanged. Characterization includes repeated/interrupted resent blocks,
  resent-only messages, empty recipients and unsupported quoted local parts.
- [Report rendering](../internal/mail/report_table.go) names alignment/config
  selection and terminal/plain/markup renderers. Each render still owns one
  reusable formatter/domain matcher, copies column configuration before mutation,
  preserves all golden text and retains unwrapped rows for unknown formats.
  Missing named columns and the unknown-format fallback have exact-output tests.
- [SMTP delivery](../internal/mail/smtp.go) names TLS upgrade, GSSAPI/certificate
  authentication, DATA transfer and security cleanup. The delivery owner retains
  cancellation, deadlines, defer ordering, output barriers, test/no-email mode,
  acceptance and post-acceptance QUIT policy. Completed TLS-handshake evidence
  survives a subsequent EHLO failure. Provider errors remain distinct from
  transport errors; DATA acceptance/uncertainty and no replay are unchanged.

Semantic caller checks, test references and OS/native-tag validation supported
removing exactly six private wrappers: `lookupDefaultSender`, `openADSource`,
`run`, `openADPassword`, `renderAuthentication` and `renderCrypto`. Dependency
methods and the actual report-table renderers remain; no exported entry point
was removed.

#### Function-level reductions and touched-path coverage

Cyclomatic scores below count decisions and Boolean branches; the AST comparison
reproduced all five baseline analyzer scores. Cognitive/statement entries show
the actual analyzer diagnostic or its absence, not an invented below-threshold
score.

| Boundary | Cyclomatic before -> after | Cognitive before -> after | funlen statements before -> after |
| --- | --- | --- | --- |
| `openADAttempt` | 20 -> 17 | 34 -> not reported (<=30) | 59 -> 51 |
| `runGSSAPISubmission` | 31 -> 18 | 49 -> not reported (<=30) | 58 -> 48 |
| `prepareMessageBytes` | 36 -> 17 | 76 -> not reported (<=30) | 81 -> 41 |
| `reportTable.render` | 34 -> 3 | 70 -> not reported (<=30) | 67 -> not reported |
| `deliver` | 69 -> 46 | 110 -> 63 | 191 -> 154 |

Every newly extracted helper has cyclomatic complexity <=9. The remaining four
orchestrators still exceed cyclop/funlen thresholds, and `deliver` still exceeds
gocognit. Keeping lifetime/state transitions visible is the accepted boundary;
this is not a claim that the repository's complexity backlog is closed.

Coverage compares the complete original function with the final orchestrator
**plus every extracted helper**, using statement blocks inside their AST ranges.
Comparing only a smaller orchestrator would hide moved uncovered paths.

| Changed-path group | Before covered/total | After covered/total |
| --- | --- | --- |
| AD attempt and failed cleanup | 29/61 (47.54%) | 31/62 (50.00%) |
| GSSAPI submission and preparation/cleanup | 65/71 (91.55%) | 79/85 (92.94%) |
| Message parser and header/recipient helpers | 88/91 (96.70%) | 99/100 (99.00%) |
| Report renderer and format/config helpers | 69/69 (100%) | 83/83 (100%) |
| SMTP delivery and protocol/authentication/cleanup helpers | 202/214 (94.39%) | 219/232 (94.40%) |

Final reassessment initially found SMTP's grouped percentage slightly below the
baseline after adding helper control-flow statements. A missing characterization
now proves that a failed security-context close after confirmed acceptance emits
one warning, closes each owner once and does not turn success into a retryable
error. It passes ten race iterations and also passes against the immutable
pre-refactor implementation. New header/render characterizations likewise pass
against both versions. Remaining SDK-dependent AD paths are an accepted coverage
limitation, not newly certified behavior.

#### Individual test-only nilnil dispositions

All nine diagnostics are unreachable placeholder returns immediately after
`t.Fatal`, not reachable successful-nil production contracts. Their source anchors
refer to `7cd8d6d`; none of these files needed changing. Each disposition is
**accepted limitation**: preserve the forbidden-call assertion rather than
inventing a sentinel dependency error or weakening the analyzer.

| File | Baseline line | Forbidden call checked before the unreachable return |
| --- | --- | --- |
| [kerberos_test.go](../cmd/ztmail/kerberos_test.go) | 248 | AD attempt after cancellation |
| [password_test.go](../cmd/ztmail/password_test.go) | 194 | Password prompt without opt-in |
| [password_test.go](../cmd/ztmail/password_test.go) | 241 | Unnecessary password prompt after successful credential source |
| [password_test.go](../cmd/ztmail/password_test.go) | 254 | Password prompt after fatal credential failure |
| [password_test.go](../cmd/ztmail/password_test.go) | 277 | Password prompt after parent cancellation |
| [smtp_dial_test.go](../internal/mail/smtp_dial_test.go) | 164 | Invalid/canceled address reaches dialer |
| [ztmail_test.go](../ztmail_test.go) | 494 | Invalid request acquires credentials |
| [ztmail_validation_test.go](../ztmail_validation_test.go) | 97 | Invalid header acquires credentials |
| [ztmail_validation_test.go](../ztmail_validation_test.go) | 133 | Invalid mailbox acquires credentials |

#### Performance reassessment

This phase makes no CPU/RAM improvement claim. An initial header extraction
introduced 32 B and one allocation per prepared message. Existing benchmarks and
compiler escape analysis caught it; retaining header slice growth in the parser
restored the original allocation counts before closeout.

Final serial, alternating-order comparisons used the same Go 1.26.9 linux/amd64
host, GOMAXPROCS=2, ten samples per variant and 200 ms per benchmark. All 21
message/report timing rows had no statistically significant change. Examples:
1 KiB message 16.38 -> 16.50 us (p=.853), with 108 allocations unchanged;
1,000 recipients 2.011 -> 2.071 ms (p=.684); colored terminal rendering with 1,000
fragments 7.149 -> 7.233 ms (p=.481). Lack of significance is not proof of
equivalence. No cache, pool, concurrency, preallocation policy or dependency was
added to chase a microbenchmark.

#### Final lint results and validation

| Complete analyzer occurrences | Linux | Windows | Darwin |
| --- | ---: | ---: | ---: |
| Phase 7 baseline | 2,546 | 2,542 | 2,541 |
| Phase 8 final | 2,524 | 2,520 | 2,519 |
| Reduction | 22 | 22 | 22 |
| New findings against fixed `10f974b` gate | **0** | **0** | **0** |

Each platform's reduction is six unused, four exhaustruct, six long-line, four
cognitive, one cyclomatic and one funlen occurrence. The nine nilnil findings
remain visible. Reports overlap and are not counts of confirmed defects.
All requested analyzers and strict settings remain enabled; no suppression,
weaker threshold, dependency upgrade or moved baseline accounts for the result.

- `make test` passed with pinned lint/gate, formatting, release-note checks,
  full shuffled race tests and vet. After the final characterization, a fresh
  full `-race -shuffle=on -count=2` run passed: **3,276 passing test/subtest
  events**, six expected helper/environment skip events, **91.8%** overall
  statement coverage. All three final full reports/gates were regenerated.
- CGO-free native-tag vet/build passed for Linux/Windows/Darwin on amd64 and
  arm64; Windows amd64 and Darwin arm64 native-tag CLI tests linked. Actual
  offline Linux host/config/console and system/append/replace trust smoke
  passed. Temporary test/cross/benchmark executables were removed.
- Windows/macOS were cross-checked, not newly executed natively in this phase.
  No live AD/SMTP, interactive password, domain-joined SSPI, release or production
  certification was attempted.
- Disk exhaustion was an environment failure, not silently accepted validation:
  affected checks were rerun successfully using isolated task caches and a short
  temporary path. Shared caches were not cleared and application/test behavior
  was not changed to hide the failure.

The repeated reassessment corrected an allocation regression and closed a missing
accepted-cleanup characterization. No unreviewed finding remains within the
approved five-boundary/six-wrapper/nine-fixture scope. Broader complexity and
SDK/native/live coverage limitations remain explicit. **Phase 8 is complete.**
At that closeout, Phase 9 was next. No push, tag or release was part of it.

### Phase 9 execution record

**Reviewed source:** `5987057` (the committed Phase 8 closeout).
**Approved scope:** production-wide L05 cleanup plus focused related test
improvements, with the broader cosmetic test backlog retained explicitly.
The user subsequently approved the remaining production signatures, numerical
data/API limits and three additional line-count-only funlen warnings.
This is structural work: public APIs, authentication and delivery policies,
error identity, report schema, dependencies, source version and lint settings
are unchanged. The automatic gate still compares against `10f974b`; no
suppression, exclusion or baseline movement accounts for these results.

#### Initialization and readability changes

- Compiler-resolved AST/types tooling mapped all 73 production incomplete
  struct literals before transformation. Small literals now state their
  intentional zero fields. Wide SDK, TLS, command and report values start from
  fresh typed zero state and assign meaningful fields, rather than spelling out
  large recursive trees of irrelevant zeros. Constructors do not copy live
  mutexes or introduce shared mutable state.
- Credential initialization preserves nil versus nonnil-empty method lists,
  password report hooks, timeout configuration, secret clearing and ownership.
  Certificate submission still disables other credential/principal methods
  with explicitly empty lists. Existing command-harness assertions cover these
  contracts.
- Named constants distinguish CLI flag names from SDK credential-source tokens,
  and describe authentication/TLS modes, operational defaults, cleanup
  allowances, JSON schema version, GSSAPI stages, AUTH replies and report column
  roles. Windows-only reconciliation also named the existing 1,024-element
  computer-name buffer capacity and the two GetComputerNameExW format values;
  neither the allocation nor the selected Windows API formats changed.
- Three focused [report-column helpers](../internal/mail/report_table.go)
  centralize default, soft-wrapped and right-aligned column initialization.
  They retain the external library's other zero defaults, header/body alignment
  and wrapping behavior. No general builder or configuration framework was
  added.
- Production lines and constant strings were wrapped without changing decoded
  text. Three production methods and four fake-session methods now follow
  declaration order. Related command/session fixtures start from fresh zero
  state; unrelated test literals and repeated test strings were not swept.

Reassessment rejected an intermediate recursive-zero expansion that obscured
intent, added seven raw funlen warnings and caused a misleading gosec finding
for explicitly setting the deprecated/ignored
`tls.Config.PreferServerCipherSuites` to false. Fresh zero-state TLS construction
retains the original security configuration without that assignment or a
suppression. The final patch has no new gosec or complexity-analyzer occurrence.

#### Exact L05 results and retained dispositions

Production occurrences, measured independently for each platform:

| Analyzer | Linux before -> after | Windows before -> after | Darwin before -> after |
| --- | ---: | ---: | ---: |
| exhaustruct_v5 | 73 -> **0** | 73 -> **0** | 73 -> **0** |
| goconst | 55 -> **0** | 55 -> **0** | 55 -> **0** |
| funcorder | 3 -> **0** | 3 -> **0** | 3 -> **0** |
| lll | 128 -> **12** | 128 -> **12** | 128 -> **12** |
| mnd | 51 -> **19** | 52 -> **17** | 51 -> **19** |
| Total | 310 -> **31** | 311 -> **29** | 310 -> **31** |

The twelve retained wide declarations are individually accounted for:

| File | Retained signature(s) |
| --- | --- |
| [kerberos.go](../cmd/ztmail/kerberos.go) | `chooseADCredentials` |
| [local_sendmail.go](../cmd/ztmail/local_sendmail.go) | `submitLocalSendmail`, `sendmailFallback` |
| [main.go](../cmd/ztmail/main.go) | `commandDependencies.run` |
| [mtls.go](../cmd/ztmail/mtls.go) | `commandDependencies.runCertificateSubmission` |
| [password.go](../cmd/ztmail/password.go) | `readPasswordCredentials` |
| [submission.go](../cmd/ztmail/submission.go) | `prepareSubmission`, `commandDependencies.runGSSAPISubmission` |
| [smtp.go](../internal/mail/smtp.go) | `deliver`, `dialRelayWithDialer` |
| [tls_policy.go](../internal/mail/tls_policy.go) | `acceptableServerChain`, `verifyServerCertificate` |

These are existing complexity-bearing boundaries. Wrapping their declaration
lines reclassified existing complexity warnings as new diff-line findings.
Their original declarations were retained, with lll still visible; proper
simplification belongs to separately characterized complexity work, not
arbitrary splits or a moved baseline.

The seventeen shared mnd findings in
[tls_report.go](../internal/mail/tls_report.go) are canonical NIST strength
calibration values in the ECDSA table and signature, exchange and cipher return
values. They remain readable numerical data, not artificial policy constants.
The two additional Unix findings in
[host_unix.go](../cmd/ztmail/host_unix.go) are the self-documenting SplitN limit
`2` for resolver comment removal. A temporary name merely hid that API argument
and reclassified an existing modernize suggestion; it was not retained.
Windows has neither Unix finding and no remaining Windows-only L05 occurrence.

The approved additional raw funlen warnings are solely line-count effects of
explicit initialization and wrapping:

| Function | Final counted lines | Limit |
| --- | ---: | ---: |
| `jsonSnapshotTables` in [report_json.go](../internal/mail/report_json.go) | 64 | 60 |
| `validityTable` in [security_report.go](../internal/mail/security_report.go) | 103 | 60 |
| `verifyServerCertificate` in [tls_policy.go](../internal/mail/tls_policy.go) | 70 | 60 |

No branch, statement-count threshold violation or cognitive/cyclomatic finding
was added to obtain these line counts. These three warnings remain visible and
explicitly accepted; a green incremental gate is not a claim that they vanished.

Retained test-only L05 debt is **1,719 Linux**, **1,714 Windows** and
**1,717 Darwin** occurrences, each fourteen fewer than its Phase 8 baseline.
Linux has 787 exhaustruct, 647 goconst and 285 lll occurrences; Windows has
787/644/283 and Darwin 787/645/285 respectively. Test funcorder declined from
four to zero on every platform. These are approved deferred cosmetic findings,
not an assertion that the whole test tree has been cleaned.

#### Behavioral and performance reassessment

The new [column characterization](../internal/mail/report_table_test.go) checks
the complete default and right-aligned configurations and exact soft-wrap
output, including `"one  \ntwo  \nthree"` padding. An initial unpadded test
expectation was corrected to the existing external-library contract, not by
changing production output. CLI `--help` is byte-for-byte identical against an
immutable pre-phase source overlay. Existing JSON/text/HTML report, credential,
SMTP acceptance/uncertainty, cleanup and cancellation tests remain green.

This phase makes no CPU/RAM improvement claim. Serial alternating-order paired
benchmarks used Go 1.26.9, linux/amd64, the same QEMU host and GOMAXPROCS=2.
The 21-row message/report comparison used ten samples per variant and 200 ms
per benchmark. Message allocation counts were unchanged, and no B/op or
allocation-count row showed a significant increase. All report timing rows
were nonsignificant; the folded 4 KiB message row initially showed +9.80%
(p=.011), and a longer twenty-sample follow-up still showed +2.79% (p=.038).
Neither result was silently dismissed.

Investigation found a changed zero-store order in mailbox formatting and a
different test-link layout. The final literal follows field declaration order,
and the final production comparison uses identical pre-phase test files on
both sides. Normalized instruction sequences for all seven inspected
parser/envelope functions match the baseline (relocation addresses ignored).
The final twenty-sample, one-second folded-header comparison was:

| Input | Before | After | Timing comparison | Allocations before -> after |
| --- | ---: | ---: | --- | ---: |
| 2 KiB | 37.03 us | 36.97 us | nonsignificant, p=.314 | 163 -> 163 |
| 4 KiB | 60.16 us | 61.06 us | nonsignificant, p=.211 | 202 -> 202 |
| 8 KiB | 99.07 us | 100.23 us | nonsignificant, p=.478 | 272 -> 272 |

B/op also remained nonsignificant in all three final rows. These checks do not
prove performance equivalence or isolate the earlier timing difference's
cause; they establish no confirmed final hot-path regression. No speculative
optimization, cache, pool, concurrency or dependency was added to chase noise.
The benchmark binaries both used Go 1.26.9. Only the task-local benchstat analysis
tool was built with auto-selected Go 1.26.11; application manifests and
toolchain selection did not change.

#### Final validation and completion

| Complete analyzer occurrences | Linux | Windows | Darwin |
| --- | ---: | ---: | ---: |
| Phase 8 baseline | 2,524 | 2,520 | 2,519 |
| Phase 9 final | **2,234** | **2,227** | **2,229** |
| Net reduction | **290** | **293** | **290** |
| New findings against fixed `10f974b` gate | **0** | **0** | **0** |

The complete analyzer delta is exactly the L05 reductions above plus the three
approved line-count-only funlen additions on each platform. Other analyzer
counts are unchanged; overlapping platform reports are not unique bug counts.
All requested analyzers remain enabled and automatically wired into Make/CI.

- `make test` passed, including formatting, pinned lint/gate, release-note
  checks, shuffled race tests and vet. After the last source adjustment, a fresh
  full `-race -shuffle=on -count=2` run passed in all three packages:
  **3,278 passing test/subtest events**, six expected helper/environment skip
  events, **91.9%** overall statement coverage. Explicit assignments change
  statement denominators; the coverage percentage is not a new branch-coverage
  claim.
- All three complete lint reports and gates were regenerated after the final
  source adjustment. CGO-free native-tag vet/build and CLI linking passed for
  Linux/Windows/Darwin on amd64 and arm64. Windows amd64 and Darwin arm64
  native-tag CLI tests linked; actual offline Linux native smoke passed.
- Windows/macOS were cross-checked, not executed natively in this phase.
  No live AD/SMTP, interactive password, domain-joined SSPI, release or production
  certification was attempted. Formatter/analysis tools, logs and benchmark
  binaries are task-local, not new application dependencies or workspace code.

Repeated reassessment corrected over-expanded initialization, a misleading TLS
analyzer trigger, output-test expectations, Windows-only inventory omissions
and hot-path initialization order. Every remaining in-scope diagnostic has the
approved visible disposition above. **Phase 9 is complete.** At that closeout,
Phase 10 was next.
Broader complexity, cosmetic test debt and native/live coverage limits remain
explicit. No push, tag or release is part of this closeout.

### Phase 10 execution record

**Reviewed source:** `b22ddb9` (the committed Phase 9 closeout).
**Approved scope:** inspect every L07 occurrence across Linux, Windows and
Darwin; implement behavior-preserving standard-library/format simplifications
and measured DNS summary assembly improvements; retain the three test-only
preallocation suggestions with explicit dispositions. No public API,
authentication/delivery policy, dependency, toolchain, report schema or lint
policy change was authorized or made.

The inventory contains **37 distinct diagnostic identities**: 24 modernize,
ten perfsprint and three prealloc. One loop has both a modernize and a
perfsprint identity. All 37 Linux/Darwin and 36 Windows occurrences are
accounted for: **34 resolved identities**, **three approved accepted
limitations**. The Unix resolver finding does not apply on Windows.
Exptostd and usestdlibvars reported no applicable finding before or after.

#### Standard-library and formatter changes

| Original diagnostic group | Identities | Change and preserved contract |
| --- | ---: | --- |
| waitgroupgo | 7 | Use `WaitGroup.Go` in test/benchmark workers; keep per-iteration captures, channels, cancellation, deferred connection cleanup and awaited worker ownership |
| rangeint | 10 | Use integer ranges where bounds are stable and never modified by the body; preserve iteration counts and per-iteration variables |
| stringscut | 2 | Use `strings.Cut` for both Unix resolver comment delimiters and the LDAP fixture's first principal component |
| stringscutprefix | 1 | Use `strings.CutPrefix` for uppercase `FILE:` cache paths; retain unsupported-cache errors, empty-path rejection and Windows drive handling |
| stringsseq | 2 | Use `strings.SplitSeq` for DNS labels and `bytes.SplitSeq` for message-fixture line checks; retain empty/trailing segments and read-only input handling |
| errorsastype | 1 | Use `errors.AsType[*net.OpError]` in the cancellation assertion; retain independent context identity and acceptance/uncertainty assertions |
| stringsbuilder | 1 | Assemble multiple verbose DNS responses without repeatedly copying the growing prefix |
| bool-format | 7 | Use `strconv.FormatBool` for four authentication fields and three boolean subtest names; retain exact lowercase text |
| integer-format | 2 | Use decimal `FormatUint` for the uint16 DC port and `Itoa` for reply counts; retain endpoint matching and report text |
| concat-loop | 1 | The same DNS response assembly change resolves this second analyzer's identity |

Pinned analyzer fixers handled mechanical changes. Review corrected missing
`strconv` imports and a stray generated semicolon, completed the nested
resolver transformation that a first pass only partly exposed, and replaced
the generated source-line-based builder name with a domain-named helper.
No broad auto-fix outside modernize/perfsprint was applied.

The [DNS response helper](../internal/mail/diagnostics.go) formats each response
once and uses a builder for multiple responses. Empty responses remain empty.
The single-response path returns its formatted string directly: an initial
generated builder version added **96 B and one allocation** to that common
case, which measurement caught and the final implementation removes.
The outer formatter still chooses the same status, winner/responders text,
verbose metadata and output path; no lock, callback, error or ownership policy
was moved.

#### Characterization and measured results

Characterizations passed against the original production source before
transformation; the final expanded cases also passed using an immutable
original-production overlay. They constrain:

- Exact DNS detail and emitted bytes in both verbosity modes, selected and
  absent winners, ordered IPv4/IPv6 responders, quoted/newline peer text and
  RCODE names, plus zero/single/multiple response cardinalities.
- All four authentication booleans, including their order and lowercase
  `true`/`false` values.
- DNS-name normalization, label/name limits, empty/trailing labels, IP rejection,
  leading/trailing hyphens, non-ASCII, NUL and exact error strings.
- Both resolver comment-delimiter orders, existing last-suffix behavior,
  scanner/close error identity and exactly-once cleanup.

Final paired benchmarks used Go 1.26.9, linux/amd64, the same QEMU host,
GOMAXPROCS=2, serial alternating order, ten samples per variant and 300 ms per
benchmark. Both binaries used identical saved test files, including the new
benchmarks, so fixture modernization is not confused with production changes.
The existing small runtime-breakdown benchmarks were included.

| Measured path | Median B/op before -> after | Allocations/op before -> after | Timing conclusion |
| --- | ---: | ---: | --- |
| Authentication, false fields | 1,242 -> 1,220 | 32 -> **28** | No significant CPU change |
| Authentication, true fields | 1,236 -> 1,220 | 32 -> **28** | No significant CPU change |
| Verbose DNS, 16 responses | 21.51 KiB -> **11.28 KiB** | 118 -> **109** | No significant CPU change |
| Verbose DNS, 128 responses | 833.99 KiB -> **91.00 KiB** | 791 -> **675** | 458.5 -> **141.0 us**, -69.25%, p < .001 |

All allocation improvements above were significant (p < .001). Builder growth
replaces quadratic accumulated-prefix copies with amortized linear response
assembly; these figures measure allocated bytes, not a certified peak-RSS or
production throughput ceiling. The 128-response workload improves allocated
bytes by 89.09%. No CPU improvement is claimed for nonsignificant rows or
unmeasured cache/name/endpoint simplifications.

Zero- and single-response verbose cases retain **1,056 B/22 allocations** and
**1,648 B/28 allocations** respectively. All four compact DNS cases retain
**368 B/13 allocations**; all four runtime-breakdown allocation rows are
unchanged. A noisy compact/128 timing row initially suggested +8.88% (p=.030).
A separate, longer twenty-sample, one-second paired confirmation measured
**1.922 -> 1.940 us**, nonsignificant (p=.753), with unchanged allocations.
The full timing matrix had substantial shared-host variation; absence of
significance is not proof of equivalence. No speculative pool, cache,
concurrency, guessed capacity or runtime tuning was added.

#### Approved remaining allocation dispositions

These are the only remaining L07 findings on every platform; they stay visible
without suppressions:

| File and original line | Finding | Accepted rationale |
| --- | --- | --- |
| [configuration_test.go](../cmd/ztmail/configuration_test.go), 120 | Preallocate expected DNS endpoints | The default case deliberately expects a nil slice. Conditional capacity scaffolding has no measured production benefit and must not weaken that nil-versus-empty assertion |
| [message_bench_test.go](../internal/mail/message_bench_test.go), 19 | Preallocate twelve benchmark cases | Case construction is outside timed loops. Retain the readable three literal seeds and generated folded/recipient families rather than a capacity-only rewrite |
| [report_json_test.go](../internal/mail/report_json_test.go), 82 | Preallocate expected table IDs | A small assertion-only accumulation is not a measured bottleneck; retain its simple nil-starting fixture rather than claim an application improvement |

#### Final validation and completion

| Complete analyzer occurrences | Linux | Windows | Darwin |
| --- | ---: | ---: | ---: |
| Phase 9 baseline | 2,234 | 2,227 | 2,229 |
| Phase 10 final | **2,196** | **2,192** | **2,191** |
| Net reduction | **38** | **35** | **38** |
| Remaining modernize / perfsprint | **0 / 0** | **0 / 0** | **0 / 0** |
| Remaining approved prealloc | **3** | **3** | **3** |
| New findings against fixed `10f974b` gate | **0** | **0** | **0** |

The complete delta is exactly 24/23/24 modernize and ten perfsprint occurrences,
two Unix SplitN magic-number occurrences, and two test/benchmark funlen
statement-count findings. `WaitGroup.Go` removes the manual bookkeeping that
put `BenchmarkTestMessageObserverWait` and
`TestConcurrentCallsUseIndependentLeasesAndContexts` over the statement limit;
no arbitrary function splitting accounts for those reductions. Other analyzer
counts are unchanged. Existing non-L07 debt and the fixed adoption baseline
remain visible; no threshold, analyzer, exclusion or Make/CI wiring was weakened.

- `make test` passed, including formatting, pinned lint/gate, release-note
  checks, shuffled race tests and vet. The final full
  `-race -shuffle=on -count=2` run passed in all three packages:
  **3,340 passing test/subtest events**, six expected helper/environment skip
  events, **92.0%** statement coverage. All nine touched production functions,
  including the new helper, have 100% statement coverage; this is not a
  branch-coverage or exhaustive-testing claim.
- Focused characterizations passed ten shuffled race iterations. The modified
  concurrent observer/shared/independent benchmark bodies also executed with
  race detection and one timed operation, retaining their worker waits and
  cancellation checks.
- All four existing fuzz targets passed with `FUZZ_TIME=5s` and two workers:
  message preparation 46,889 executions, envelope round trips 25,986, domain
  formatting 23,228 and JSON schema 8,517. This is bounded fuzz evidence, not
  proof against every input.
- All three complete reports and fixed-baseline gates were regenerated.
  CGO-free native-tag vet/build and CLI linking passed for
  Linux/Windows/Darwin on amd64 and arm64. Windows amd64 and Darwin arm64
  native-tag CLI tests linked; actual offline Linux native smoke passed.
  CLI help is byte-for-byte identical against the original binary.
- Windows/macOS were cross-checked, not executed natively in this phase.
  No live AD/SMTP, interactive password, domain-joined SSPI, release or production
  certification was attempted. Application manifests, public APIs and source
  version are unchanged; statistical tools and evidence remain task-local.

Reassessment corrected fixer omissions, nested modernization, the single-reply
allocation regression and inadequate initial timing confidence. Every scoped
identity is either resolved with evidence or one of the three specifically
approved fixture dispositions. **Phase 10 is complete; Phase 11 is next.**
Retiring the adoption baseline requires Phase 11's separate complete-backlog
reconciliation and approval; this closeout does not authorize hiding the
remaining 2,196/2,192/2,191 raw occurrences. No push, tag or release is included.

## Updated lint policy reassessment (2026-11-17)

**Historical snapshot:** this section records the user's replacement policy
before the subsequently approved
[analysis-repair/formatting slice](#approved-analysis-repair-and-formatting-slice-2026-11-17).
Its coverage gaps and totals are not the current configuration/results.

**Application source:** `f0cf378`, unchanged since the Phase 10 closeout.
**Scope:** rerun the user's uncommitted lint/build configuration and update this
review only. No analyzer fix, source rewrite, configuration correction,
dependency-manifest change, commit or baseline advancement is part of this
reassessment.

The measured configuration fingerprints are:

- `.golangci.yml` SHA256:
  `b2562dc18df85f2568cc0f9bcb502bb0bb8066523eb97085567cb487c612ffeb`
- `.custom-gcl.yml` SHA256:
  `7cd0dc923b88f2909a77b88969b548bad6eeb9afcc1ebd2d0bf801834be4fcf9`

### Actual tool and coverage changes

Schema verification and the custom rebuild both succeeded. The rebuilt binary
uses Go **1.26.9**, golangci-lint **v2.15.0**, and resolved NilAway
**v0.0.0-20261112030514-ccd005690d1e**. The build request is now `latest` rather
than that immutable NilAway version; this run happened to resolve the same
revision, but a future rebuild need not. Application module versions did not
change.

All three actual inventories match **37 enabled linters**, plus the two
configured formatters, **gofumpt** and **gci**. Relative to the Phase 10 policy,
27 linters were added and 13 removed. The new rules add vet/staticcheck,
wrapping/error checks, assertion/lifecycle checks, interface/global/return
policies, nesting, package hygiene and API documentation/style checks.
The removed analyzers are cyclop, exptostd, funcorder, funlen, goconst, lll,
mnd, modernize, nilnil, perfsprint, prealloc, sloglint and usestdlibvars.
An absent finding from one of these disabled analyzers is not a resolved
historical disposition.

Other material coverage changes:

- **NilAway is enabled but not meaningfully scoped to this project.** Its
  `include-pkgs` is the template `github.com/your-org/your-repo`, not
  `github.com/otuschhoff/ztmail`. The previous explicit test-file inclusion
  setting is also absent. Zero NilAway findings must not be used as evidence
  of a clean project nil-flow analysis.
- **Struct initialization is opt-in.** `exhaustruct_v5.explicit-mode` is now
  true; no `exhaustruct:enforce` annotation exists in application/test Go
  sources. Tests are also explicitly excluded from this analyzer. Zero
  exhaustruct findings do not establish the old full-initialization policy or
  resolve the retained 787 test occurrences.
- **Tests remain in analysis**, as shown by their reported findings, but
  gocognit, gochecknoglobals, wrapcheck, exhaustruct_v5 and forbidigo now have
  explicit test exclusions. The previous explicit empty exclusion presets
  were removed, so built-in default exclusions also apply.
- **Production thresholds changed.** Gocognit is now 15 rather than 30;
  nestif starts at 4 and interfacebloat's maximum is 5. Vet enables all of
  its configured checks except fieldalignment, exposing shadowing findings
  that the ordinary `go vet` command did not report.
- **Scope and reporting changed.** The explicit `native_smoke` build tag is
  gone; these runs cover ordinary platform builds, not the native-tag tests.
  The timeout is five rather than fifteen minutes, module downloads are
  read-only, and the previous unlimited/per-line reporting settings are gone.
  Default issue caps and line deduplication now hide findings in the ordinary
  reports.
- **Formatting is part of the observed lint result.** Gofumpt/gci emitted
  findings through `run`; this is not merely an unused formatter declaration.
  The separate Make format check still uses gofmt and therefore does not
  establish compliance with these stricter formatting/import-group rules.

### Fresh measured results

The normal [lint entrypoint](../.github/scripts/lint.sh) was executed serially
for Linux, Windows and Darwin amd64, CGO disabled, with the updated configuration
unchanged. All analysis completed; each fixed-`10f974b` gate exited **1 because
of findings**, not a build, schema, timeout or analyzer-execution failure.

To expose hidden volume, supplemental non-mutating runs used only these
reporting overrides:

```text
--max-issues-per-linter=0 --max-same-issues=0 --uniq-by-line=false
```

They retain the new analyzer selection, thresholds, exclusions and build
scope. They are **uncapped under the current policy**, not the old strict
profile or an exclusion-free audit. Informational runs explicitly use
`--issues-exit-code=0`; their exit zero is not a clean-quality result.
Supplemental uncapped gates still exit 1.

| Result | Linux | Windows | Darwin |
| --- | ---: | ---: | ---: |
| Normal `full.json` displayed occurrences | 333 | 332 | 331 |
| Uncapped `uncapped.json` occurrences | **684** | **677** | **679** |
| Uncapped production / test occurrences | 321 / 363 | 320 / 357 | 321 / 358 |
| Normal `new.json` fixed-baseline occurrences | 27 | 26 | 27 |
| Uncapped `uncapped-new.json` fixed-baseline occurrences | **45** | **44** | **45** |
| Uncapped gated production / test occurrences | 37 / 8 | 36 / 8 | 37 / 8 |
| Configured and uncapped gate result | **FAIL** | **FAIL** | **FAIL** |

These are platform occurrences, not distinct bugs. In particular, comparing
333 displayed or 684 uncapped Linux findings with Phase 10's 2,196 would
misrepresent a policy/filtering change as source remediation. No application
code changed between those measurements. Default caps can also change which
representative diagnostics appear; `full.json` is no longer a complete
backlog despite its filename.

The complete current-policy uncapped breakdown is:

| Analyzer / formatter | Linux | Windows | Darwin |
| --- | ---: | ---: | ---: |
| errcheck | 69 | 68 | 68 |
| errorlint | 5 | 5 | 5 |
| exhaustive | 4 | 4 | 4 |
| forcetypeassert | 35 | 35 | 35 |
| gci | 13 | 13 | 13 |
| gochecknoglobals | 8 | 8 | 8 |
| gocognit | 40 | 40 | 40 |
| gocritic | 5 | 5 | 5 |
| gofumpt | 73 | 72 | 73 |
| gosec | 55 | 56 | 53 |
| govet | 101 | 99 | 99 |
| ireturn | 8 | 8 | 8 |
| nakedret | 34 | 34 | 34 |
| nestif | 28 | 28 | 28 |
| nonamedreturns | 19 | 18 | 19 |
| revive | 85 | 85 | 85 |
| staticcheck | 20 | 20 | 20 |
| wrapcheck | 82 | 79 | 82 |

Other enabled linters emitted no finding within the effective scope; this is
not proof that excluded, opt-in or incorrectly scoped code was checked.
The uncapped Linux/Darwin gate has one errorlint, 18 gofumpt, three govet,
three ireturn, two nestif, three nonamedreturns, six revive, four staticcheck
and five wrapcheck occurrences. Windows differs only by one fewer
nonamedreturns occurrence. There is no clean-gate claim for this policy.

### Remediation implications and Phase 11 boundary

1. **Approve the intended analysis contract before changing source.** Correct
   or explicitly accept the NilAway scope, pin-versus-latest choice, opt-in
   struct policy, test/default exclusions, native-tag coverage and issue caps.
   This reassessment records those choices as found; it does not silently
   restore or weaken either policy.
2. **Triage all 45/44/45 uncapped gated occurrences, not just displayed
   representatives.** Separate formatting/documentation and API-style rules
   from confirmed correctness problems. Do not equate every diagnostic with
   a bug or an exploitable vulnerability.
3. **Preserve characterized exceptions.** The new errorlint warning at
   [smtp_connection.go](../internal/mail/smtp_connection.go) compares the bare
   `net.ErrClosed` sentinel deliberately. Phase 7 tests require wrapped/joined
   independent close failures to remain visible; blindly replacing this with
   `errors.Is` would violate that disposition. Similarly, named results used
   by deferred cleanup must not lose error propagation merely to satisfy
   nonamedreturns/nakedret.
4. **Stage any authorized formatting separately from semantic changes.**
   Gofumpt/gci normalization, exported API comments, interface returns,
   shadowing/wrapping policies and production complexity need their own
   reviewed corrections or explicit dispositions. No such fix is included
   in this measurement-only request.
5. **Do not retire or move the adoption baseline yet.** Phase 11 now needs a
   reconciliation under the approved updated profile, including a decision
   on how historical findings disabled or excluded by this policy are
   represented. Historical Phases 7-10 remain complete within their recorded
   approved scopes; their old gates do not establish acceptance of new rules.

Fresh normal and supplemental JSON/text reports are under
[dist/lint/reports/](../dist/lint/reports/), with exact tool/configuration
evidence retained in the session. No application tests, fuzzing, native smoke
or performance measurements were rerun: application source is unchanged and
the requested validation was the updated lint analysis. Make's lint
prerequisite is currently failing. No application/configuration fix, commit,
push, tag or release was performed.

## Approved analysis repair and formatting slice (2026-11-17)

**Starting application source:** `f0cf378`. **User-approved scope:** repair the
identified configuration prerequisites and perform formatting-only cleanup.
This is a preparatory slice, not completion of Phase 11 or authorization to
silence the remaining semantic/API-policy findings.

### Approved inventory and policy

- **Structural:** run only the configured gofumpt/gci formatters over all
  **123 tracked Go files**, including platform adapters and native-tag tests.
  **74 files changed.** No manual application-logic rewrite, API rename,
  signature change, helper extraction or new application/test abstraction.
- **Behavioral:** change analysis coverage/reproducibility/reporting only.
  NilAway now includes `github.com/otuschhoff/ztmail` and explicitly includes
  test files. Its build version is re-pinned to the already-resolved
  **v0.0.0-20261112030514-ccd005690d1e**; golangci-lint remains **v2.15.0**,
  built with Go **1.26.9**. Explicit `tests: true` and `native_smoke` coverage
  are restored. Issue caps and per-line deduplication are disabled, making
  ordinary full/new reports complete within the configured analysis scope.
  No application behavior change is intended or accepted.
- **Measured optimization:** none. No benchmark or allocation improvement is
  claimed for formatting.

The user explicitly retained the **37-linter selection**, thresholds,
opt-in-only exhaustruct policy, five explicit test exclusions and built-in
default exclusions. No enforcement annotations, new suppressions, blanket
exclusions or analyzer removals were added. Zero findings still do not certify
excluded or unannotated struct surfaces. The adoption baseline remains
`10f974b02c984122789c558e1ee594b49d1297cd`; neither the
[lint entrypoint](../.github/scripts/lint.sh), [Makefile](../Makefile) nor CI
entrypoints changed. Make/CI continue to consume the same configuration.
Application dependencies and toolchain requirements are unchanged.

Final configuration fingerprints:

- `.golangci.yml` SHA256:
  `e01f7c7fa6fe11409b4ad5b6c9c924bd05df04f32677c94c798dfdddcb0c9427`
- `.custom-gcl.yml` SHA256:
  `b4bfc2a0e80a7975c7034a300e97585e3e6232d5ee5f48c54f02439a4dfd919e`

### Exact formatting and diagnostic results

The repaired-policy baseline was measured **before** formatting, separately
from the earlier ordinary-build/template-scope reassessment. Restoring real
NilAway scope adds three known nil-flow diagnostics per platform; restoring
native tests adds one nestif occurrence per platform and one Windows gosec
occurrence. These coverage effects are not introduced application defects.

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Repaired-policy full report before formatting | 688 | 682 | 683 |
| Final full report | **600** | **595** | **595** |
| Final full production / tests | 295 / 305 | 294 / 301 | 295 / 300 |
| Gofumpt findings before / after | 73 / **0** | 72 / **0** | 73 / **0** |
| Gci findings before / after | 13 / **0** | 13 / **0** | 13 / **0** |
| Fixed-baseline findings before / after | 45 / **72** | 44 / **71** | 45 / **72** |
| Final gated production / tests | 41 / 31 | 40 / 31 | 41 / 31 |
| Previously existing findings newly exposed to gating | 45 | 45 | 45 |
| New full-report diagnostic identities | **0** | **0** | **0** |
| Final gate status | **FAIL (findings)** | **FAIL (findings)** | **FAIL (findings)** |

Full-report comparison normalizes source coordinates and source-span line
counts in diagnostic messages, not analyzer names, affected files or actual
rule content. Every remaining nonformatter gated identity from before this
slice is retained. The 18 gated formatter findings disappear, but changed
formatting/import/declaration lines bring 45 existing full-report findings
into the fixed-baseline diff on each platform. Thus the increased gated
totals do not indicate new full-report defects; they also must not be hidden
by moving the baseline or claiming a green incremental gate.

Two additional revive diagnostics stop being emitted after gofumpt groups
adjacent variable declarations:
[ErrAcceptedOutput](../internal/mail/output.go) and
[ErrRelayUnavailable](../internal/mail/smtp.go). **No API comments were added.**
This is a formatter-induced reporting change, not two completed documentation
fixes; the missing individual API documentation remains explicit debt.
All other nonformatter full-report identities/counts are preserved.

The final Linux/Darwin gate contains errorlint **1**, forcetypeassert **18**,
gochecknoglobals **6**, gosec **6**, govet **5**, ireturn **3**, nestif **2**,
nonamedreturns **3**, revive **16**, staticcheck **6** and wrapcheck **6**.
Windows has one fewer nonamedreturns finding. The three known full-report
NilAway flows remain visible on every platform; this slice does not reinterpret
their guarded-path dispositions as confirmed panics.

### Preservation proof and validation

- Unchanged-source characterization passed before formatting: **1,670 passing
  test/subtest events**, three skips.
- An immutable pre-format source archive was compared against **all 123 files**.
  ASTs match after normalizing only nonsemantic positions/comments, import
  order, safe declaration grouping, equal-valued integer spelling and redundant
  slice-element type spelling. Type-alias identity, variadic calls, declaration
  order, constant/iota grouping, names, expressions, literal values and control
  flow remain significant. Compiler/lint directives also match; this tree's
  compiler directives are build constraints.
- The equivalence checker passed **15 positive/negative controls**, including
  rejection of changed integer values, nil-versus-empty slices, initializer
  order, iota grouping, alias identity, variadic calls, slice-element types,
  bare-sentinel handling and build constraints. The check covers production
  and test source, not merely formatting diagnostics.
- A second configured formatter pass produced an empty diff across all tracked
  Go files. `make fmt-check` and `git diff --check` passed.
- Twice-shuffled full race/coverage tests passed: **3,340 passing test/subtest
  events**, six skips, **92.0%** statement coverage. Ordinary `go vet ./...`
  and the release-note script tests passed.
- Linux race-enabled native smoke passed, with **seven passing test/subtest
  events**. Native-tag build, vet and test linking passed for all six
  Linux/Windows/Darwin amd64/arm64 targets. Cross-linking is not a claim of
  executing Windows/macOS native tests on this Linux host.
- CLI help is byte-identical to an original-source Go-overlay run.
- Actual enabled inventories still match all **37 linters** on all three
  platforms. Ordinary uncapped full/gate analyses completed. Another linter
  process briefly blocked the final Darwin gate's global runner lock; an
  otherwise identical retry with `--allow-serial-runners` completed and exited
  **1 for its 72 findings**, not an analysis failure.
- Configuration, original-source, inventory, before/after-report,
  equivalence/control, test/coverage, cross-target and CLI-output evidence is
  retained in the session. Unrelated user editor/ignore changes are preserved.

**Re-evaluation:** the approved analysis-repair/formatting slice is complete.
It preserves the bare-`net.ErrClosed` comparison and named-result/deferred-cleanup
contracts rather than changing them to satisfy new lint policies. There is no
clean `make test` claim: its lint prerequisite still fails on the documented
nonformatter findings, while its application test/vet checks passed separately.
No fuzz or benchmark campaign was warranted for this mechanical slice.

**Next boundary:** triage all **72/71/72** gated occurrences under the repaired
policy, including the 45 newly exposed existing findings per platform, before
attempting full-report reconciliation and baseline retirement. API comments,
intentional interface returns, error identity, deferred cleanup and assertion
semantics require their own corrections or explicit dispositions. This slice
does not authorize accepting those findings or weakening the approved policy.
The user subsequently authorized committing this slice. No push, tag or
release was performed.

## Approved fixed-baseline finding reconciliation (2026-11-17)

**Starting source:** `7181761`. The user approved reconciliation of all
**72 distinct** remaining gated occurrences, including narrowly justified
exceptions. Windows contains 71 of these occurrences because its build does
not include the Unix resolver-file cleanup function. This follow-on scope
supersedes the preceding preparatory slice's open triage boundary; it does not
retire the baseline or complete Phase 11's full-tree reconciliation.

### Approved scope and preservation boundaries

- **Structural:** replace the 18 flagged TCP-address assertions with checked
  extraction; remove four read-only command function aliases and qualify all
  callers, including native-tag tests; add accurate API comments; simplify
  local shadowing, return order and equivalent conditions/switches; extract
  default-sender management preparation without changing validation order.
- **Behavioral:** no intended product-policy, output, error-text, error-chain,
  public-API, input-ownership or submission/retry change. Preserve the two
  mutable command test hooks, interface-return contracts, named results used
  by deferred cleanup, and the deliberate bare-close-sentinel comparison.
  Keep executable-fixture and intentionally unsafe-key test semantics.
- **Measured optimization:** none. Complexity reduction is recorded below,
  but no allocation or throughput improvement is claimed.

The 37 selected linters, their thresholds, both formatters, NilAway scope and
pin, opt-in exhaustruct enforcement, test/default exclusions, native tag,
unlimited reporting and undeduplicated output remain unchanged. Configuration
fingerprints are identical to the preceding slice. The adoption baseline is
still `10f974b02c984122789c558e1ee594b49d1297cd`; there is no Make/CI entrypoint,
toolchain or dependency change.

### Original per-occurrence dispositions

The complete source-anchored inventory, platform membership and disposition
of each occurrence are retained with the session evidence. Counts below are
diagnostic occurrences, not unique source lines: for example, the cleanup
test helper's return order produced both revive and staticcheck findings.

| Analyzer | Original distinct findings | Corrected | Narrow exceptions |
|---|---:|---:|---:|
| errorlint | 1 | 0 | 1 |
| forcetypeassert | 18 | 18 | 0 |
| gochecknoglobals | 6 | 4 | 2 |
| gosec | 6 | 0 | 6 |
| govet | 5 | 5 | 0 |
| ireturn | 3 | 0 | 3 |
| nestif | 2 | 2 | 0 |
| nonamedreturns | 3 | 1 | 2 |
| revive | 16 | 16 | 0 |
| staticcheck | 6 | 6 | 0 |
| wrapcheck | 6 | 0 | 6 |
| **Total** | **72** | **52** | **20** |

Corrections and exact preservation decisions:

- The 17 flagged internal SMTP fixture/benchmark assertions use a shared
  checked [TCP-port helper](../internal/mail/smtp_test.go). It accepts
  `testing.TB`, reports the actual address type and rejects typed-nil TCP
  addresses. The root integration test checks its single assertion locally.
  Listener ownership, peer-error checks and cleanup remain intact; unrelated
  full-tree assertions are not silently included in this slice.
- Read-only aliases for `ApplySender`, `EnvelopeAddress`, `CanonicalMail`
  and `DNSName` are removed. Direct calls retain the same arguments and
  results. `newTestReport` and `prepareMessage` remain explicitly documented
  mutable test hooks; this is not a new global-state framework.
- Seventeen actual API comments now document the flagged APIs and eight
  public type aliases, including individual comments for
  [ErrAcceptedOutput](../internal/mail/output.go) and
  [ErrRelayUnavailable](../internal/mail/smtp.go). Their missing comments
  had previously become invisible through declaration grouping; that
  documentation debt is now genuinely corrected. The aliases remain aliases.
  Authentication evidence is not described as proof of message delivery.
- [Default-sender preparation](../cmd/ztmail/default_sender.go) retains action,
  recipient, sender-flag, credential-source and AD-option validation order.
  AD lookup still enables password prompting; non-AD management still bypasses
  AD option validation. The STARTTLS switch retains advertisement checking,
  timing, handshake evidence, post-TLS EHLO error handling and off-mode output.
  Implicit TLS and unsupported private modes remain no-ops in this helper.
- Cache-path De Morgan simplification preserves short-circuit bounds, Windows
  drive paths and exact rejection errors. The testmail sender switch preserves
  empty, null and explicitly configured sender semantics. SMTP authentication
  error renames still assign into the outer named result on return, preserving
  deferred security/connection cleanup. Only the pure mTLS forwarding wrapper
  loses an unnecessary result name. The private cleanup test helper now returns
  its error last, and both callers change consistently.
- The errorlint exception preserves **bare** `net.ErrClosed` equality:
  wrapped/joined independent close failures must not disappear. Existing
  close-cause regression tests remain authoritative.
- The three interface-return exceptions retain the backend security-context
  ownership contract and its test implementation. The two named-result
  exceptions retain deferred resolver/racing-view cleanup that invalidates
  returned data and joins close errors.
- Five rule-specific G306 exceptions retain owner-only `0700` executable
  sendmail fixtures in private temporary directories. The single G302
  exception retains deliberate `0644` key permissions so the test verifies
  production rejection. No production permission is weakened.
- The six wrapcheck exceptions preserve the existing version writer error,
  delivery adapter and already-contextualized output/recipient errors.
  Exceptions are source-local and explained; there is no blanket analyzer
  exclusion or gratuitous diagnostic-prefix change.

### Coupled findings and exact full-report accounting

Qualifying former aliases brings two existing shadow warnings into the changed
lines: DNS override validation and envelope-sender validation. Both are fixed
with scoped error names. Direct `ApplySender` calls also expose two unwrapped
return diagnostics, one gated and one full-report-only. Each receives the same
narrow command-boundary exception preserving established sender diagnostics.
These are additional to the 72-original-occurrence table.

Direct calls make five additional NilAway paths visible through
[RewriteSender](../internal/mail/message.go): four from fallback tests and
one from certificate-submission validation. These are additional traces to
the already reported guarded slice access, not newly added dereferences.
The positive-index check short-circuits access to the byte before the first
newline; the rewrite loop requires an offset below the input length.
[Boundary tests](../internal/mail/message_nil_test.go) cover nil, empty,
newline-free, leading-LF and leading-CRLF input without panic or input mutation.
All eight resulting NilAway diagnostics remain in full reports, including
the three previously visible warnings; no NilAway suppression was added.

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 600 | 595 | 595 |
| Prior occurrences removed or locally excepted | 74 | 73 | 74 |
| Newly visible guarded NilAway paths | 5 | 5 | 5 |
| **Final full findings** | **531** | **527** | **526** |
| Final full production / tests | 257 / 274 | 257 / 270 | 257 / 269 |
| Fixed-baseline findings before | 72 | 71 | 72 |
| **Final fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Coordinate-normalized full-report comparison additionally records an existing
gocognit finding changing score, not a new warning: command-construction
complexity decreases from **24 to 17** and remains above the configured
threshold of 15. Its diagnostic count remains one. Thus the table's arithmetic
does not misclassify that changed metric as a removed and newly introduced
problem. No finding is hidden by advancing the adoption baseline.

### Validation and re-evaluation

- Before production edits, **42 selected test/subtest events** passed,
  including six new management-validation cases and three new non-STARTTLS
  mode cases alongside existing password, cache-path and cleanup contracts.
  Focused post-change checks pass with ordinary and native-tag builds.
- Final twice-shuffled full race/coverage tests pass: **3,362 passing
  test/subtest events**, six skips and **92.0%** statement coverage.
- All final tests also pass against an overlay of all **39 original
  production files**: **1,681 passing test/subtest events**, three skips.
  CLI help is byte-identical between original-production and final runs.
  This is behavior-preservation evidence, not a claim that the refactored
  ASTs are identical.
- Actual enabled inventories retain the same **37 linters** on all three
  platforms. Uncapped full reports and all three fixed-baseline gates complete.
  Both configured formatters produce an empty diff across all **123 tracked
  Go files**. `git diff --check` passes.
- The actual **`make test` passes**, including its formatting and lint
  prerequisites, release-note script tests, shuffled full race tests and
  ordinary vet. Full-report warnings remain informational in this adoption
  gate; passing Make is not a claim of a clean full-tree lint run.
- Race-enabled Linux native smoke passes with **seven test/subtest events**.
  Native-tag build, vet and test linking pass on Linux/Windows/Darwin,
  amd64/arm64. Cross-target linking does not execute Windows/macOS tests.
- Original/final source, per-occurrence dispositions, reports/inventories,
  output comparison, coverage and validation evidence are retained in the
  session. Unrelated user editor/ignore changes are preserved.

**Re-evaluation:** all approved original occurrences and coupled changed-line
findings are accounted for; incremental gates are green without policy,
baseline, public-API or error-contract changes. The approved reconciliation
slice is complete. Its intentional exceptions are accepted local contracts,
not claims that the corresponding generic rule now holds everywhere.

**Next boundary:** Phase 11 still requires an approved per-occurrence
reconciliation of the **531/527/526 full-tree findings**, including the now
visible nil-flow paths, remaining complexity, error checking and historical
dispositions under the selected policy. Do not retire the adoption baseline,
enable a clean full-tree gate, suppress the remaining debt or change product
behavior without that review. No benchmark/fuzz campaign, live corporate
DNS/AD pilot, platform-runtime certification or release was performed here.
The user subsequently authorized committing this slice. No push or tag was made.

## Approved test-fixture assertion slice (2026-11-17)

**Starting source:** `eeaca9d`. The user approved the specific **17-assertion,
nine-test-file** inventory, identical on Linux/Windows/Darwin. This is a
test-only structural slice within Phase 11, not approval to reconcile all
remaining full-tree findings or retire the adoption baseline.

### Inventory and implementation

| Assertion group | Occurrences | Disposition |
|---|---:|---|
| TCP listener ports | 6 | Four existing-helper calls and two checked local extractions |
| LDAP BER message IDs | 3 | Checked `int64` extraction; worker reports and returns on mismatch |
| Report-cell strings | 4 | Checked extraction before existing content/strength assertions |
| Keys and signers | 4 | Checked extraction while retaining ownership and signing checks |
| **Total** | **17** | **All corrected; no exceptions or new suppressions** |

- Four internal SMTP sites reuse the existing
  [smtpTCPPort helper](../internal/mail/smtp_test.go): the deadline/timer-lag
  fixture, no-email authentication fixture, subprocess TLS fixture and fresh
  client-certificate evidence fixture. Two
  [library-test sites](../ztmail_test.go) check address type and typed-nil TCP
  pointers before starting peer goroutines. Existing listener cleanup, peer
  results, concurrent lease/context isolation and no-email assertions remain.
- The [LDAP race fixture](../internal/mail/ldap_race_test.go) checks the
  StartTLS, SASL-bind and search message IDs. On a type mismatch it calls
  `Errorf` and returns, allowing deferred connection close and worker completion;
  it does not call `Fatal` from a background worker or continue with a zero ID.
  Successful response IDs, race/scoping checks and peer lifetime are unchanged.
- [Security-table tests](../internal/mail/security_report_test.go) and
  [TLS report tests](../internal/mail/tls_report_test.go) still require actual
  string cells, not permissive formatting conversions. They retain HTML column
  alignment, SSPI-versus-ticket separation and weakest-component expectations.
- [Custom-signer tests](../internal/mail/tls_credentials_validation_test.go)
  check the Ed25519 private key, prepared `crypto.Signer` and Ed25519 public key
  before use. They still sign using the prepared output, verify the signature,
  assert borrowed signer identity and mutate input metadata to verify isolation.
  Signing errors fail before public-key extraction. The
  [prepared-trust test](../internal/mail/tls_policy_test.go) checks its original
  signer and retains changed-signer and time-decision validation. Typed-nil
  rejection tests remain intact.

No generic assertion framework, helper API change, new dependency or test
exclusion is introduced. All **39 production files** remain byte-identical.
There is no application behavior change or measured optimization claim;
unexpected fixture types now produce explicit test failures instead of forced
assertion panics.

### Exact results and preservation evidence

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 531 | 527 | 526 |
| Removed forcetypeassert occurrences | 17 | 17 | 17 |
| **Final full findings** | **514** | **510** | **509** |
| **Remaining forcetypeassert findings** | **0** | **0** | **0** |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Coordinate-normalized full-report comparison verifies exactly those 17 removals
and **no other added or removed diagnostic identities** on each platform.
All eight NilAway diagnostics remain visible. Enabled inventories retain the
same **37 linters**; configuration, thresholds, native/test coverage, default
and test exclusions, toolchain/dependencies and the fixed baseline
`10f974b02c984122789c558e1ee594b49d1297cd` are unchanged.

- Semantic references map the existing TCP helper, LDAP fixture worker and
  library SMTP server helper. The latter reveals an additional quoted-mailbox
  caller, included in the focused safety net.
- Before edits, **76 focused test/subtest events** pass. The same **76 events**
  pass afterward, covering all mapped affected callers and fixture assertions.
- The actual **`make test` passes**, including formatting, the Linux lint gate,
  release-note script tests, shuffled full race tests and ordinary vet.
  Windows and Darwin uncapped full/gate analyses also complete successfully.
- Both configured formatters produce an empty diff across all **123 tracked
  Go files**. `git diff --check` passes.
- Hash checks verify that exactly the nine approved test files changed among
  tracked Go files; all production files, other tests, policy/manifests,
  Make/lint entrypoints and unrelated user ignore/editor files are unchanged.
  Source snapshots, per-occurrence dispositions and validation/report evidence
  are retained in the session.

**Re-evaluation:** all 17 approved occurrences are corrected, with unchanged
success-path test expectations and no coupled lint findings left to address.
The slice is complete. There is no new coverage/performance claim, fuzz campaign,
native-platform runtime certification or live DNS/AD pilot; production code is
unchanged. The user subsequently authorized committing this slice.

**Next boundary:** Phase 11 still needs approved, bounded reconciliation of
the **514/510/509 full-tree findings**. Preserve historical accepted contracts
and keep nil-flow, complexity, error-handling and API-documentation debt visible.
Do not silently expand this slice, weaken policy or retire the baseline.

## Approved API documentation slice (2026-11-17)

**Starting source:** `06a6236`, the separately authorized assertion-slice
commit. The user then approved a documentation-only inventory of **62
findings in 16 existing Go files**: two missing package comments and 60
exported-declaration or constant-block comment findings. No executable change,
API rename/removal, new file, suppression or policy adjustment was authorized.

### Documentation scope

- Document the CLI and internal transport packages, AD client/lease borrowing,
  DNS-only resolution and the distinction between absent host mail and failed
  canonical lookup.
- Explain [Config](../internal/mail/config.go), mutable certificate/trust
  ownership and borrowed signing-key constraints. Distinguish preparation-time
  validation from per-operation certificate validity checks.
- Document report configuration before callbacks, retained output errors,
  writer-callback reentry restrictions, issue checkpoints, timing, discovery
  copies and DNS diagnostics. Authentication, exchange and certificate metadata
  are not described as proof of message or mailbox delivery.
- Explain envelope quoting/null senders, host-sendmail aliases and prohibited
  targets, canonical recipient fallback and sender-rewrite input ownership.
- Document transport/backend security-context ownership, TLS/authentication
  modes, root sources, CA digest selectors and platform feature errors. Add
  individual comments to every member of the flagged constant blocks rather
  than merely hiding missing comments through declaration grouping.
- Describe credential loading accurately: key regular-file/permission checks
  are distinct from PEM-bundle framing and subsequent signing-CA suitability
  checks. Diagnostic testmail construction is explicitly separate from sending.

The comments were checked against their implementations. Existing exported
names, aliases, signatures, field/tag shapes, constants, error strings,
ownership behavior, output schema and retry classifications are unchanged.
No examples, executable documentation or new documentation infrastructure were
introduced. This is not a measured optimization.

### Exact lint and preservation results

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 514 | 510 | 509 |
| Approved documentation findings resolved | 62 | 62 | 62 |
| **Final full findings** | **452** | **448** | **447** |
| **Remaining flagged package/exported comments** | **0** | **0** | **0** |
| Other added/removed diagnostic identities | 0 / 0 | 0 / 0 | 0 / 0 |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Coordinate-normalized full-report comparison verifies exactly 62 removals on
each platform and no other diagnostic changes. The five remaining revive
findings concern three unused parameters, one builtin-name shadow and one
error-variable name, not missing comments under the selected policy. Zero
flagged comment findings do not certify every possible documentation surface.
All eight NilAway diagnostics and historical accepted limitations remain visible.

Validation:

- All **123 tracked Go files** pass comment-independent AST comparison against
  the committed baseline. Position normalization retains absent-versus-present
  token distinctions, including type-alias identity; it does not normalize
  expressions, declaration structure or literal values. Compiler/lint directives
  are compared separately and are identical.
- The checker passes **seven positive/negative controls**: added ordinary
  comments are accepted; changed alias identity, literal value, nil-versus-empty
  initialization, signature, lint directive and build constraint are rejected.
- Local `go doc -all` renders both the public and internal APIs successfully.
  Both configured formatters produce an empty diff across all 123 tracked Go
  files; `git diff --check` passes.
- All three uncapped full/gate analyses complete with the same **37 enabled
  linters**. Configuration, exclusions, native/test coverage, dependencies,
  build/lint entrypoints and baseline
  `10f974b02c984122789c558e1ee594b49d1297cd` remain unchanged.
- Hash checks restrict Go-source changes to the exact 16 approved files; all
  tests and unrelated user ignore/editor files are unchanged. Original/final
  source, the per-occurrence ledger, checker/controls, rendered documentation
  and complete analysis evidence are retained in the session.

The preceding assertion commit passed the actual `make test`, including its
full shuffled race suite and vet. Those application tests were not repeated
for this comments-only slice: AST/directive equivalence proves executable
source preservation, while the lint matrix still compiles its configured
platform/tag/test surfaces. There is no new runtime, coverage, benchmark,
fuzzing, live DNS/AD or native-platform certification claim.

**Re-evaluation:** all 62 approved documentation findings are resolved without
collateral diagnostic changes or suppressions. The user subsequently authorized
committing this slice. No push, tag or release.

**Next boundary:** continue Phase 11 through approved bounded inventories of
the **452/448/447 full-tree findings**, including error handling, shadowing,
complexity and visible nil-flow debt. The clean incremental gates do not
authorize baseline retirement, hidden debt or behavioral changes.

## Approved naming-only slice (2026-11-17)

**Baseline and authorization:** the user authorized committing the preceding
documentation slice; it is committed as `e968229`. After that checkpoint, the
user explicitly approved the **six-finding naming-only slice**, not a
full-backlog sweep or new lint exceptions. The user subsequently authorized
committing this completed slice. Phase 11 remains open.

### Inventory and preservation boundary

The inventory contains five revive findings and the overlapping staticcheck
error-name finding, identical across Linux/Windows/Darwin, in four existing
Go files. Classification: **S: identifier naming only; B: none; M: none**.

| Findings | Disposition | Preserved contract |
|---|---|---|
| Two unused fake Kerberos input parameters | Rename each unused `input` to `_` in [ad_test.go](../internal/mail/ad_test.go) | Method names, parameter types/order, interface satisfaction, delegated results and fixture state are unchanged. |
| One unused test parameter | Rename the unused `t` to `_` in [report_table_test.go](../internal/mail/report_table_test.go) | The Go test signature and all three empty-table rendering calls remain intact. |
| One builtin-name shadow | Rename the local `copy` to `certCopy` in [diagnostics.go](../internal/mail/diagnostics.go) | The snapshot still allocates an independent certificate-metadata copy; locking, rendering and ownership are unchanged. |
| One error-name warning from each of revive/staticcheck | Rename the sentinel to `errBenchmarkRelayFailure` in [ztmail_bench_test.go](../ztmail_bench_test.go) | Initialization, error text, early relay-stop behavior and `errors.Is` identity checks are unchanged. |

Semantic references identify exactly two occurrences of the certificate-copy
binding and four occurrences of the benchmark sentinel (its declaration and
three uses). The snapshot helper has three callers: terminal finalization,
testmail snapshot preparation and the ownership-isolation test. Their relevant
paths and the fake SDK delegation test were inspected before editing. A
Go-source search corroborates the sentinel/fake fixture references and finds no
string-dispatch or reflection dependency on the renamed identifiers.

No public API, executable statement structure, error text, assertion, fixture
content, dependency, compiler/lint directive, policy, exclusion or baseline was
changed. There are no new project files or suppressions.

### Exact lint and preservation results

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 452 | 448 | 447 |
| Approved naming findings resolved | 6 | 6 | 6 |
| **Final full findings** | **446** | **442** | **441** |
| **Remaining revive findings** | **0** | **0** | **0** |
| Remaining staticcheck findings | 13 | 13 | 13 |
| Other added/removed diagnostic identities | 0 / 0 | 0 / 0 | 0 / 0 |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Full-report comparison by analyzer, message, file and line verifies exactly
the six approved removals on each platform, with no other identity changes.
The same **37 analyzers** remain enabled, all eight known NilAway findings
remain visible, and the zero forcetypeassert/selected-comment counts hold.
The clean incremental gates do not mean the complete backlog is clean.

Validation:

- The same **seven focused test/subtest events** pass before and after the
  renames with race detection, a fixed shuffle seed and caching disabled.
  They cover fake SDK delegation, empty-table rendering, independent snapshot
  ownership, observer progress during both rendering paths and retained output
  failure during testmail rendering. No tests or assertions were added/removed.
- Both existing library-preparation benchmark families pass before and after
  with race detection and one iteration per case: **five offline cases**,
  including both four-call concurrent sizes. These runs exercise sentinel and
  result checks; they are correctness smoke, not performance measurements.
- `go build ./internal/mail .` and `go vet ./internal/mail .` pass. Editor
  diagnostics report no errors in the four changed files.
- Exact source comparison checks all **123 tracked Go files** against the
  archived baseline: 119 are byte-identical; the other four differ only by the
  explicitly approved identifier substitutions with checked occurrence counts.
  No comment/literal/statement/signature-type normalization hides other edits.
- All three configured full analyses and fixed-baseline gates pass. Both
  configured formatters have an empty diff across all tracked Go files, and
  `git diff --check` passes. The lint script is invoked through `bash`, matching
  its non-executable checkout mode; no permissions or entrypoints were changed.
- Hash checks preserve all other tracked files and the user's unrelated
  ignore/editor changes, apart from this review's intentional execution update.
  Original/final source, the per-occurrence ledger, focused test/benchmark logs,
  source proof and complete lint reports are retained in the session.

The full `make test` suite was not repeated for this bounded naming-only slice;
the last successful full run belongs to the assertion slice. Cross-platform
analysis compiles configured native-tag/test surfaces but does not execute
Windows/macOS tests or certify live DNS/AD, delivery or production behavior.

**Re-evaluation:** all six approved findings are resolved, with no collateral
diagnostic changes, policy changes or suppressions. The naming-only slice is
complete; the user subsequently authorized committing it. No push, tag or release.

**Next boundary:** continue Phase 11 through separately approved inventories
of the **446/442/441 full-tree findings**. Error/cleanup ownership, shadowing,
complexity, intentional partial-domain switches and visible nil-flow debt still
need per-occurrence reconciliation before retiring the fixed adoption baseline
`10f974b02c984122789c558e1ee594b49d1297cd`.

## Approved diagnostics-summary slice (2026-11-17)

**Baseline and authorization:** the user authorized committing the completed
naming slice, committed as `51fe354`, and explicitly approved summary-value
extraction plus green characterization tests. Classification:
**S: private helper extraction and characterization; B: none; M: none**.
The user subsequently authorized committing this completed slice.
Phase 11 remains open.

### Inventory and preservation boundary

The sole remaining finding in [diagnostics.go](../internal/mail/diagnostics.go)
was `summaryTable` cognitive complexity **17**, above the configured limit
**15**, on all three platforms. Semantic references identify its production
caller in report-table assembly and its direct execution-runtime test; the
downstream terminal/plain/HTML, JSON and snapshot tests were inspected.

The row-value statements move unchanged and in their original order into
one private `summaryValue` method. `summaryTable` retains row selection/order,
table configuration, one case-insensitive GSSAPI decision and one captured
snapshot-relative elapsed duration. The helper receives those captured values;
it does not re-read the clock or change locking.

Preserved rules include certificate-authentication applicability, credential
path suffixes only for cache/keytab sources, missing-value placeholders,
runtime overrides, prompt-dependent execution-row visibility and zero-clamped
prompt subtraction. Raw stored values are not rewritten. Public APIs, report
schema, output formats, error/cleanup ownership and delivery/retry semantics
are unchanged. There are no new project files, dependencies or suppressions.

### Characterization and exact results

Before changing production code, two tests were appended to the existing
[diagnostics tests](../internal/mail/diagnostics_test.go):

- **11 authentication/credential cases** assert every row's key, value and
  order, including mixed-case GSSAPI/cache/keytab values, absent paths, unrelated
  sources with paths, missing sources, stale Kerberos data under certificate
  authentication, empty/unknown raw method values and raw-map immutability.
- **Six runtime cases** assert execution-row visibility/order, snapshot-derived
  values overriding stored strings, normal prompt subtraction, equal/excessive
  prompt intervals, zero elapsed time and a snapshot preceding the start.

All **39 focused test/subtest events** passed with race detection before the
extraction, and `summaryTable` had **100% statement coverage**. The identical
39 events pass afterward with the same fixed shuffle seed and `count=1`;
both `summaryTable` and `summaryValue` now have **100% statement coverage**.
Existing selected tests also cover the three text render formats, JSON/plain
consistency, snapshot ownership, observer progress during both rendering paths
and retained rendering failures.

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 446 | 442 | 441 |
| Approved complexity findings resolved | 1 | 1 | 1 |
| **Final full findings** | **445** | **441** | **440** |
| Remaining gocognit findings | 39 | 39 | 39 |
| **Findings in diagnostics.go** | **0** | **0** | **0** |
| Other added/removed diagnostic identities | 0 / 0 | 0 / 0 | 0 / 0 |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Both resulting methods are within the unchanged cognitive-complexity limit.
Full-report comparison resolves exactly the approved finding per platform.
It normalizes the one-line shift caused by the new `maps` test import,
including same-file line references in pre-existing shadow messages; the
affected original test bodies are otherwise byte-identical.

Additional validation:

- `go build ./internal/mail` and `go vet ./internal/mail` pass; editor
  diagnostics report no errors in either changed Go file.
- Exact source reconstruction verifies that the helper contains the original
  value statements verbatim except for one indentation level and an explicit
  return, and the loop differs only by delegating that value computation.
  The remaining **121 tracked Go files** are byte-identical to the checkpoint.
- Existing test bodies are preserved byte-for-byte; their only import change
  is `maps`, used to verify raw-value immutability. Exactly the two approved
  characterization tests are appended.
- All three full analyses/gates use the same **37 analyzers**. Both configured
  formatters have an empty diff across tracked Go files; `git diff --check`
  passes. Policy, exclusions, dependencies, directives, entrypoints and baseline
  `10f974b02c984122789c558e1ee594b49d1297cd` remain unchanged.
- Hash checks preserve unrelated tracked/user files apart from this intentional
  review update. Source snapshots, per-occurrence dispositions, coverage,
  focused test logs, exact-extraction proof and complete lint reports are
  retained in the session.

The full `make test` suite was not repeated for this bounded extraction.
Statement coverage is not a claim of exhaustive branch coverage. No new
performance measurement, native-platform execution, live AD/DNS, delivery or
production-certification claim is made.

**Re-evaluation:** the approved complexity finding is resolved without
collateral diagnostic changes, policy changes or suppressions. The slice is
complete; the user subsequently authorized committing it. No push, tag or release.

**Next boundary:** reconcile the remaining **445/441/440 full-tree findings**
through separately approved inventories. Passing incremental gates and a
finding-free diagnostics source file do not authorize baseline retirement.

## Approved report-cell formatter slice (2026-11-17)

**Baseline and authorization:** the user authorized committing the completed
summary slice, committed as `23337cd`, and explicitly approved this
**four-finding formatter slice**. Classification:
**S: private helper extraction and ordered switches with green characterization;
B: none; M: none**. This slice is complete and remains uncommitted.
Phase 11 remains open.

### Inventory and preservation boundary

The approved cluster is confined to the cell formatter in
[report_table.go](../internal/mail/report_table.go):

| Findings | Disposition |
|---|---|
| One cognitive-complexity finding, `formatReportCell` **45** | Separate special-cell formatting, credential-path formatting and style selection into three private helpers. All affected functions satisfy the unchanged limit **15**. |
| Two if/else-chain findings | Convert the outer style selection and nested authentication selection into ordered, tagless switches with identical predicates and precedence. |
| One nesting finding, outer style selection **8** | Resolve through the same decomposition/switch rewrite, without raising the nesting threshold. |

Semantic references identify terminal and markup table rendering, the existing
wrapper and the domain-reuse tests as direct method callers. Relevant callers,
date/credential tests and the snapshot/JSON report paths were inspected.
No other table-rendering or TLS-strength work is included.

The main method retains its captured format/color values, initial domain and
technical-name rendering, early unstyled return and deferred HTML monospace
wrapping. Special cells retain date-before-credential-before-placeholder
precedence. Style selection retains authentication-before-generic-status
precedence and failure-before-warning-before-success behavior, including the
original case sensitivity and `OK` prefix semantics.

The two existing named-result warnings remain visible, including the method's
result updated by deferred wrapping. Numeric-column and calendar-key complexity
findings are outside this slice. No API, schema, escaping, output, caching,
ownership, locking, error or delivery/retry behavior is intentionally changed.
There are no new project files, dependencies or suppressions.

### Green characterization and exact results

Two tests were added to the existing
[report-table tests](../internal/mail/report_table_test.go) before changing
production code:

- **25 precedence cases across eight modes** assert complete styled/unstyled
  outputs: overlapping failure/warning/success evidence, authentication versus
  generic status prefixes, case sensitivity, password/age styles, HTML escaping,
  bold `OK` prefixes, deferred technical wrapping and unknown-format behavior.
- **12 special-cell cases across five modes** cover short/exact dates, escaped
  suffixes and paths, unterminated/empty cache paths, unrelated credential
  sources/keys, password-with-path distinctions, empty cells and placeholders.

Expected HTML escaping uses the standard library, imported as `htmlpkg` to
avoid shadowing pre-existing test locals named `html`. Existing test bodies
remain byte-identical; the characterization source hash is unchanged throughout
the production refactor.

The same **348 focused race-test/subtest events** pass before and after with
shuffle seed `21424` and `count=1`. Both original formatter entry points had
**100% statement coverage** before the change; both entry points and all three
new helpers have **100% statement coverage** afterward. Existing selected tests
also exercise domain-pattern reuse, validity-date dimming, credential styles,
JSON/plain consistency, snapshot ownership and observer progress.

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 445 | 441 | 440 |
| Approved formatter findings resolved | 4 | 4 | 4 |
| **Final full findings** | **441** | **437** | **436** |
| Remaining gocognit findings | 38 | 38 | 38 |
| Remaining gocritic findings | 3 | 3 | 3 |
| Remaining nestif findings | 26 | 26 | 26 |
| Other added/removed diagnostic identities | 0 / 0 | 0 / 0 | 0 / 0 |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Additional verification:

- Full-report comparison resolves exactly the four approved identities per
  platform. It maps unchanged original test lines across the import/test
  additions, including same-file shadow-reference coordinates, rather than
  treating moved pre-existing findings as fixes or regressions.
- Source checks confine production changes to the original formatter method
  body and three adjacent private helpers. Ordered style predicates compare
  identically before/after. All other production source in the file and the
  remaining **121 tracked Go files** are byte-identical to the checkpoint.
- `go build ./internal/mail`, `go vet ./internal/mail` and editor diagnostics
  pass. Both configured formatters have an empty tracked-source diff, and
  `git diff --check` passes.
- The same **37 analyzers**, thresholds, exclusions, opt-in struct enforcement,
  dependencies, directives, entrypoints and baseline
  `10f974b02c984122789c558e1ee594b49d1297cd` remain unchanged. All eight known
  NilAway findings remain visible; diagnostics.go stays finding-free.
- Hash checks preserve unrelated tracked/user files apart from this intentional
  review update. Source snapshots, per-occurrence dispositions, characterization
  hashes, coverage, focused logs and complete lint reports remain in the session.

The full `make test` suite was not repeated for this bounded formatter slice.
Statement coverage does not claim exhaustive branch coverage. No new performance
measurement, native-platform execution, live AD/DNS, delivery or production
certification is claimed.

**Re-evaluation:** all four approved findings are resolved without collateral
diagnostic changes, policy changes or suppressions. The slice is complete and
uncommitted. No push, tag or release.

**Next boundary:** reconcile the remaining **441/437/436 full-tree findings**
through separately approved inventories; do not retire or advance the fixed
adoption baseline merely because incremental gates pass.

## Approved table-classification slice (2026-11-17)

**Baseline and authorization:** the validated, **uncommitted formatter working
tree on `23337cd`** was archived before this slice. The user explicitly chose
**continue without commit** and approved the three-finding classification
inventory. Classification: **S: private helper extraction with green
characterization; B: none; M: none**. Both this slice and the preceding formatter
slice are complete and remain uncommitted. Phase 11 remains open.

### Inventory and preservation boundary

The approved findings are confined to
[report_table.go](../internal/mail/report_table.go):

| Findings | Disposition |
|---|---|
| One cognitive-complexity finding, `numericColumns` **21** | Extract numeric-value recognition into `numericReportValue`; retain width discovery, missing/neutral votes and strict-majority selection in the loop. |
| One cognitive-complexity finding, `cellKey` **20** | Extract guarded calendar-key selection into `validityCellKey`; retain property-label fallback and header/bounds handling in the caller. |
| One nesting finding, `cellKey` header branch **7** | Move the whole guarded validity block, including its fallback key, without eager row access. |

Semantic references identify numeric alignment, the terminal/markup renderers
and the existing numeric tests as callers. Calendar-formatting, snapshot and JSON
tests were inspected. Both original methods and both helpers now satisfy the
unchanged complexity/nesting thresholds.

Numeric classification preserves nonnil empty result slices, maximum header/row
width, missing cells as label votes, neutral trimmed empty/dash cells, and a
strict numeric majority. Relative-prefix/suffix normalization and finite-float,
Go-duration and human-duration recognition keep their original order. Tilde/bit
stripping remains restricted to float parsing; invalid and nonfinite numbers
do not become numeric values.

Key selection preserves nil-versus-empty headers and property-label precedence.
The helper retains the original Start/End and ten-character reference-date
guards before reading a row cell, then checks day, month and year prefixes in
that order. It does not introduce date parsing or new index validation.

No public API, report schema, style, escaping, output, cache, ownership, locking,
error or delivery/retry behavior is intentionally changed. The completed
formatter implementation is preserved byte-for-byte, and its two existing
named-result warnings remain visible. There are no new project files,
dependencies or suppressions.

### Green characterization and exact results

Two tests were added to the existing
[report-table tests](../internal/mail/report_table_test.go) before production
changes:

- **20 numeric-column cases** cover empty/result shapes, ragged widths, missing
  and neutral votes, strict majorities/ties, numeric syntax, strength strings,
  nonfinite/overflow values, durations, normalization order and malformed input.
- **24 cell-key cases** cover nil/empty headers, property-label precedence,
  non-string headers, header bounds, Start/End keys, day/month/year precedence,
  literal prefix matching, unavailable values and guarded nil-row access.

All previous test bodies and imports are byte-identical to the working-tree
baseline. The characterization source hash is unchanged during extraction.
The same **406 focused race-test/subtest events** pass before and after with
shuffle seed `21424` and `count=1`. Both original methods had **100% statement
coverage** before extraction; both methods and both new helpers have **100%
statement coverage** afterward. Selected regressions also exercise the preceding
formatter, alignment, calendar dimming, snapshot ownership/observer progress,
JSON output and diagnostic summaries.

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 441 | 437 | 436 |
| Approved classification findings resolved | 3 | 3 | 3 |
| **Final full findings** | **438** | **434** | **433** |
| Remaining gocognit findings | 36 | 36 | 36 |
| Remaining gocritic findings | 3 | 3 | 3 |
| Remaining nestif findings | 25 | 25 | 25 |
| Other added/removed diagnostic identities | 0 / 0 | 0 / 0 | 0 / 0 |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Additional verification:

- Full-report identity comparison resolves exactly the three approved findings
  per platform. Unchanged source-line mapping accounts for moved production/test
  diagnostics and same-file shadow-reference coordinates, not new exclusions.
  Analyzer inventories compare identically with the same **37 analyzers**.
- Mechanical source checks reproduce each extraction from the original guarded
  statements and parser order, and reverse only those extractions to recover
  the complete baseline production file. All other source in that file,
  including the formatter, and the other **121 tracked Go files** are
  byte-identical to the working-tree baseline.
- `go build ./internal/mail`, `go vet ./internal/mail`, editor diagnostics,
  the configured formatters' tracked-source diff and `git diff --check` pass.
- Thresholds, exclusions, opt-in struct enforcement, dependencies, directives,
  entrypoints and baseline `10f974b02c984122789c558e1ee594b49d1297cd` are unchanged.
  All eight known NilAway findings remain visible; revive and forcetypeassert
  remain at zero, and diagnostics.go stays finding-free.
- Hash checks preserve unrelated tracked/user files apart from this intentional
  review update. Source snapshots, characterization hashes, source-preservation
  proofs, coverage, focused logs and complete lint reports remain in the session.

The full `make test` suite was not repeated for this bounded slice. Statement
coverage does not claim exhaustive branch coverage. No new performance
measurement, native-platform execution, live AD/DNS, delivery or production
certification is claimed.

**Re-evaluation:** all three approved findings are resolved without collateral
diagnostic changes, policy changes or suppressions. Both approved working-tree
slices remain uncommitted, HEAD remains `23337cd`, and the index remains empty.
No push, tag or release.

**Next boundary:** reconcile the remaining **438/434/433 full-tree findings**
through separately approved inventories; no further slice is yet approved.
Do not retire or advance the fixed adoption baseline merely because incremental
gates pass.

## Approved JSON table-conversion slice (2026-11-17)

**Baseline and authorization:** the validated, **uncommitted formatter and
classification working tree on `23337cd`** was archived before this slice. The
user approved the one-finding JSON table-conversion inventory. Classification:
**S: private table-conversion helper plus characterization; B: none; M: none**.
The preceding instruction to continue without committing remains in effect;
all three completed working-tree slices remain uncommitted. Phase 11 remains
open.

### Inventory and preservation boundary

The sole finding in [report_json.go](../internal/mail/report_json.go),
`jsonSnapshotTables` cognitive complexity **19**, is resolved by extracting the
local closure's conversion statements into `jsonReportTableFrom`. The closure
still appends tables in the original order; both functions satisfy the unchanged
limit **15**.

Semantic references identify `jsonSnapshot`, MIME testmail generation, snapshot
reuse tests and the schema fuzz target as method callers. Those paths and the
typed JSON fixture consumer were inspected. No caller signature changes.

The helper retains the original allocations and `fmt.Sprint` calls verbatim,
apart from indentation. Nil headers still produce Key/Value columns, while
explicitly empty headers produce empty arrays. Empty outer/inner row slices
remain arrays rather than nulls; ragged rows retain their widths. Header cells
are stringified before row cells, each exactly once in the original order.

Snapshot metadata, authentication evidence, schema version **2**, table
selection/order, notes, indentation, escaping, final newline and wrapped encoding
errors remain unchanged. The earlier formatter/classification source is
preserved byte-for-byte. No API, schema, ownership, locking, delivery/retry or
error behavior is intentionally changed. There are no new project files,
dependencies or suppressions.

### Green characterization and exact results

Three tests were added to the existing
[JSON report tests](../internal/mail/report_json_test.go) before production
changes:

- **Ten table-conversion cases** cover nil/empty headers and rows, header-only
  tables, ragged widths, mixed header/cell types, Unicode and escaped text,
  invalid-UTF-8 normalization, indentation and the final newline.
- An observable `Stringer` fixture verifies exact header-first, row-major
  stringification order and invocation count.
- An out-of-range snapshot year exercises JSON encoding failure, asserting nil
  output, the report error context and the preserved `json.MarshalerError` cause.

Existing test bodies are byte-identical; only the required `errors` and existing
table-package imports were added. The characterization source hash is unchanged
during extraction.

The same **47 focused race-test/subtest events** pass before and after with
shuffle seed `21425` and `count=1`. This includes the existing schema fuzz
**seeds**, not a fuzz campaign. The original snapshot method had **100% statement
coverage** before extraction; both it and the new helper have **100% statement
coverage** afterward. Selected regressions also cover MIME snapshots in all
debug/verbose modes, DC-note selection, calendar precision, credential and
certificate evidence, source/snapshot independence, rendering reuse and output
failure propagation.

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 438 | 434 | 433 |
| Approved conversion findings resolved | 1 | 1 | 1 |
| **Final full findings** | **437** | **433** | **432** |
| Remaining gocognit findings | 35 | 35 | 35 |
| Other added/removed diagnostic identities | 0 / 0 | 0 / 0 | 0 / 0 |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Additional verification:

- Full-report identity comparison resolves exactly the approved finding per
  platform, mapping unchanged test/source lines and embedded shadow coordinates
  rather than treating shifted diagnostics as removals/additions. The same
  **37 analyzers** have identical inventories.
- A mechanical source proof reconstructs the complete resulting production file
  from exactly one closure-body substitution and the original conversion
  statements in the new helper. All other production source, original test
  bodies and the other **121 tracked Go files** match the working-tree baseline.
- `go build ./internal/mail`, `go vet ./internal/mail`, editor diagnostics,
  the configured formatters' tracked-source diff and `git diff --check` pass.
- Thresholds, exclusions, opt-in struct enforcement, dependencies, directives,
  entrypoints and baseline `10f974b02c984122789c558e1ee594b49d1297cd` are unchanged.
  Eight NilAway findings and the two report-formatter named-result warnings
  remain visible. Revive and forcetypeassert remain at zero; report_json.go and
  diagnostics.go are finding-free.
- Unrelated tracked/user hashes are preserved apart from this intentional review
  update. Source snapshots, characterization hashes, source-preservation proofs,
  coverage, focused logs and complete lint reports remain in the session.

The full `make test` suite was not repeated for this bounded slice. Statement
coverage does not claim exhaustive branch coverage. No new performance
measurement, native-platform execution, live AD/DNS, delivery or production
certification is claimed.

**Re-evaluation:** the approved finding is resolved without collateral
diagnostic changes, policy changes or suppressions. All three working-tree slices
remain uncommitted, HEAD remains `23337cd`, and the index remains empty. No push,
tag or release.

**Next boundary:** reconcile the remaining **437/433/432 full-tree findings**
through separately approved inventories; no further slice is yet approved.
Do not retire or advance the fixed adoption baseline merely because incremental
gates pass.

## Approved security-report construction slice (2026-11-17)

**Baseline and authorization:** the validated, **uncommitted formatter,
classification and JSON working tree on `23337cd`** was archived before this
slice. The user approved the two-finding security-report construction inventory.
Classification: **S: two private helper extractions plus characterization;
B: none; M: none**. The instruction to continue without committing remains in
effect; all four completed working-tree slices remain uncommitted. Phase 11
remains open.

### Inventory and preservation boundary

The two findings in [security_report.go](../internal/mail/security_report.go)
are resolved without changing strength, trust or validity policy:

| Findings | Disposition |
|---|---|
| `cryptoTable` cognitive complexity **20** | Move the complete certificate-authentication branch to `certificateCryptoTable`, retaining the TLS-row clone/fallback and method guard in the caller. |
| `validityTable` cognitive complexity **21** | Move the local closure's row-construction statements to `validityReportRow`, passing the original once-captured snapshot time. |

Both original methods and both helpers satisfy the unchanged limit **15**.
Semantic references identify debug-table generation, TLS rendering, JSON/MIME
snapshots and existing security/calendar tests as callers. These paths and the
certificate-evidence tests were inspected; no caller signatures change.

Certificate crypto rows retain local-key provenance, the presentation and
positive-strength requirements, weakest-component estimates, limitation text,
table configuration and existing TLS-row order. Certificate mode still excludes
Kerberos ratings rather than substituting unrelated ticket/context evidence.
Kerberos strength, SSPI separation and limitation precedence are untouched.

Validity rows retain UTC precision, exact five-second and 48-hour boundaries,
future starts, exact/past expiries, unavailable/zero timestamps and start
provenance. TLS, local-client, ticket and SSPI rows keep their original order and
labels. The helper uses the original captured time; it does not read the clock
again. Table headers, alignment and the captured UTC date are unchanged.

There are no intentional public API, schema, output, ownership, locking, error,
authentication, trust or delivery/retry changes. All earlier working-tree slices
are preserved byte-for-byte. There are no new project files, dependencies or
suppressions.

### Green characterization and exact results

Three tests were added to the existing
[security-report tests](../internal/mail/security_report_test.go):

- **Nine certificate-crypto cases across both mTLS modes** assert complete
  tables, including headers/configuration, absent versus merely configured or
  presented keys, unavailable strengths, each weakest-component case, limitation
  rows and preserved TLS rows.
- **Three Kerberos limitation cases** assert TLS-reason precedence and the
  unavailable-ticket estimate without changing the existing Kerberos branch.
- **Twelve validity cases** assert complete tables for fallback/local/ordered TLS
  rows, unavailable/invalid fields, future/fresh/exact-five-second starts,
  nanosecond expiry boundaries, 48-hour precision, provenance and separate SSPI
  lifetimes, using a fixed non-UTC snapshot representation.

The initial new TLS fallback expectation used `not_established`; characterization
against the untouched implementation established the existing SDK reason
`context_not_established`. Only the new expectation was corrected before
production changes; the initial failure log is retained with the evidence.
All previous test bodies are byte-identical apart from the required `reflect`
import. The green characterization source hash is unchanged during extraction.

The same **97 focused race-test/subtest events** pass before and after with
shuffle seed `21426` and `count=1`, including existing schema fuzz **seeds**, not
a fuzz campaign. Both original builders had **100% statement coverage** before
extraction; both builders and both new helpers have **100% statement coverage**
afterward. Selected regressions also cover styled/plain/JSON consistency,
certificate evidence and trust-exception wording, calendar boundaries,
alignment, snapshot independence/reuse, observer progress and output failure
propagation.

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 437 | 433 | 432 |
| Approved construction findings resolved | 2 | 2 | 2 |
| **Final full findings** | **435** | **431** | **430** |
| Remaining gocognit findings | 33 | 33 | 33 |
| Other added/removed diagnostic identities | 0 / 0 | 0 / 0 | 0 / 0 |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Additional verification:

- Full-report identity comparison resolves exactly the two approved findings per
  platform, mapping unchanged source/test lines and embedded shadow coordinates.
  Analyzer inventories are identical with the same **37 analyzers**.
- Mechanical source checks reproduce both helpers from the original statements
  with one indentation level removed; the validity-row append becomes a return
  of the identical row literal. Reversing only those extractions recovers the
  complete baseline production file. The other **121 tracked Go files**,
  including all three preceding slices, remain byte-identical.
- `go build ./internal/mail`, `go vet ./internal/mail`, editor diagnostics,
  the configured formatters' tracked-source diff and `git diff --check` pass.
- Thresholds, exclusions, opt-in struct enforcement, dependencies, directives,
  entrypoints and baseline `10f974b02c984122789c558e1ee594b49d1297cd` are unchanged.
  Eight NilAway findings and two formatter named-result warnings remain visible;
  revive and forcetypeassert remain at zero. The security-report, JSON-report
  and diagnostics source files are finding-free.
- Unrelated tracked/user hashes are preserved apart from this intentional review
  update. Source snapshots, characterization hashes, source-preservation proofs,
  coverage, focused logs and complete lint reports remain in the session.

The full `make test` suite was not repeated for this bounded slice. Statement
coverage does not claim exhaustive branch coverage. No new performance
measurement, native-platform execution, live AD/DNS, delivery or production
certification is claimed.

**Re-evaluation:** both approved findings are resolved without collateral
diagnostic changes, policy changes or suppressions. All four working-tree slices
remain uncommitted, HEAD remains `23337cd`, and the index remains empty. No push,
tag or release.

**Next boundary:** reconcile the remaining **435/431/430 full-tree findings**
through separately approved inventories; no further slice is yet approved.
Do not retire or advance the fixed adoption baseline merely because incremental
gates pass.

## Approved authentication trust-wording slice (2026-11-17)

**Baseline and authorization:** the validated, **uncommitted formatter,
classification, JSON and security-construction working tree on `23337cd`** was
archived before this slice. The user approved the one-finding authentication
trust-wording inventory. Classification: **S: inline control-flow simplification
plus characterization; B: none; M: none**. The instruction to continue without
committing remains in effect; all five completed working-tree slices remain
uncommitted. Phase 11 remains open.

### Inventory and preservation boundary

The sole finding in [auth_report.go](../internal/mail/auth_report.go), nesting
complexity **4** in the `PolicyPassed` block, is resolved by selecting the
ordinary/exception issuer wording before appending the expiry suffix once.
The branch remains inline; no helper or abstraction is added.

Semantic references identify debug-table generation, TLS rendering, existing
authentication tests and the authentication-table benchmark as callers. These
paths and certificate/JSON evidence tests were inspected.

The original block could append the expiry suffix, replace that string with the
issuer-exception wording, then append the suffix again. The simplified block
selects the same final base string first and applies the same suffix once.
Only pure fields from the existing copied policy value are read; the complete
set of wording inputs remains `PolicyPassed`, `IssuerExceptionUsed` and
`ExpiryExceptionUsed`.

All trust text, row order, headers, alignment, authentication observations and
rendered evidence are preserved. Other observation/configuration flags retain
their original independence from this wording, including inconsistent input
combinations; this slice does not reinterpret or validate trust observations.
No actual trust, authentication, ownership, schema, error or delivery/retry
behavior changes. All four preceding working-tree slices are byte-identical.
There are no new project files, helpers, dependencies or suppressions.

### Green characterization and exact results

One matrix test was added to the existing
[authentication-report tests](../internal/mail/auth_report_test.go):

- All **eight** policy-passed/issuer-exception/expiry-exception combinations have
  literal expected wording.
- Each runs across all **16 independent combinations** of `Trusted`,
  allow-configured, deny-configured and issuer-exception-configured flags.
- All cases run for **GSSAPI, mTLS and mTLS EXTERNAL**, totaling **384 concrete
  matrix cases**.
- Every case asserts the complete raw table/configuration, raw JSON trust row,
  captured JSON authentication observations and input immutability.
- SHA-256 fingerprints capture the complete plain, HTML, colored-terminal and
  JSON outputs: all **1,536 fingerprints** match the original baseline.

All prior test bodies remain byte-identical apart from four required imports.
The green characterization source hash is unchanged during simplification.

The same **448 focused race-test/subtest events** pass before and after with
shuffle seed `21427` and `count=1`. This includes the existing schema fuzz
**seeds**, not a fuzz campaign. The authentication-table builder has **100%
statement coverage** before and after. Selected regressions also cover boolean
evidence, real loopback certificate testmail snapshots, trust-exception wording
and escaping, summary authentication fields, snapshot independence/reuse,
observer progress and output failure propagation.

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 435 | 431 | 430 |
| Approved wording findings resolved | 1 | 1 | 1 |
| **Final full findings** | **434** | **430** | **429** |
| Remaining nestif findings | 24 | 24 | 24 |
| Other added/removed diagnostic identities | 0 / 0 | 0 / 0 | 0 / 0 |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Additional verification:

- Full-report identity comparison resolves exactly the approved finding per
  platform, mapping unchanged source/test lines and embedded shadow coordinates.
  Analyzer inventories are identical with the same **37 analyzers**.
- A mechanical source proof reconstructs the complete resulting production file
  by removing the two original expiry blocks and reinserting the identical
  non-nested block after issuer selection. It verifies the same three wording
  inputs, whose entire boolean domain is covered by the matrix. All remaining
  source and the other **121 tracked Go files** match the working-tree baseline.
- `go build ./internal/mail`, `go vet ./internal/mail`, editor diagnostics,
  the configured formatters' tracked-source diff and `git diff --check` pass.
- Thresholds, exclusions, opt-in struct enforcement, dependencies, directives,
  entrypoints and baseline `10f974b02c984122789c558e1ee594b49d1297cd` are unchanged.
  Eight NilAway findings and two formatter named-result warnings remain visible;
  revive and forcetypeassert remain at zero. Authentication-report,
  security-report, JSON-report and diagnostics source are finding-free.
- Unrelated tracked/user hashes are preserved apart from this intentional review
  update. Source snapshots, characterization hashes, source-preservation proofs,
  renderer fingerprints, coverage, focused logs and complete lint reports remain
  in the session.

The full `make test` suite was not repeated for this bounded slice. Statement
coverage does not claim exhaustive branch coverage elsewhere. No new performance
measurement, native-platform execution, live AD/DNS, delivery or production
certification is claimed.

**Re-evaluation:** the approved finding is resolved without collateral diagnostic
changes, policy changes or suppressions. All five working-tree slices remain
uncommitted, HEAD remains `23337cd`, and the index remains empty. No push, tag or
release.

**Next boundary:** reconcile the remaining **434/430/429 full-tree findings**
through separately approved inventories; no further slice is yet approved.
Do not retire or advance the fixed adoption baseline merely because incremental
gates pass.

## Approved formatter result-name disposition slice (2026-11-17)

**Baseline and authorization:** the validated, **uncommitted five-slice working
tree on `23337cd`** was archived before this slice. The user explicitly approved
the wrapper correction **and** the documented method exception, rather than
leaving the method warning visible. Classification: **S: remove an unused result
name and explain one intentional named-result exception; B: none; M: none**.
All six completed working-tree slices remain uncommitted. Phase 11 remains open.

### Inventory and preservation boundary

The two remaining configured-linter findings in
[report_table.go](../internal/mail/report_table.go) have distinct dispositions:

| Finding | Disposition |
|---|---|
| Standalone `formatReportCell` wrapper: unused named string result | **Correction:** remove the result name, retaining the explicit returned expression and byte-identical body. |
| `(*reportFormatter).formatReportCell`: named string result updated by deferred HTML wrapping | **Approved exception:** retain the named result, method body and defer; add one explained, method-scoped `nonamedreturns` annotation. |

This is **one correction plus one exception, not two code fixes**. The exception
follows existing deferred-result precedents in
[ad.go](../internal/mail/ad.go) and [host_unix.go](../cmd/ztmail/host_unix.go).
It avoids restructuring working formatter control flow merely to satisfy a
generic style rule.

Semantic references distinguish the standalone wrapper's fixture/test callers
from the method's terminal/markup renderers and domain-reuse callers. No call
sites or callable result types change. All formatting statements, HTML wrapping,
escaping, style precedence, domain caching, table classification and ownership
remain unchanged. There are no new project files, helpers, dependencies or tests.

### Green characterization and exact results

Existing formatter characterization already covers overlapping style precedence,
special cells, technical HTML wrapping, credential paths, domain reuse and
unknown-format behavior. It was rerun on the untouched baseline before the
signature/comment-only edit; no additional test was needed.

The same **348 focused race-test/subtest events** pass before and after with
shuffle seed `21428` and `count=1`. Both formatter entry points retain **100%
statement coverage**. Existing selected regressions also exercise calendar
dimming, summary values, JSON/plain consistency, snapshot independence/reuse and
observer progress. Every tracked test file is byte-identical to the baseline.

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 434 | 430 | 429 |
| Corrected wrapper finding | 1 | 1 | 1 |
| Approved method exception | 1 | 1 | 1 |
| **Final full findings** | **432** | **428** | **427** |
| Remaining nonamedreturns findings | 14 | 14 | 14 |
| Other added/removed diagnostic identities | 0 / 0 | 0 / 0 | 0 / 0 |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Additional verification:

- Full-report identity comparison accounts for exactly the two approved
  dispositions per platform, separately recording correction versus exception.
  Analyzer inventories are identical with the same **37 analyzers**.
- An exact source proof reproduces the resulting file from only the standalone
  signature replacement and insertion of the approved explained annotation. The
  wrapper name was unused; every function body and the other **122 tracked Go
  files**, including all tests, remain byte-identical. Exactly one new suppression
  directive exists; all prior directives are unchanged.
- `go build ./internal/mail`, `go vet ./internal/mail`, the configured formatters'
  tracked-source diff and `git diff --check` pass.
- The editor reports **four separate optimization diagnostics** for string
  concatenation in `WriteString` calls. All four locations map to byte-identical
  baseline statements, outside this signature/comment-only scope. They are
  recorded and left unchanged; this slice does **not** claim a clean editor.
  The configured full linter reports have no remaining findings in
  [report_table.go](../internal/mail/report_table.go).
- Linter selection/configuration, thresholds, exclusions, opt-in struct
  enforcement, dependencies, entrypoints and baseline
  `10f974b02c984122789c558e1ee594b49d1297cd` are unchanged. The only new per-occurrence
  exception is the explicitly approved annotation above. Eight NilAway findings
  remain visible; revive and forcetypeassert remain at zero.
- Unrelated tracked/user hashes are preserved apart from this intentional review
  update. Source snapshots, per-occurrence dispositions, coverage, focused logs,
  editor-advisory coordinates and complete lint reports remain in the session.

The full `make test` suite was not repeated for this bounded slice. Statement
coverage does not claim exhaustive branch coverage. No new performance
measurement, optimization, native-platform execution, live AD/DNS, delivery or
production certification is claimed.

**Re-evaluation:** both approved occurrences are accounted for without collateral
diagnostic changes or global policy changes. The intentionally retained named
result is documented as an exception, not presented as a defect corrected in
code. All six working-tree slices remain uncommitted, HEAD remains `23337cd`, and
the index remains empty. No push, tag or release.

**Next boundary:** reconcile the remaining **432/428/427 full-tree findings**
through separately approved inventories. The four editor-only optimization
advisories are also outside this completed slice; no further target is approved.
Do not retire or advance the fixed adoption baseline merely because incremental
gates pass.

## Approved TLS certificate-chain slice (2026-11-17)

**Baseline and authorization:** the committed six-slice checkpoint
`ffc2e877ff162fa63bce859b634fcdd1fcdd62ef` was hash-verified before planning.
The tagged [auth_report.go](../internal/mail/auth_report.go) has no remaining
configured-linter findings; it was not changed. The user explicitly approved the
adjacent, single-finding certificate-chain slice, without committing or pushing.
Classification: **S: extract one private traversal helper; B: none; M: none**.
Phase 11 remains open.

### Inventory and preservation boundary

The sole approved occurrence was `verifiedCertificateStrength` cognitive
complexity **18**, above the configured limit of 15, in
[tls_report.go](../internal/mail/tls_report.go). Its only production callers
remain `overallTLSStrength` and `(*TestReport).TLS`; their bodies are unchanged.

`verifiedChainStrength` receives the current minimum and the next verified chain.
Its empty-chain guard and certificate loop are the original statements, dedented
once. The enclosing function retains peer/chain availability checks, leaf-key
validation, chain order, the accumulator and first-failure propagation.
Both functions now pass the configured complexity threshold.

Preserved contracts include:

- Every verified chain contributes to the minimum; a later stronger chain cannot
  replace an earlier weaker result, and a later failure invalidates the estimate.
- Each certificate key is required. Non-anchor signatures contribute their
  strength; the final trust anchor's self-signature is not inspected.
- Missing-chain, leaf-key, chain-key and chain-signature reasons retain exact
  wording and first-failure precedence. Existing input handling is unchanged.
- Public-key evaluation order and repeated observations are unchanged: no
  deduplication, speculative evaluation, trust-policy change or new fallback.
- TLS/report recording, authentication, certificate verification, delivery,
  ownership, schema and public APIs are unchanged.

The separate `(*TestReport).TLS` complexity-20 occurrence and embedded-`Curve`
selector warning remain visible and outside scope. No new suppression,
dependency, project file or public symbol was introduced.

### Green characterization and measured result

Before changing production,
[tls_report_test.go](../internal/mail/tls_report_test.go) gained **33 exact
boundary cases** and **two observable evaluation-order cases**. They characterize
nil/empty chain collections, unsupported and typed-nil keys, non-anchor
signatures, disjoint recorded/verified leaves, intermediate/anchor minima,
multiple-chain accumulation, error precedence and ignored anchor signatures.
An instrumented curve records the same repeated key evaluations and stops at
the first failure.

The same **132 focused race-test/subtest events** pass before and after with
shuffle seed `21429` and `count=1`. They also cover existing TLS rendering,
weakest-component estimates, certificate validity, security tables, JSON schema
seeds and snapshot reuse/ownership/progress regressions.
`verifiedCertificateStrength` has **100% statement coverage** before and after;
the extracted helper also has **100% statement coverage**.

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 432 | 428 | 427 |
| Corrected complexity finding | 1 | 1 | 1 |
| **Final full findings** | **431** | **427** | **426** |
| Remaining gocognit findings | 32 | 32 | 32 |
| Other added/removed diagnostic identities | 0 / 0 | 0 / 0 | 0 / 0 |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Full-report comparisons map unchanged moved lines to baseline coordinates and
account for exactly the approved removal, not merely a net total change.
Analyzer inventories are unchanged, with the same **37 analyzers**. The fixed adoption baseline
`10f974b02c984122789c558e1ee594b49d1297cd`, policy, thresholds, exclusions and
opt-in struct enforcement are unchanged. Eight NilAway findings remain visible;
revive and forcetypeassert remain at zero.

`go build ./internal/mail`, `go vet ./internal/mail`, the configured formatters'
tracked-source diff and `git diff --check` pass. The editor reports no diagnostics
in the two changed Go files; this is not a full-workspace clean-editor claim.
Exact source reconstruction proves the traversal move, preservation of every
original test body, unchanged frozen characterization after extraction and
unchanged directives. The other **121 tracked Go files** and unrelated user
hashes are preserved. Source snapshots, complete lint inventories/reports,
test/coverage logs and source-preservation evidence remain in the session.

The full `make test` suite was not repeated for this bounded slice. Statement
coverage does not prove exhaustive branch coverage; JSON schema seeds are not a
fuzz campaign. No performance measurement, optimization, native-platform
execution, live AD/DNS, mail delivery or production certification is claimed.

**Re-evaluation:** the one approved finding is corrected without collateral
diagnostic or behavior changes. This slice remains uncommitted on `ffc2e87`,
with an empty index; unrelated `.gitignore` and `.vscode` changes remain intact.
No commit, push, tag or release.

**Next boundary:** reconcile the remaining **431/427/426 full-tree findings**
through separately approved inventories; neither remaining TLS occurrence is
approved by this completed slice. Do not advance the fixed adoption baseline
merely because incremental gates pass.

## Approved TLS-recording slice (2026-11-17)

**Baseline and authorization:** the validated, **uncommitted TLS certificate-chain
slice on `ffc2e87`** was hash-verified and archived before this slice. The user
explicitly approved continuing without committing. Classification: **S: extract
one private certificate collection/validity helper; B: none; M: none**.
Both TLS slices remain uncommitted. Phase 11 remains open.

### Inventory and preservation boundary

The sole approved occurrence was `(*TestReport).TLS` cognitive complexity **20**,
above the configured limit of 15, in [tls_report.go](../internal/mail/tls_report.go).
The public method and its SMTP caller keep their existing signatures and calls.

`tlsCertificateValidity` contains the original collection closure, peer/chain
loops, label construction and validity assignments **byte-for-byte**. The only
additions are the private signature, returned slice and one call where the
original block ran. Both functions now pass the configured complexity threshold.

Preserved contracts include:

- Process all peers before verified chains, retaining first-observed order and
  contiguous one-based labels. Repeated pointers are removed; distinct pointers
  are removed by DER equality only when the incoming certificate has nonempty
  DER. Distinct empty-DER certificates remain distinct.
- The first occurrence supplies the common name and validity metadata.
  Common names are not trimmed; absent names omit the suffix. Start/end values
  retain their precision and location, including zero timestamps.
- Validity observations are still collected when strength estimation is
  unavailable. Empty input produces a nonnil empty slice.
- Recording owns copied label/time values. Subsequent observations replace
  rather than append prior metadata; an empty observation clears prior TLS data.
- The nil-receiver guard, clock capture, strength calculations and exact
  lock/store/unlock sequence remain unchanged. Collection still occurs before
  taking the report mutex.
- No change to TLS verification, authentication, report output/schema,
  delivery/no-replay semantics, input handling, dependencies or policy.

The prior strength-entry/helper implementations remain byte-identical.
The embedded-`Curve` selector warning remains visible and outside scope.
No new directive or suppression was introduced.

### Green characterization and measured result

Before changing production,
[tls_report_test.go](../internal/mail/tls_report_test.go) gained **17 collection
boundary cases**, one metadata-ownership/state-replacement test and one
nil-receiver test. Fixtures cover pointer/DER duplicates, independent empty-DER
objects, first-occurrence metadata, peer/chain ordering, names, exact timestamps,
unrated keys, IPv4/IPv6 subject alternative names and empty observations.

The first Linux lint gate caught an unused parameter in the newly added
nil-receiver test. Only that parameter was renamed from `t` to `_`; no suppression
or production change was needed. The corrected frozen tests were then replayed
against the archived pre-extraction production file through a Go overlay and
against the extracted implementation. Initial failure and replay evidence are
retained, rather than treating the first lint attempt as a pass.

The same **152 focused race-test/subtest events** pass before and after with
shuffle seed `21430` and `count=1`. They include the preceding chain
characterization, TLS rendering and weakest-component checks, security/validity
tables, JSON schema seeds and snapshot reuse/ownership/progress regressions.
`TLS` has **100% statement coverage** before and after; the extracted helper also
has **100% statement coverage**.

The replay's baseline coverage is rendered against the archived original source,
not the current file: a profile copy remaps only that source filename, preserving
every counter and coordinate. This corrects the coverage tool's independent
on-disk source lookup; the raw profile and initial rendering are retained.

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 431 | 427 | 426 |
| Corrected complexity finding | 1 | 1 | 1 |
| **Final full findings** | **430** | **426** | **425** |
| Remaining gocognit findings | 31 | 31 | 31 |
| Other added/removed diagnostic identities | 0 / 0 | 0 / 0 | 0 / 0 |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Full-report comparisons normalize unchanged moved source coordinates and account
for exactly the approved removal, not merely a net count. All three analyzer
inventories retain the same **37 analyzers**. The fixed adoption baseline
`10f974b02c984122789c558e1ee594b49d1297cd`, policy, thresholds, exclusions and
opt-in struct enforcement are unchanged. Eight NilAway findings remain visible;
revive and forcetypeassert remain at zero.

`go build ./internal/mail`, `go vet ./internal/mail`, the configured formatters'
tracked-source diff and `git diff --check` pass. The editor reports no diagnostics
in the two changed Go files; no full-workspace clean-editor claim is made.
Exact source reconstruction proves the block move and preserves every original
test body, the corrected final characterization and the other **121 tracked Go
files**. Protected/user hashes and existing directives are unchanged. Complete
source snapshots, original-production overlay, initial/final lint reports,
test/coverage logs and source-preservation proofs remain in the session.

The full `make test` suite was not repeated for this bounded slice. Statement
coverage does not prove exhaustive branch coverage; JSON schema seeds are not a
fuzz campaign. No performance measurement, optimization, native-platform
execution, live AD/DNS, delivery or production certification is claimed.

**Re-evaluation:** the one approved finding is corrected without collateral
diagnostic or behavior changes. Both TLS slices remain uncommitted on `ffc2e87`,
with an empty index; unrelated `.gitignore` and `.vscode` changes remain intact.
No commit, push, tag or release.

**Next boundary:** reconcile the remaining **430/426/425 full-tree findings**
through separately approved inventories. The selector warning is the only
remaining configured-linter finding in the tagged file and is not approved by
this completed slice. Do not advance the fixed adoption baseline merely because
incremental gates pass.

## Approved promoted curve-selector slice (2026-11-17)

**Baseline and authorization:** the validated, **uncommitted TLS certificate-chain
and TLS-recording slices on `ffc2e87`** were hash-verified and archived first.
The user explicitly approved continuing without committing.
Classification: **S: simplify one embedded-field selector; B: none; M: none**.
All three TLS slices remain uncommitted. Phase 11 remains open.

The sole approved occurrence was staticcheck **QF1008** in
[tls_report.go](../internal/mail/tls_report.go): replace `key.Curve.Params()` with
the equivalent promoted-method call `key.Params()`. The ECDSA nil-key/nil-curve
guards, embedded-interface dispatch, observation count, strength mapping and
formatted results are unchanged. No helper, API, dependency, directive or
suppression was added. Every other production byte, including both prior TLS
extractions and their clock/lock boundaries, is unchanged.

### Green characterization and measured result

Before editing the selector,
[tls_report_test.go](../internal/mail/tls_report_test.go) gained two named ECDSA
guard cases: a typed-nil key and a missing curve. Both assert the exact unavailable
label and zero strength. These cover the previously unexecuted return statement,
raising `publicKeyStrength` statement coverage from **94.1% to 100% before the
production edit**. Existing curve-strength cases and instrumented `Params`
evaluation-order tests exercise the call itself.

The same **155 focused race-test/subtest events** pass before and after with
shuffle seed `21431` and `count=1`. `publicKeyStrength` retains **100% statement
coverage** after the edit. Baseline coverage was rendered against the untouched
source before the edit, not reconstructed against changed source.
Selected regressions retain the preceding TLS-chain/recording boundaries,
strength estimates, rendering, security/validity tables, JSON schema seeds and
snapshot reuse/ownership/progress behavior. Original tests are unchanged, and
the additive characterization is byte-identical across the production edit.

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 430 | 426 | 425 |
| Corrected QF1008 finding | 1 | 1 | 1 |
| **Final full findings** | **429** | **425** | **424** |
| Remaining staticcheck findings | 12 | 12 | 12 |
| Other added/removed diagnostic identities | 0 / 0 | 0 / 0 | 0 / 0 |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Full-report identity counters prove exactly the approved removal, not merely a
net count. The tagged production file has **zero configured-linter findings**
on all three platforms; the full-tree backlog is not clean. Analyzer inventories
retain the same **37 analyzers**, with no changes to thresholds, exclusions,
opt-in struct enforcement or fixed adoption baseline
`10f974b02c984122789c558e1ee594b49d1297cd`. Eight NilAway findings remain visible;
revive and forcetypeassert remain at zero.

`go build ./internal/mail`, `go vet ./internal/mail`, the configured formatters'
tracked-source diff and `git diff --check` pass. The editor reports no diagnostics
in the two changed Go files; no full-workspace clean-editor claim is made.
Exact source reconstruction limits the production change to the single selector
replacement and preserves every original test body, both prior slices, the other
**121 tracked Go files**, existing directives and protected/user hashes. Source
snapshots, complete reports/inventories, test/coverage logs and proofs remain in
the session.

The full `make test` suite was not repeated for this bounded slice. Statement
coverage is not exhaustive branch coverage; JSON schema seeds are not a fuzz
campaign. No performance measurement, optimization, native-platform execution,
live AD/DNS, delivery or production certification is claimed.

**Re-evaluation:** all approved findings in the tagged file are accounted for,
without collateral diagnostic changes or policy relaxation. All three TLS slices
remain uncommitted on `ffc2e87`, with an empty index; unrelated `.gitignore` and
`.vscode` changes remain intact. No commit, push, tag or release.

**Next boundary:** reconcile the remaining **429/425/424 full-tree findings**
through separately approved inventories. Do not invent further changes in this
finding-free file or advance the fixed adoption baseline because incremental
gates pass.

## Approved fifty-finding test-shadow slice (2026-11-17)

**Baseline and authorization:** the validated, **uncommitted three TLS slices
on `ffc2e87`**, source/protected hashes and complete three-platform reports were
archived first. In response to "continue till 50 findings closed", the user
explicitly approved **50 additional distinct common test-only shadow findings
across 21 files, without committing**. These are source occurrences counted
once, not 150 platform copies or previously completed fixes.
Classification: **S: local-variable naming only; B: none; M: none**.
The batch stops at the approved 50. Phase 11 remains open.

### Approved inventory and mechanical changes

The batch renames **47 shadowed `err` locals**, plus `a`, `contentType` and
`params`, to scope-specific names such as `acceptErr`, `completionErr`,
`partErr`, `offerAuth`, `partContentType` and `partParams`. Declaration and
reference edits are resolved by Go type-object identity, not text matching.
There are **162 identifier-token edits** in the following complete file groups:

| Test file | Corrected shadow findings |
|---|---:|
| [message_validation_test.go](../cmd/ztmail/message_validation_test.go) | 1 |
| [ad_test.go](../internal/mail/ad_test.go) | 1 |
| [auth_report_test.go](../internal/mail/auth_report_test.go) | 1 |
| [diagnostics_test.go](../internal/mail/diagnostics_test.go) | 3 |
| [ldap_race_test.go](../internal/mail/ldap_race_test.go) | 2 |
| [smtp_cancellation_test.go](../internal/mail/smtp_cancellation_test.go) | 5 |
| [smtp_diagnostics_test.go](../internal/mail/smtp_diagnostics_test.go) | 3 |
| [smtp_dial_test.go](../internal/mail/smtp_dial_test.go) | 1 |
| [smtp_mtls_lifecycle_test.go](../internal/mail/smtp_mtls_lifecycle_test.go) | 3 |
| [smtp_mtls_test.go](../internal/mail/smtp_mtls_test.go) | 3 |
| [smtp_output_certificate_outcome_test.go](../internal/mail/smtp_output_certificate_outcome_test.go) | 1 |
| [smtp_output_outcome_test.go](../internal/mail/smtp_output_outcome_test.go) | 3 |
| [smtp_output_test.go](../internal/mail/smtp_output_test.go) | 3 |
| [smtp_output_tls_test.go](../internal/mail/smtp_output_tls_test.go) | 1 |
| [smtp_test.go](../internal/mail/smtp_test.go) | 3 |
| [testmail_test.go](../internal/mail/testmail_test.go) | 5 |
| [tls_exception_transport_test.go](../internal/mail/tls_exception_transport_test.go) | 1 |
| [tls_policy_regression_test.go](../internal/mail/tls_policy_regression_test.go) | 2 |
| [tls_policy_test.go](../internal/mail/tls_policy_test.go) | 2 |
| [mtls_test.go](../mtls_test.go) | 5 |
| [ztmail_test.go](../ztmail_test.go) | 1 |
| **Total** | **50** |

No production code, test assertions, fixture values, error strings, comments,
directives, package/API names, dependencies, suppressions or policy settings
change. Benchmark and other unapproved shadow findings remain visible.

### Green baseline and semantic/source preservation

The full configured `make test TEST_SHUFFLE=21432` passed **before any rename**.
A session-local, standard-library-only Go rewrite tool then loaded compiler
exports and type-checked the three affected complete test-package variants with
the configured `native_smoke` tag. Read-only preflight resolved all 50 exact
file/offset/line/column/name declarations and their references, rejected
conflicting names, and type-checked the in-memory rewritten source before any
repository write.

The tool compares all **16,697 non-nil declaration/use binding entries** in the
selected files before/after, normalizing only approved names and their shifted
byte offsets. Definition and use roles are checked separately, including
embedded-field identifiers that legitimately serve both roles. Thus the
multipart loop's reused error assignments, nested authentication variables and
goroutine/channel errors retain their original bindings.

After application, reversing exactly the 162 recorded identifier edits
reconstructs every original selected file byte-for-byte. The other **125
protected source/user files** remained byte-identical before this documentation
update, including all production files, the preceding TLS characterization and
the unrelated user changes. No coverage percentage or new behavior claim is
inferred from a lexical rename.

### Measured result and validation

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 429 | 425 | 424 |
| Corrected distinct shadow findings | 50 | 50 | 50 |
| **Final full findings** | **379** | **375** | **374** |
| Remaining govet findings | 44 | 42 | 42 |
| Other added/removed diagnostic identities | 0 / 0 | 0 / 0 | 0 / 0 |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Complete report identity counters, not merely net totals, prove exactly the
approved 50 removals on each platform. Enabled and disabled analyzer inventories
are unchanged, retaining **37 enabled analyzers**. Eight NilAway findings remain
visible; revive and forcetypeassert remain at zero. Thresholds, exclusions,
opt-in struct enforcement and fixed adoption baseline
`10f974b02c984122789c558e1ee594b49d1297cd` are unchanged. The preceding TLS-report
production file remains finding-free on all three platforms.

The same full configured `make test TEST_SHUFFLE=21432` passes after the
renames: formatter checks, Linux lint gate, release-note extraction tests,
`go test -race -shuffle=21432 ./...` and `go vet ./...`. Windows and Darwin
analyses/gates pass serially; `go build ./...` and `git diff --check` also pass.
The editor reports no diagnostics in the 21 edited Go files; no full-workspace
clean-editor claim is made. Full logs, source snapshots, exact inventory,
compiler-export inventory, rewrite source/plans and binding/source/report proofs
remain in session evidence.

**Re-evaluation and limits:** all 50 approved findings are corrected without
policy relaxation, collateral diagnostic changes or production edits. The
remaining **379/375/374 findings** require separately approved work; the full
backlog is not clean. No performance measurement, native Windows/macOS execution,
live AD/DNS, delivery or production certification is claimed. This batch and
the preceding TLS slices remain uncommitted on `ffc2e87`, with an empty index;
unrelated `.gitignore` and `.vscode` changes are preserved. No commit, push,
tag or release.

## Approved fifty-finding fixture-return slice (2026-11-17)

**Baseline and authorization:** committed checkpoint **`c6a70fc`**, with
**379/375/374 full findings** and zero fixed-baseline findings. The user
explicitly approved another **50 additional distinct test-only findings across
six files, without committing**. Source/protected hashes, full reports and
analyzer inventories were archived first; full configured
`make test TEST_SHUFFLE=21433` passed before any rewrite.
Classification: **S: fixture return declarations/expressions and local naming;
B: none; M: none**. The batch stops at the approved 50; Phase 11 remains open.

### Exact approved inventory

| Test file | Naked returns | Named results | Shadow warnings | Total |
|---|---:|---:|---:|---:|
| [smtp_mtls_test.go](../internal/mail/smtp_mtls_test.go) | 13 | 1 | 0 | 14 |
| [smtp_test.go](../internal/mail/smtp_test.go) | 13 | 3 | 0 | 16 |
| [ztmail_test.go](../ztmail_test.go) | 8 | 1 | 0 | 9 |
| [local_sendmail_test.go](../cmd/ztmail/local_sendmail_test.go) | 0 | 3 | 0 | 3 |
| [kerberos_test.go](../cmd/ztmail/kerberos_test.go) | 0 | 0 | 6 | 6 |
| [mtls_prerequisites_test.go](../internal/mail/mtls_prerequisites_test.go) | 0 | 0 | 2 | 2 |
| **Total distinct source findings** | **34** | **8** | **8** | **50** |

These are 50 baseline source occurrences, not 150 platform copies or previously
closed findings. No suppression, exception, dependency, production-code or
policy change contributes to this count.

### Fixture contracts and mechanical preservation

An AST-anchored session tool removes eight result names from six helper
signatures: `serveCertificateSMTP`, `serveSMTP`, `serveSMTPWithTLS`,
`serveSMTPAuthReply`, `smtpPeer` and `fakeLocalSendmail`. The four helpers that
use their result variables receive equivalent zero-value locals at body entry;
the two forwarding wrappers need no local. Output types, arity, argument lists
and call sites are unchanged.

The rewrite makes **35 returns explicit**: the 34 reported long-function
returns plus the short sendmail helper's unreported bare return, which must
become explicit when its three result names are removed. That necessary
expression change is not counted as another finding.

Read-only preflight verifies all six exact helper shapes and return counts.
The three existing deferred calls are exactly `conn.Close()` with no arguments;
none observes or mutates a result slot. No fixture launches a goroutine.
After accounting only for the intended result declaration, zero-value locals
and explicit returns, **all six function ASTs are identical**. Nested reply
closures, protocol branches, error assignment, command/message collection,
deadlines and cleanup evaluation remain unchanged.

The error-local rewrite uses exact Go type-object declarations/references and
type-checks the two complete affected test-package variants. Final preflight
preserves **2,303 non-nil declaration/use binding entries** across the two
renamed files. It changes **30 identifier tokens belonging to nine locals**:
eight reported shadow declarations plus one directly coupled declaration.

### Coupled shadow exposed by initial validation

The first full post-edit `make test` passed, but the informational Linux report
contained **330**, not the required 329 findings. Renaming the enclosing DNS
packet error exposed a previously unreported `peer.Write` error shadow against
the outer AD-options error. The original nearer error was no longer live after
that inner declaration, so the baseline analyzer had not reported it.

The directly coupled write-error local is now `writeErr`; the shared read/pack
error is `packetErr`, and the owner-close error uses `closeErr`. The rewrite was
re-preflighted against the original two files and reapplied with exact
type-binding checks. The first attempt's logs, reports and disposition are
retained. The complete configured suite was then rerun successfully. This
correction adds no baseline finding to the approved count.

### Measured result and validation

| Result, Linux/Windows/Darwin amd64 | Linux | Windows | Darwin |
|---|---:|---:|---:|
| Full findings before | 379 | 375 | 374 |
| Corrected approved findings | 50 | 50 | 50 |
| **Final full findings** | **329** | **325** | **324** |
| Remaining nakedret findings | 0 | 0 | 0 |
| Remaining nonamedreturns findings | 6 | 6 | 6 |
| Remaining govet findings | 36 | 34 | 34 |
| Other added/removed diagnostic identities | 0 / 0 | 0 / 0 | 0 / 0 |
| **Fixed-baseline findings** | **0** | **0** | **0** |
| **Incremental gate** | **PASS** | **PASS** | **PASS** |

Complete report identity counters prove exactly the selected 50 removals, with
no added or collateral removals. Recorded byte edits supply exact original/new
source-coordinate mappings, including embedded file/line/column references in
the unchanged NilAway traces; raw reports are retained. The same **eight
NilAway findings** remain visible, rather than counting their shifted fixture
trace locations as fixes. Enabled/disabled analyzer inventories are identical:
**37 analyzers enabled**, zero revive/forcetypeassert findings, and no changes
to thresholds, exclusions, opt-in struct enforcement or fixed adoption baseline
`10f974b02c984122789c558e1ee594b49d1297cd`.

The final `make test TEST_SHUFFLE=21433` passes formatter checks, the Linux lint
gate, release-note extraction tests, the full race suite and vet.
Windows/Darwin analysis gates, `go build ./...` and `git diff --check` pass.
The editor reports no diagnostics in the six changed Go files; no
full-workspace clean-editor claim is made.

Reversing the recorded return/identifier edits reconstructs every original
selected file byte-for-byte. The other **140 source/protected files** remained
unchanged before this documentation update, including all production code,
the preceding TLS work, the tagged
[ldap_race_test.go](../internal/mail/ldap_race_test.go), directives and unrelated
user files. That tagged file's five remaining findings are outside this batch.
Source snapshots, rewrite tools/plans, compiler-export inventory, full logs,
raw reports/inventories and AST/binding/source/diagnostic proofs remain in
session evidence.

**Re-evaluation and limits:** all 50 approved findings are corrected without
policy relaxation. The remaining **329/325/324 findings** need separately
approved work; the complete backlog is not clean. No new behavior, coverage
percentage, performance measurement, native Windows/macOS execution, live AD/DNS,
delivery or production certification is claimed. This batch remains
**uncommitted on `c6a70fc`**, with an empty index; unrelated `.gitignore` and
`.vscode` changes remain intact. No commit, push, tag or release.

## Reusable task prompt

> Execute task `<phase-task>` from this review only. Revalidate its source
> anchors against the current commit. Read the listed implementation and tests,
> map semantic references/build tags, and present the S/B/M inventory for
> approval. Use the touched-path coverage tier: green characterization before
> structure changes, or a failing regression followed by its exact correction
> for behavior changes. Preserve public API, input immutability, owner lifetime, authentication
> isolation, no-replay semantics, error identity, and report schema unless the
> task explicitly authorizes a change. Use existing helpers and fixtures.
> Make one cohesive patch; do not clean unrelated code. Run focused tests, then
> the specified phase exit checks. For optimization tasks, provide measured
> serial before/after results on the same toolchain/host or stop with evidence
> that optimization is not warranted. Do not add dependencies or silently make
> product-policy decisions to satisfy generic plugin templates.
> Report changed behavior, validation, remaining limitations, and the next
> unblocked task. Do not commit, release, or push unless authorized.

## Scalability and efficiency position

The CLI is a one-message process, not a queue or a high-throughput MTA. The
library supports concurrent operations but deliberately creates fresh SMTP/TLS
connections. SDK credential/LDAP capacity, DNS/discovery, authentication, message
size, and caller concurrency all influence capacity. No production throughput
or peak-memory ceiling can be certified from this review.

For service consumers, first bound concurrent calls and input size at the
application layer, and measure the workload. Do not add implicit SMTP pooling,
credential duplication, unbounded address races, shared mutable TLS evidence,
or message replay to chase throughput. The highest-value likely improvements
are avoiding large-message copies and superlinear diagnostic work, not replacing
the existing network/cryptographic stack.

## Definition of done

A finding is resolved only when its exact behavior has a regression test or
measured evidence, related documentation matches, validation passes, and the
change is persistent. A phased refactor is not complete merely because files
are smaller, interfaces are added, or coverage increased.

Track each finding as **open**, **resolved with evidence**, **deferred pending
measurement/decision**, or **accepted limitation**. Keep correctness fixes
separate from optional optimization and platform certification. The current
baseline is healthy enough for incremental remediation; the findings do not
justify a rewrite.
